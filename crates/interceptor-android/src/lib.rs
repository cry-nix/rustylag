use rustylag_core::interceptor::PacketInterceptor;
use std::io;

#[cfg(target_os = "android")]
mod platform {
    use super::*;
    use std::{
        fs::File,
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    };

    pub struct VpnTun {
        file: File,
    }

    impl VpnTun {
        /// Takes ownership of a detached VpnService TUN descriptor.
        ///
        /// The descriptor is made non-blocking so packet polling can be cancelled
        /// and the service can release it without waiting for a packet to arrive.
        ///
        /// # Safety
        /// The descriptor must be valid and detached. Ownership transfers to Rust,
        /// and the caller must not close or reuse it afterwards.
        pub unsafe fn from_detached_fd(fd: RawFd) -> io::Result<Self> {
            if fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid TUN file descriptor",
                ));
            }

            // SAFETY: guaranteed by this function's caller contract.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: the descriptor is owned by owned and remains valid here.
            let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: the descriptor is owned by owned and remains valid here.
            let result = unsafe {
                libc::fcntl(
                    owned.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                file: File::from(owned),
            })
        }
    }

    impl PacketInterceptor for VpnTun {
        fn receive_packet(&mut self, output: &mut [u8]) -> io::Result<usize> {
            use std::io::Read;
            self.file.read(output)
        }

        fn send_packet(&mut self, packet: &[u8]) -> io::Result<usize> {
            use std::io::Write;
            self.file.write(packet)
        }
    }

    pub use VpnTun as PublicVpnTun;
}

#[cfg(target_os = "android")]
pub use platform::PublicVpnTun as VpnTun;

#[cfg(not(target_os = "android"))]
pub struct VpnTun;

#[cfg(not(target_os = "android"))]
impl VpnTun {
    /// Android-only entry point; this host build cannot adopt an Android VPN descriptor.
    ///
    /// # Safety
    /// This implementation does not consume the descriptor on non-Android targets.
    pub unsafe fn from_detached_fd(_fd: i32) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Android VpnService is only available on Android",
        ))
    }
}

#[cfg(not(target_os = "android"))]
impl PacketInterceptor for VpnTun {
    fn receive_packet(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Android VpnService is only available on Android",
        ))
    }

    fn send_packet(&mut self, _packet: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Android VpnService is only available on Android",
        ))
    }
}

#[cfg(target_os = "android")]
mod jni_bridge {
    use super::VpnTun;
    use jni::{
        EnvUnowned,
        errors::ThrowRuntimeExAndDefault,
        objects::{JByteArray, JObject},
        sys::{jboolean, jint, jlong, jobject, JNI_FALSE, JNI_TRUE},
    };
    use rustylag_core::{
        flow::FlowTable,
        interceptor::PacketInterceptor,
        ipv4_udp::UdpIpv4Packet,
        Frame, FrameKind,
    };
    use std::{
        collections::HashMap,
        io::ErrorKind,
        net::Ipv4Addr,
        sync::{
            atomic::{AtomicI64, Ordering},
            Arc, Mutex, OnceLock,
        },
    };

    struct NativeTunnel {
        tun: VpnTun,
        flows: FlowTable,
        endpoint: Option<(Ipv4Addr, u16)>,
    }

    static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
    static TUN_HANDLES: OnceLock<Mutex<HashMap<i64, Arc<Mutex<NativeTunnel>>>>> =
        OnceLock::new();

    fn handles() -> &'static Mutex<HashMap<i64, Arc<Mutex<NativeTunnel>>>> {
        TUN_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn get_tunnel(handle: i64) -> Option<Arc<Mutex<NativeTunnel>>> {
        handles()
            .lock()
            .ok()
            .and_then(|registry| registry.get(&handle).cloned())
    }

    fn bytes_to_signed(bytes: &[u8]) -> Vec<i8> {
        bytes.iter().map(|byte| *byte as i8).collect()
    }

    fn signed_to_bytes(bytes: &[i8]) -> Vec<u8> {
        bytes.iter().map(|byte| *byte as u8).collect()
    }

    fn new_java_byte_array<'local>(
        env: &mut jni::Env<'local>,
        bytes: &[u8],
    ) -> jni::errors::Result<jobject> {
        let array = env.new_byte_array(bytes.len())?;
        array.set_region(env, 0, &bytes_to_signed(bytes))?;
        Ok(array.into_raw())
    }

    /// Takes ownership of a detached Android VpnService descriptor and stores it
    /// until nativeCloseTun is called. The Java caller must not close or reuse fd.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeAdoptTun(
        _env: EnvUnowned<'_>,
        _object: JObject<'_>,
        fd: jint,
    ) -> jlong {
        if fd < 0 {
            return -1;
        }

        // SAFETY: Kotlin passes the detached descriptor returned by detachFd().
        let tun = match unsafe { VpnTun::from_detached_fd(fd) } {
            Ok(tun) => tun,
            Err(_) => return -1,
        };

        let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if handle <= 0 {
            drop(tun);
            return -1;
        }

        let tunnel = NativeTunnel {
            tun,
            flows: FlowTable::new(handle as u64),
            endpoint: None,
        };

        match handles().lock() {
            Ok(mut registry) => {
                registry.insert(handle, Arc::new(Mutex::new(tunnel)));
                handle
            }
            Err(_) => {
                -1
            }
        }
    }

    /// Configures the sole remote IPv4 UDP endpoint eligible for encapsulation.
    /// The address must be a four-byte network-order IPv4 value and port 1..65535.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeSetEndpoint<'local>(
        mut env: EnvUnowned<'local>,
        _object: JObject<'local>,
        handle: jlong,
        address: JByteArray<'local>,
        port: jint,
    ) -> jboolean {
        env.with_env(|env| -> jni::errors::Result<jboolean> {
            if !(1..=65535).contains(&port) || address.len(env)? != 4 {
                return Ok(JNI_FALSE);
            }

            let mut octets = [0_i8; 4];
            address.get_region(env, 0, &mut octets)?;
            let ip = Ipv4Addr::new(
                octets[0] as u8,
                octets[1] as u8,
                octets[2] as u8,
                octets[3] as u8,
            );

            let Some(tunnel) = get_tunnel(handle) else {
                return Ok(JNI_FALSE);
            };
            let Ok(mut tunnel) = tunnel.lock() else {
                return Ok(JNI_FALSE);
            };

            tunnel.endpoint = Some((ip, port as u16));
            Ok(JNI_TRUE)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Encapsulates a complete IPv4 UDP packet into one RustyLag DATA frame.
    /// Returns null for unsupported packets or packets outside the configured endpoint.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeEncodePacket<'local>(
        mut env: EnvUnowned<'local>,
        _object: JObject<'local>,
        handle: jlong,
        buffer: JByteArray<'local>,
    ) -> jobject {
        env.with_env(|env| -> jni::errors::Result<jobject> {
            let length = buffer.len(env)?;
            if length == 0 {
                return Ok(std::ptr::null_mut());
            }

            let mut signed = vec![0_i8; length];
            buffer.get_region(env, 0, &mut signed)?;
            let packet = signed_to_bytes(&signed);
            let Ok(parsed) = UdpIpv4Packet::parse(&packet) else {
                return Ok(std::ptr::null_mut());
            };

            let Some(tunnel) = get_tunnel(handle) else {
                return Ok(std::ptr::null_mut());
            };
            let Ok(mut tunnel) = tunnel.lock() else {
                return Ok(std::ptr::null_mut());
            };

            if tunnel.endpoint != Some((parsed.destination, parsed.destination_port)) {
                return Ok(std::ptr::null_mut());
            }

            let Some((session_id, sequence)) = tunnel.flows.prepare_outbound(&parsed) else {
                return Ok(std::ptr::null_mut());
            };
            let frame = Frame::new(
                FrameKind::Data,
                session_id,
                sequence,
                parsed.payload,
            )
            .encode();

            new_java_byte_array(env, frame.as_ref())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Decodes a RustyLag DATA frame into its original reversed IPv4 UDP response packet.
    /// Returns null for malformed, unsupported, duplicate, or unknown-session frames.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeDecodeFrame<'local>(
        mut env: EnvUnowned<'local>,
        _object: JObject<'local>,
        handle: jlong,
        buffer: JByteArray<'local>,
    ) -> jobject {
        env.with_env(|env| -> jni::errors::Result<jobject> {
            let length = buffer.len(env)?;
            if length == 0 {
                return Ok(std::ptr::null_mut());
            }

            let mut signed = vec![0_i8; length];
            buffer.get_region(env, 0, &mut signed)?;
            let encoded = signed_to_bytes(&signed);
            let Ok(frame) = Frame::decode(&encoded) else {
                return Ok(std::ptr::null_mut());
            };
            if frame.kind != FrameKind::Data {
                return Ok(std::ptr::null_mut());
            }

            let Some(tunnel) = get_tunnel(handle) else {
                return Ok(std::ptr::null_mut());
            };
            let Ok(mut tunnel) = tunnel.lock() else {
                return Ok(std::ptr::null_mut());
            };

            let Some(packet) = tunnel
                .flows
                .prepare_inbound(frame.session_id, frame.sequence, frame.payload)
            else {
                return Ok(std::ptr::null_mut());
            };

            new_java_byte_array(env, &packet)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Reads one complete IP packet into the supplied byte array.
    ///
    /// Returns the packet length, 0 when no packet is ready, or -1 on error.
    /// The TUN descriptor is non-blocking; callers should poll from a worker thread.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeReadPacket<'local>(
        mut env: EnvUnowned<'local>,
        _object: JObject<'local>,
        handle: jlong,
        buffer: JByteArray<'local>,
    ) -> jint {
        env.with_env(|env| -> jni::errors::Result<jint> {
            let capacity = buffer.len(env)?;
            if capacity == 0 {
                return Ok(0);
            }

            let Some(tunnel) = get_tunnel(handle) else {
                return Ok(-1);
            };

            let mut packet = vec![0_u8; capacity];
            let result = match tunnel.lock() {
                Ok(mut tunnel) => tunnel.tun.receive_packet(&mut packet),
                Err(_) => return Ok(-1),
            };

            match result {
                Ok(length) => {
                    buffer.set_region(env, 0, &bytes_to_signed(&packet[..length]))?;
                    Ok(length as jint)
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(0),
                Err(_) => Ok(-1),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Writes one complete IP packet from the supplied byte array to the TUN.
    ///
    /// Returns the number of bytes written, 0 when the descriptor is not ready,
    /// or -1 on error. The caller must pass only a complete packet.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeWritePacket<'local>(
        mut env: EnvUnowned<'local>,
        _object: JObject<'local>,
        handle: jlong,
        buffer: JByteArray<'local>,
    ) -> jint {
        env.with_env(|env| -> jni::errors::Result<jint> {
            let length = buffer.len(env)?;
            if length == 0 {
                return Ok(0);
            }

            let mut signed = vec![0_i8; length];
            buffer.get_region(env, 0, &mut signed)?;
            let packet = signed_to_bytes(&signed);

            let Some(tunnel) = get_tunnel(handle) else {
                return Ok(-1);
            };

            let result = match tunnel.lock() {
                Ok(mut tunnel) => tunnel.tun.send_packet(&packet),
                Err(_) => return Ok(-1),
            };

            match result {
                Ok(written) => Ok(written as jint),
                Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(0),
                Err(_) => Ok(-1),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
    }

    /// Releases the descriptor previously adopted by nativeAdoptTun.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeCloseTun(
        _env: EnvUnowned<'_>,
        _object: JObject<'_>,
        handle: jlong,
    ) {
        if let Ok(mut registry) = handles().lock() {
            registry.remove(&handle);
        }
    }
}

pub fn platform_available() -> bool {
    cfg!(target_os = "android")
}
