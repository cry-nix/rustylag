use rustylag_core::interceptor::PacketInterceptor;
use std::io;

#[cfg(target_os = "android")]
mod platform {
    use super::*;
    use std::{
        fs::File,
        os::fd::{FromRawFd, OwnedFd, RawFd},
    };

    pub struct VpnTun {
        file: File,
    }

    impl VpnTun {
        /// Takes ownership of a detached VpnService TUN descriptor.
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
    use std::{
        collections::HashMap,
        ffi::c_void,
        sync::{
            atomic::{AtomicI64, Ordering},
            Mutex, OnceLock,
        },
    };

    static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);
    static TUN_HANDLES: OnceLock<Mutex<HashMap<i64, VpnTun>>> = OnceLock::new();

    fn handles() -> &'static Mutex<HashMap<i64, VpnTun>> {
        TUN_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Takes ownership of a detached Android VpnService descriptor and stores it
    /// until nativeCloseTun is called. The Java caller must not close or reuse fd.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeAdoptTun(
        _env: *mut c_void,
        _object: *mut c_void,
        fd: i32,
    ) -> i64 {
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

        match handles().lock() {
            Ok(mut registry) => {
                registry.insert(handle, tun);
                handle
            }
            Err(_) => {
                drop(tun);
                -1
            }
        }
    }

    /// Releases the descriptor previously adopted by nativeAdoptTun.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_cry_nix_rustylag_NativeBridge_nativeCloseTun(
        _env: *mut c_void,
        _object: *mut c_void,
        handle: i64,
    ) {
        if let Ok(mut registry) = handles().lock() {
            registry.remove(&handle);
        }
    }
}

pub fn platform_available() -> bool {
    cfg!(target_os = "android")
}
