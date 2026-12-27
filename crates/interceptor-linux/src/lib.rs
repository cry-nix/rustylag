#[cfg(target_os = "linux")]
mod platform {
    use rustylag_core::interceptor::PacketInterceptor;
    use std::{
        ffi::CStr,
        fs::{File, OpenOptions},
        io::{self, Read, Write},
        os::fd::{AsRawFd, RawFd},
        os::unix::fs::OpenOptionsExt,
    };

    const IFNAMSIZ: usize = 16;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    #[cfg(target_pointer_width = "64")]
    #[repr(C)]
    #[allow(dead_code)]
    union IfReqData {
        flags: libc::c_short,
        _bytes: [u8; 24],
        _alignment: *mut libc::c_void,
    }

    #[cfg(target_pointer_width = "32")]
    #[repr(C)]
    #[allow(dead_code)]
    union IfReqData {
        flags: libc::c_short,
        _bytes: [u8; 16],
        _alignment: *mut libc::c_void,
    }

    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; IFNAMSIZ],
        _data: IfReqData,
    }

    pub struct TunDevice {
        file: File,
        name: String,
    }

    impl TunDevice {
        /// Creates a TUN device. Route and firewall configuration is intentionally
        /// managed by the linux-cli application, not by this low-level adapter.
        pub fn create(requested_name: &str) -> io::Result<Self> {
            if requested_name.is_empty() || requested_name.len() >= IFNAMSIZ {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "interface name must contain 1 to 15 bytes",
                ));
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open("/dev/net/tun")?;

            let mut request = IfReq {
                name: [0; IFNAMSIZ],
                _data: IfReqData {
                    flags: IFF_TUN | IFF_NO_PI,
                },
            };

            for (destination, source) in request.name.iter_mut().zip(requested_name.bytes()) {
                *destination = source as libc::c_char;
            }

            // SAFETY: request mirrors the platform C ifreq layout, including union
            // alignment, and the descriptor refers to /dev/net/tun.
            let result = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    TUNSETIFF,
                    &mut request as *mut IfReq,
                )
            };

            if result < 0 {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: the kernel fills the fixed-size interface name with a NUL terminator.
            let name = unsafe { CStr::from_ptr(request.name.as_ptr()) }
                .to_string_lossy()
                .into_owned();

            Ok(Self { file, name })
        }

        pub fn interface_name(&self) -> &str {
            &self.name
        }

        pub fn try_receive_packet(&self, output: &mut [u8]) -> io::Result<usize> {
            // SAFETY: output is a valid writable buffer for output.len() bytes.
            let result = unsafe {
                libc::read(
                    self.file.as_raw_fd(),
                    output.as_mut_ptr().cast(),
                    output.len(),
                )
            };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(result as usize)
            }
        }

        pub fn try_send_packet(&self, packet: &[u8]) -> io::Result<usize> {
            // SAFETY: packet is a valid readable buffer for packet.len() bytes.
            let result = unsafe {
                libc::write(
                    self.file.as_raw_fd(),
                    packet.as_ptr().cast(),
                    packet.len(),
                )
            };
            if result < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(result as usize)
            }
        }
    }

    impl AsRawFd for TunDevice {
        fn as_raw_fd(&self) -> RawFd {
            self.file.as_raw_fd()
        }
    }

    impl PacketInterceptor for TunDevice {
        fn receive_packet(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.try_receive_packet(output)
        }

        fn send_packet(&mut self, packet: &[u8]) -> io::Result<usize> {
            self.try_send_packet(packet)
        }
    }

    pub use TunDevice as PublicTunDevice;
}

#[cfg(target_os = "linux")]
pub use platform::PublicTunDevice as TunDevice;

#[cfg(target_os = "linux")]
pub fn platform_available() -> bool {
    true
}

#[cfg(not(target_os = "linux"))]
pub fn platform_available() -> bool {
    false
}
