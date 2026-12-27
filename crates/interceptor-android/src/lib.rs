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

pub fn platform_available() -> bool {
    cfg!(target_os = "android")
}
