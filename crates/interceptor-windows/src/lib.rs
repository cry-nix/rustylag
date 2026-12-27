use rustylag_core::interceptor::PacketInterceptor;
use std::io;

pub struct WinDivertInterceptor;

impl WinDivertInterceptor {
    /// The process-filtered WinDivert backend is scheduled for the Windows adapter milestone.
    pub fn open_for_process(_process_id: u32) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WinDivert interception is not implemented yet",
        ))
    }
}

impl PacketInterceptor for WinDivertInterceptor {
    fn receive_packet(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WinDivert interception is not implemented yet",
        ))
    }

    fn send_packet(&mut self, _packet: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WinDivert interception is not implemented yet",
        ))
    }
}

pub fn platform_available() -> bool {
    false
}
