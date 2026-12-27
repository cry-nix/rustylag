use std::io;

/// Synchronous packet I/O implemented by each operating-system adapter.
/// Adapters can be driven from Tokio using a blocking task or an OS-specific async wrapper.
pub trait PacketInterceptor: Send {
    fn receive_packet(&mut self, output: &mut [u8]) -> io::Result<usize>;
    fn send_packet(&mut self, packet: &[u8]) -> io::Result<usize>;
}
