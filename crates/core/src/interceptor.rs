use std::io;

/// Opaque per-packet metadata required by interceptors when a packet is reinjected later.
///
/// Linux TUN and Android VPN adapters do not need extra metadata. Windows WinDivert
/// uses this token to retain the original packet's direction and interface context.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketContext {
    token: u64,
}

impl PacketContext {
    pub fn new(token: u64) -> Self {
        Self { token }
    }

    pub fn token(self) -> u64 {
        self.token
    }
}

/// Synchronous packet I/O implemented by each operating-system adapter.
/// Adapters can be driven from Tokio using a blocking task or an OS-specific async wrapper.
pub trait PacketInterceptor: Send {
    fn receive_packet(&mut self, output: &mut [u8]) -> io::Result<usize>;
    fn send_packet(&mut self, packet: &[u8]) -> io::Result<usize>;

    /// Receive a packet together with OS metadata needed for a later reinjection.
    /// Existing adapters may use the default context-free implementation.
    fn receive_packet_with_context(
        &mut self,
        output: &mut [u8],
    ) -> io::Result<(usize, PacketContext)> {
        self.receive_packet(output)
            .map(|length| (length, PacketContext::default()))
    }

    /// Reinject a packet using the metadata returned by receive_packet_with_context.
    fn send_packet_with_context(
        &mut self,
        packet: &[u8],
        _context: PacketContext,
    ) -> io::Result<usize> {
        self.send_packet(packet)
    }
}
