use crate::{
    dedup::SequenceDeduplicator,
    ipv4_udp::{build_udp_ipv4_packet, UdpIpv4Packet},
};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

const MAX_FLOWS: usize = 2_048;
const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
}

impl From<&UdpIpv4Packet<'_>> for FlowKey {
    fn from(packet: &UdpIpv4Packet<'_>) -> Self {
        Self {
            source: packet.source,
            destination: packet.destination,
            source_port: packet.source_port,
            destination_port: packet.destination_port,
        }
    }
}

struct FlowState {
    key: FlowKey,
    next_outbound_sequence: u32,
    deduplicator: SequenceDeduplicator,
    last_seen: Instant,
}

/// Maps UDP five-tuples to relay sessions and reconstructs responses.
///
/// The caller is responsible for filtering packets to the intended application
/// and remote endpoint before calling prepare_outbound.
pub struct FlowTable {
    by_key: HashMap<FlowKey, u64>,
    by_session: HashMap<u64, FlowState>,
    next_session_id: u64,
}

impl FlowTable {
    pub fn new(session_seed: u64) -> Self {
        Self {
            by_key: HashMap::new(),
            by_session: HashMap::new(),
            next_session_id: session_seed.max(1),
        }
    }

    /// Allocates or reuses a flow session and returns its next DATA sequence.
    pub fn prepare_outbound(
        &mut self,
        packet: &UdpIpv4Packet<'_>,
    ) -> Option<(u64, u32)> {
        let now = Instant::now();
        self.prune_expired(now);

        let key = FlowKey::from(packet);
        let session_id = if let Some(session_id) = self.by_key.get(&key).copied() {
            session_id
        } else {
            if self.by_session.len() >= MAX_FLOWS {
                return None;
            }

            let session_id = self.allocate_session_id();
            self.by_key.insert(key, session_id);
            self.by_session.insert(
                session_id,
                FlowState {
                    key,
                    next_outbound_sequence: 0,
                    deduplicator: SequenceDeduplicator::default(),
                    last_seen: now,
                },
            );
            session_id
        };

        let state = self.by_session.get_mut(&session_id)?;
        state.last_seen = now;
        let sequence = state.next_outbound_sequence;
        state.next_outbound_sequence = state.next_outbound_sequence.wrapping_add(1);
        Some((session_id, sequence))
    }

    /// Rebuilds an inbound UDP/IP packet and suppresses duplicate relay responses.
    pub fn prepare_inbound(
        &mut self,
        session_id: u64,
        sequence: u32,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let state = self.by_session.get_mut(&session_id)?;
        if !state.deduplicator.accept(sequence) {
            return None;
        }

        state.last_seen = Instant::now();
        build_udp_ipv4_packet(
            state.key.destination,
            state.key.source,
            state.key.destination_port,
            state.key.source_port,
            payload,
        )
        .ok()
    }

    fn allocate_session_id(&mut self) -> u64 {
        loop {
            let candidate = self.next_session_id.max(1);
            self.next_session_id = candidate.wrapping_add(1).max(1);
            if !self.by_session.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        self.by_session
            .retain(|_, state| now.duration_since(state.last_seen) <= FLOW_IDLE_TIMEOUT);
        self.by_key.retain(|key, session| {
            self.by_session
                .get(session)
                .is_some_and(|state| state.key == *key)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4_udp::build_udp_ipv4_packet;

    fn parsed_outbound() -> (Vec<u8>, UdpIpv4Packet<'static>) {
        let source = Ipv4Addr::new(10, 77, 0, 1);
        let destination = Ipv4Addr::new(203, 0, 113, 10);
        let bytes = build_udp_ipv4_packet(source, destination, 40000, 27015, b"hello")
            .expect("outbound packet");
        let packet = UdpIpv4Packet::parse(Box::leak(bytes.clone().into_boxed_slice()))
            .expect("parse outbound");
        (bytes, packet)
    }

    #[test]
    fn flow_round_trip_reverses_the_original_udp_tuple() {
        let source = Ipv4Addr::new(10, 77, 0, 1);
        let destination = Ipv4Addr::new(203, 0, 113, 10);
        let outbound = build_udp_ipv4_packet(source, destination, 40000, 27015, b"hello")
            .expect("outbound packet");
        let parsed = UdpIpv4Packet::parse(&outbound).expect("parse outbound");

        let mut table = FlowTable::new(100);
        let (session_id, sequence) = table.prepare_outbound(&parsed).expect("flow");
        assert_eq!(session_id, 100);
        assert_eq!(sequence, 0);

        let response = table
            .prepare_inbound(session_id, 0, b"world")
            .expect("build inbound");
        let parsed_response = UdpIpv4Packet::parse(&response).expect("parse response");

        assert_eq!(parsed_response.source, destination);
        assert_eq!(parsed_response.destination, source);
        assert_eq!(parsed_response.source_port, 27015);
        assert_eq!(parsed_response.destination_port, 40000);
        assert_eq!(parsed_response.payload, b"world");
    }

    #[test]
    fn sequence_numbers_increment_per_flow() {
        let outbound = build_udp_ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(203, 0, 113, 10),
            40000,
            27015,
            b"hello",
        )
        .expect("outbound packet");
        let parsed = UdpIpv4Packet::parse(&outbound).expect("parse outbound");

        let mut table = FlowTable::new(100);
        assert_eq!(table.prepare_outbound(&parsed), Some((100, 0)));
        assert_eq!(table.prepare_outbound(&parsed), Some((100, 1)));
    }

    #[test]
    fn duplicate_response_sequence_is_dropped() {
        let packet = build_udp_ipv4_packet(
            Ipv4Addr::new(10, 77, 0, 1),
            Ipv4Addr::new(203, 0, 113, 10),
            40000,
            27015,
            b"hello",
        )
        .expect("packet");
        let parsed = UdpIpv4Packet::parse(&packet).expect("parse");
        let mut table = FlowTable::new(5);
        let (session_id, _) = table.prepare_outbound(&parsed).expect("flow");

        assert!(table.prepare_inbound(session_id, 8, b"reply").is_some());
        assert!(table.prepare_inbound(session_id, 8, b"duplicate").is_none());
    }

    #[test]
    fn unknown_session_is_ignored() {
        let mut table = FlowTable::new(1);
        assert!(table.prepare_inbound(99, 0, b"reply").is_none());
    }
}
