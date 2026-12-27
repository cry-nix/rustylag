use std::{
    io,
    net::Ipv4Addr,
};

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowTuple {
    local_address: Ipv4Addr,
    remote_address: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
    protocol: u8,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacketTuple {
    source_address: Ipv4Addr,
    destination_address: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    protocol: u8,
}

#[cfg(any(windows, test))]
impl PacketTuple {
    fn flow_tuple(self, outbound: bool) -> FlowTuple {
        if outbound {
            FlowTuple {
                local_address: self.source_address,
                remote_address: self.destination_address,
                local_port: self.source_port,
                remote_port: self.destination_port,
                protocol: self.protocol,
            }
        } else {
            FlowTuple {
                local_address: self.destination_address,
                remote_address: self.source_address,
                local_port: self.destination_port,
                remote_port: self.source_port,
                protocol: self.protocol,
            }
        }
    }

    #[cfg(windows)]
    fn remote_address(self, outbound: bool) -> Ipv4Addr {
        if outbound {
            self.destination_address
        } else {
            self.source_address
        }
    }

    #[cfg(windows)]
    fn remote_port(self, outbound: bool) -> u16 {
        if outbound {
            self.destination_port
        } else {
            self.source_port
        }
    }
}

#[cfg(any(windows, test))]
/// Parses an unfragmented IPv4 UDP or TCP packet into its 5-tuple.
fn parse_ipv4_packet_tuple(packet: &[u8]) -> Option<PacketTuple> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }

    let ip_header_len = usize::from(packet[0] & 0x0f) * 4;
    if ip_header_len < 20 || ip_header_len > packet.len() {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < ip_header_len || total_len > packet.len() {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x1fff != 0 {
        return None;
    }

    let protocol = packet[9];
    let transport_header_len = match protocol {
        6 => 20,
        17 => 8,
        _ => return None,
    };
    if total_len < ip_header_len + transport_header_len {
        return None;
    }

    let transport = ip_header_len;
    if protocol == 6 {
        let tcp_header_len = usize::from(packet[transport + 12] >> 4) * 4;
        if tcp_header_len < 20 || total_len < transport + tcp_header_len {
            return None;
        }
    } else {
        let udp_len = usize::from(u16::from_be_bytes([
            packet[transport + 4],
            packet[transport + 5],
        ]));
        if udp_len < 8 || udp_len > total_len - transport {
            return None;
        }
    }

    Some(PacketTuple {
        source_address: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        destination_address: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        source_port: u16::from_be_bytes([packet[transport], packet[transport + 1]]),
        destination_port: u16::from_be_bytes([
            packet[transport + 2],
            packet[transport + 3],
        ]),
        protocol,
    })
}

#[cfg(windows)]
mod platform {
    use super::*;
    use libloading::Library;
    use rustylag_core::interceptor::{PacketContext, PacketInterceptor};
    use std::{
        collections::{HashMap, HashSet},
        ffi::{c_char, c_void, CString},
        ptr,
        sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc, Mutex,
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    const LAYER_NETWORK: i32 = 0;
    const LAYER_FLOW: i32 = 2;

    const FLAG_SNIFF: u64 = 0x0001;
    const FLAG_RECV_ONLY: u64 = 0x0004;
    const SHUTDOWN_RECV: u32 = 1;

    const EVENT_FLOW_ESTABLISHED: u8 = 1;
    const EVENT_FLOW_DELETED: u8 = 2;

    const ADDRESS_OUTBOUND: u64 = 1 << 17;

    const MAX_PACKET_SIZE: usize = 65_535;
    const MAX_PENDING_CONTEXTS: usize = 4_096;

    type WinDivertOpen = unsafe extern "system" fn(
        filter: *const c_char,
        layer: i32,
        priority: i16,
        flags: u64,
    ) -> *mut c_void;

    type WinDivertRecv = unsafe extern "system" fn(
        handle: *mut c_void,
        packet: *mut c_void,
        packet_len: u32,
        received_len: *mut u32,
        address: *mut WinDivertAddress,
    ) -> i32;

    type WinDivertSend = unsafe extern "system" fn(
        handle: *mut c_void,
        packet: *const c_void,
        packet_len: u32,
        sent_len: *mut u32,
        address: *const WinDivertAddress,
    ) -> i32;

    type WinDivertShutdown = unsafe extern "system" fn(
        handle: *mut c_void,
        how: u32,
    ) -> i32;

    type WinDivertClose = unsafe extern "system" fn(handle: *mut c_void) -> i32;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FlowData {
        endpoint_id: u64,
        parent_endpoint_id: u64,
        process_id: u32,
        local_address: [u32; 4],
        remote_address: [u32; 4],
        local_port: u16,
        remote_port: u16,
        protocol: u8,
        _padding: [u8; 7],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NetworkData {
        interface_index: u32,
        sub_interface_index: u32,
    }

    #[repr(C)]
    union WinDivertAddressData {
        network: NetworkData,
        flow: FlowData,
        _alignment: [u64; 8],
    }

    #[repr(C)]
    struct WinDivertAddress {
        timestamp: i64,
        flags: u64,
        data: WinDivertAddressData,
    }

    const _: [(); 64] = [(); std::mem::size_of::<FlowData>()];
    const _: [(); 80] = [(); std::mem::size_of::<WinDivertAddress>()];
    const _: [(); 8] = [(); std::mem::align_of::<WinDivertAddress>()];

    impl Default for WinDivertAddress {
        fn default() -> Self {
            Self {
                timestamp: 0,
                flags: 0,
                data: WinDivertAddressData {
                    network: NetworkData::default(),
                },
            }
        }
    }

    impl WinDivertAddress {
        fn event(&self) -> u8 {
            ((self.flags >> 8) & 0xff) as u8
        }

        fn is_outbound(&self) -> bool {
            self.flags & ADDRESS_OUTBOUND != 0
        }
    }

    struct WinDivertApi {
        _library: Library,
        open: WinDivertOpen,
        recv: WinDivertRecv,
        send: WinDivertSend,
        shutdown: WinDivertShutdown,
        close: WinDivertClose,
    }

    struct WinDivertHandle {
        raw: *mut c_void,
        api: Arc<WinDivertApi>,
    }

    unsafe impl Send for WinDivertHandle {}
    unsafe impl Sync for WinDivertHandle {}

    impl WinDivertApi {
        fn load() -> io::Result<Arc<Self>> {
            // SAFETY: symbols are loaded with exact WinDivert C ABI signatures. The
            // Library is kept alive in this object for as long as any function pointer is used.
            let library = unsafe { Library::new("WinDivert.dll") }.map_err(|error| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("could not load WinDivert.dll: {error}"),
                )
            })?;

            // SAFETY: the requested exports and signatures match WinDivert's documented API.
            let open = unsafe {
                *library
                    .get::<WinDivertOpen>(b"WinDivertOpen\0")
                    .map_err(|error| io::Error::other(error.to_string()))?
            };
            let recv = unsafe {
                *library
                    .get::<WinDivertRecv>(b"WinDivertRecv\0")
                    .map_err(|error| io::Error::other(error.to_string()))?
            };
            let send = unsafe {
                *library
                    .get::<WinDivertSend>(b"WinDivertSend\0")
                    .map_err(|error| io::Error::other(error.to_string()))?
            };
            let shutdown = unsafe {
                *library
                    .get::<WinDivertShutdown>(b"WinDivertShutdown\0")
                    .map_err(|error| io::Error::other(error.to_string()))?
            };
            let close = unsafe {
                *library
                    .get::<WinDivertClose>(b"WinDivertClose\0")
                    .map_err(|error| io::Error::other(error.to_string()))?
            };

            Ok(Arc::new(Self {
                _library: library,
                open,
                recv,
                send,
                shutdown,
                close,
            }))
        }

        fn open_handle(
            self: &Arc<Self>,
            filter: &str,
            layer: i32,
            flags: u64,
        ) -> io::Result<WinDivertHandle> {
            let filter = CString::new(filter).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "WinDivert filter contains NUL")
            })?;

            // SAFETY: filter is a NUL-terminated C string and the API was loaded
            // from the WinDivert DLL using its documented signature.
            let raw = unsafe { (self.open)(filter.as_ptr(), layer, 0, flags) };
            if raw.is_null() || raw as isize == -1 {
                return Err(io::Error::last_os_error());
            }

            Ok(WinDivertHandle {
                raw,
                api: Arc::clone(self),
            })
        }
    }

    impl WinDivertHandle {
        fn receive_packet(
            &self,
            packet: &mut [u8],
            address: &mut WinDivertAddress,
        ) -> io::Result<usize> {
            let mut received = 0_u32;
            let packet_len = u32::try_from(packet.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "packet buffer is too large")
            })?;

            // SAFETY: packet and address are valid writable buffers and raw is an
            // open WinDivert handle owned by this object.
            let success = unsafe {
                (self.api.recv)(
                    self.raw,
                    packet.as_mut_ptr().cast(),
                    packet_len,
                    &mut received,
                    address,
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(received as usize)
        }

        fn receive_flow_event(&self, address: &mut WinDivertAddress) -> io::Result<()> {
            // FLOW events have no packet payload. WinDivert requires a null packet pointer
            // and a zero packet length at this layer.
            // SAFETY: address is writable and raw is an open FLOW-layer handle.
            let success = unsafe {
                (self.api.recv)(
                    self.raw,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    address,
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn send_packet(
            &self,
            packet: &[u8],
            address: &WinDivertAddress,
        ) -> io::Result<usize> {
            let packet_len = u32::try_from(packet.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "packet is too large")
            })?;
            let mut sent = 0_u32;

            // SAFETY: packet and address are valid readable buffers and raw is an
            // open NETWORK-layer handle.
            let success = unsafe {
                (self.api.send)(
                    self.raw,
                    packet.as_ptr().cast(),
                    packet_len,
                    &mut sent,
                    address,
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sent as usize)
        }

        fn shutdown_receive(&self) {
            // SAFETY: raw remains valid while this handle is alive.
            let _ = unsafe { (self.api.shutdown)(self.raw, SHUTDOWN_RECV) };
        }
    }

    impl Drop for WinDivertHandle {
        fn drop(&mut self) {
            // SAFETY: this object owns exactly one successful WinDivertOpen handle.
            let _ = unsafe { (self.api.close)(self.raw) };
        }
    }

    fn ipv4_from_mapped_words(words: [u32; 4]) -> Option<Ipv4Addr> {
        let mut bytes = [0_u8; 16];
        for (index, word) in words.into_iter().enumerate() {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }

        if bytes[..12] != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
            return None;
        }

        Some(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    }

    fn network_filter(remote_ip: Ipv4Addr, remote_port: u16) -> String {
        format!(
            "!impostor and ((udp and ((outbound and ip.DstAddr == {remote_ip} and udp.DstPort == {remote_port}) or (inbound and ip.SrcAddr == {remote_ip} and udp.SrcPort == {remote_port}))) or (tcp and ((outbound and ip.DstAddr == {remote_ip} and tcp.DstPort == {remote_port}) or (inbound and ip.SrcAddr == {remote_ip} and tcp.SrcPort == {remote_port}))))"
        )
    }

    pub struct WinDivertInterceptor {
        process_id: u32,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        network_handle: WinDivertHandle,
        flow_handle: Arc<WinDivertHandle>,
        active_flows: Arc<Mutex<HashSet<FlowTuple>>>,
        stop_flow_thread: Arc<AtomicBool>,
        flow_thread: Option<JoinHandle<()>>,
        pending_addresses: HashMap<u64, WinDivertAddress>,
        next_context_token: AtomicU64,
        legacy_context: Option<PacketContext>,
    }

    impl WinDivertInterceptor {
        /// Starts PID-scoped IPv4 packet interception for one remote endpoint.
        ///
        /// WinDivert's NETWORK layer does not expose PIDs. This adapter listens to
        /// FLOW-layer events (which do expose the PID and 5-tuple) and matches those
        /// tuples against narrowly filtered NETWORK-layer packets.
        ///
        /// Start this interceptor before launching the game: FLOW events that occurred
        /// before the FLOW handle was opened cannot be recovered by WinDivert.
        pub fn open_for_process(
            process_id: u32,
            remote_ip: Ipv4Addr,
            remote_port: u16,
        ) -> io::Result<Self> {
            if process_id == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "process ID must be non-zero",
                ));
            }
            if remote_port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "remote port must be non-zero",
                ));
            }
            if remote_ip.is_unspecified() || remote_ip.is_multicast() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "remote IP must be a unicast IPv4 address",
                ));
            }

            let api = WinDivertApi::load()?;
            let flow_filter = format!("processId == {process_id} and (tcp or udp)");
            let flow_handle = Arc::new(api.open_handle(
                &flow_filter,
                LAYER_FLOW,
                FLAG_SNIFF | FLAG_RECV_ONLY,
            )?);

            let active_flows = Arc::new(Mutex::new(HashSet::<FlowTuple>::new()));
            let stop_flow_thread = Arc::new(AtomicBool::new(false));

            let worker_handle = Arc::clone(&flow_handle);
            let worker_flows = Arc::clone(&active_flows);
            let worker_stop = Arc::clone(&stop_flow_thread);
            let flow_thread = thread::Builder::new()
                .name("rustylag-windivert-flow".to_owned())
                .spawn(move || {
                    while !worker_stop.load(Ordering::Relaxed) {
                        let mut address = WinDivertAddress::default();
                        if let Err(error) = worker_handle.receive_flow_event(&mut address) {
                            if worker_stop.load(Ordering::Relaxed)
                                || error.raw_os_error() == Some(232)
                            {
                                break;
                            }
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }

                        let event = address.event();
                        if event != EVENT_FLOW_ESTABLISHED && event != EVENT_FLOW_DELETED {
                            continue;
                        }

                        // SAFETY: the FLOW layer writes the FLOW union member into
                        // WINDIVERT_ADDRESS for each returned flow event.
                        let flow = unsafe { address.data.flow };
                        if flow.process_id != process_id || !matches!(flow.protocol, 6 | 17) {
                            continue;
                        }

                        let (Some(local_address), Some(remote_address)) = (
                            ipv4_from_mapped_words(flow.local_address),
                            ipv4_from_mapped_words(flow.remote_address),
                        ) else {
                            continue;
                        };

                        if remote_address != remote_ip || flow.remote_port != remote_port {
                            continue;
                        }

                        let tuple = FlowTuple {
                            local_address,
                            remote_address,
                            local_port: flow.local_port,
                            remote_port: flow.remote_port,
                            protocol: flow.protocol,
                        };

                        let mut flows = worker_flows
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if event == EVENT_FLOW_ESTABLISHED {
                            flows.insert(tuple);
                        } else {
                            flows.remove(&tuple);
                        }
                    }
                })?;

            let filter = network_filter(remote_ip, remote_port);
            let network_handle = match api.open_handle(&filter, LAYER_NETWORK, 0) {
                Ok(handle) => handle,
                Err(error) => {
                    stop_flow_thread.store(true, Ordering::Relaxed);
                    flow_handle.shutdown_receive();
                    let _ = flow_thread.join();
                    return Err(error);
                }
            };

            Ok(Self {
                process_id,
                remote_ip,
                remote_port,
                network_handle,
                flow_handle,
                active_flows,
                stop_flow_thread,
                flow_thread: Some(flow_thread),
                pending_addresses: HashMap::new(),
                next_context_token: AtomicU64::new(1),
                legacy_context: None,
            })
        }

        pub fn process_id(&self) -> u32 {
            self.process_id
        }

        pub fn remote_endpoint(&self) -> (Ipv4Addr, u16) {
            (self.remote_ip, self.remote_port)
        }

        /// Inject a relayed response into the inbound network path.
        ///
        /// The caller must supply the interface indices for the local adapter
        /// on which the original game flow was established. WinDivert requires
        /// valid interface indices when injecting inbound packets.
        pub fn inject_inbound_response(
            &mut self,
            packet: &[u8],
            context: PacketContext,
            interface_index: u32,
            sub_interface_index: u32,
        ) -> io::Result<usize> {
            if interface_index == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "inbound injection requires a non-zero interface index",
                ));
            }

            let mut address = self.take_context(context)?;
            address.flags &= !ADDRESS_OUTBOUND;
            address.data = WinDivertAddressData {
                network: NetworkData {
                    interface_index,
                    sub_interface_index,
                },
            };
            self.network_handle.send_packet(packet, &address)
        }

        fn take_context(&mut self, context: PacketContext) -> io::Result<WinDivertAddress> {
            self.pending_addresses.remove(&context.token()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "packet context is missing or has already been consumed",
                )
            })
        }

        fn reinject_unchanged(
            &self,
            packet: &[u8],
            address: &WinDivertAddress,
        ) -> io::Result<()> {
            self.network_handle.send_packet(packet, address)?;
            Ok(())
        }

        fn next_token(&mut self) -> u64 {
            loop {
                let token = self.next_context_token.fetch_add(1, Ordering::Relaxed).max(1);
                if !self.pending_addresses.contains_key(&token) {
                    return token;
                }
            }
        }
    }

    impl PacketInterceptor for WinDivertInterceptor {
        fn receive_packet(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let (length, context) = self.receive_packet_with_context(output)?;
            self.legacy_context = Some(context);
            Ok(length)
        }

        fn send_packet(&mut self, packet: &[u8]) -> io::Result<usize> {
            let context = self.legacy_context.take().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "send_packet requires a preceding receive_packet call",
                )
            })?;
            self.send_packet_with_context(packet, context)
        }

        fn receive_packet_with_context(
            &mut self,
            output: &mut [u8],
        ) -> io::Result<(usize, PacketContext)> {
            let mut packet = vec![0_u8; MAX_PACKET_SIZE];

            loop {
                let mut address = WinDivertAddress::default();
                let length = self
                    .network_handle
                    .receive_packet(&mut packet, &mut address)?;
                let Some(tuple) = parse_ipv4_packet_tuple(&packet[..length]) else {
                    self.reinject_unchanged(&packet[..length], &address)?;
                    continue;
                };

                let outbound = address.is_outbound();
                let target_flow = tuple.remote_address(outbound) == self.remote_ip
                    && tuple.remote_port(outbound) == self.remote_port
                    && self
                        .active_flows
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&tuple.flow_tuple(outbound));

                if !target_flow {
                    self.reinject_unchanged(&packet[..length], &address)?;
                    continue;
                }

                if length > output.len() {
                    self.reinject_unchanged(&packet[..length], &address)?;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "packet output buffer is too small; packet was reinjected unchanged",
                    ));
                }

                if self.pending_addresses.len() >= MAX_PENDING_CONTEXTS {
                    self.reinject_unchanged(&packet[..length], &address)?;
                    continue;
                }

                let token = self.next_token();
                output[..length].copy_from_slice(&packet[..length]);
                self.pending_addresses.insert(token, address);
                return Ok((length, PacketContext::new(token)));
            }
        }

        fn send_packet_with_context(
            &mut self,
            packet: &[u8],
            context: PacketContext,
        ) -> io::Result<usize> {
            let address = self.take_context(context)?;
            self.network_handle.send_packet(packet, &address)
        }
    }

    impl Drop for WinDivertInterceptor {
        fn drop(&mut self) {
            self.stop_flow_thread.store(true, Ordering::Relaxed);
            self.flow_handle.shutdown_receive();
            if let Some(worker) = self.flow_thread.take() {
                let _ = worker.join();
            }
        }
    }

    pub use WinDivertInterceptor as PublicWinDivertInterceptor;
}

#[cfg(windows)]
pub use platform::PublicWinDivertInterceptor as WinDivertInterceptor;

#[cfg(not(windows))]
pub struct WinDivertInterceptor;

#[cfg(not(windows))]
impl WinDivertInterceptor {
    pub fn open_for_process(
        _process_id: u32,
        _remote_ip: Ipv4Addr,
        _remote_port: u16,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WinDivert interception is only available on Windows",
        ))
    }
}

#[cfg(not(windows))]
impl rustylag_core::interceptor::PacketInterceptor for WinDivertInterceptor {
    fn receive_packet(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WinDivert interception is only available on Windows",
        ))
    }

    fn send_packet(&mut self, _packet: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WinDivert interception is only available on Windows",
        ))
    }
}

pub fn platform_available() -> bool {
    cfg!(windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        source_port: u16,
        destination_port: u16,
    ) -> Vec<u8> {
        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
        packet
    }

    #[test]
    fn parses_ipv4_udp_tuple() {
        let packet = udp_packet(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 20),
            50_000,
            27_015,
        );
        let tuple = parse_ipv4_packet_tuple(&packet).expect("IPv4 UDP tuple");

        assert_eq!(tuple.source_address, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(tuple.destination_address, Ipv4Addr::new(198, 51, 100, 20));
        assert_eq!(tuple.source_port, 50_000);
        assert_eq!(tuple.destination_port, 27_015);
        assert_eq!(tuple.protocol, 17);
    }

    #[test]
    fn maps_both_packet_directions_to_the_same_flow_tuple() {
        let outbound = PacketTuple {
            source_address: Ipv4Addr::new(192, 0, 2, 10),
            destination_address: Ipv4Addr::new(198, 51, 100, 20),
            source_port: 50_000,
            destination_port: 27_015,
            protocol: 17,
        };
        let inbound = PacketTuple {
            source_address: outbound.destination_address,
            destination_address: outbound.source_address,
            source_port: outbound.destination_port,
            destination_port: outbound.source_port,
            protocol: 17,
        };

        assert_eq!(outbound.flow_tuple(true), inbound.flow_tuple(false));
    }

    #[test]
    fn rejects_non_ipv4_and_non_transport_packets() {
        assert!(parse_ipv4_packet_tuple(&[0; 28]).is_none());

        let mut packet = udp_packet(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(198, 51, 100, 20),
            1000,
            2000,
        );
        packet[9] = 1;
        assert!(parse_ipv4_packet_tuple(&packet).is_none());
    }

    #[test]
    fn rejects_non_initial_fragments() {
        let mut packet = udp_packet(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(198, 51, 100, 20),
            1000,
            2000,
        );
        packet[6] = 0x00;
        packet[7] = 0x01;
        assert!(parse_ipv4_packet_tuple(&packet).is_none());
    }
}
