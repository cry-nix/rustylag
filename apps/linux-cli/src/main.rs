mod flow;
mod routing;

use clap::Parser;
use flow::FlowTable;
use routing::RoutingGuard;
use rustylag_core::{
    interceptor::PacketInterceptor,
    ipv4_udp::UdpIpv4Packet,
    telemetry::Telemetry,
    Frame,
    FrameKind,
};
use rustylag_interceptor_linux::TunDevice;
use std::{
    error::Error,
    fs::File,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::unix::AsyncFd,
    net::UdpSocket,
    sync::{mpsc, Mutex},
    task::JoinHandle,
    time::{interval, MissedTickBehavior, Instant},
};
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

const MAX_PACKET_SIZE: usize = 65_535;
const TUN_MTU: u16 = 1_400;
const PROBE_SESSION_ID: u64 = 0x5255_5354_594c_4147;

#[derive(Debug, Parser)]
#[command(
    name = "rustylag-linux",
    about = "Route one UID's selected IPv4 UDP game endpoint through a RustyLag relay"
)]
struct Args {
    /// UID that owns the game process sockets. Use a dedicated non-root account.
    #[arg(long)]
    uid: u32,

    /// IPv4 address of the selected game server.
    #[arg(long)]
    game_ip: Ipv4Addr,

    /// UDP port of the selected game server.
    #[arg(long)]
    game_port: u16,

    /// RustyLag relay address.
    #[arg(long, default_value = "127.0.0.1:7788")]
    relay: SocketAddr,

    /// TUN interface name.
    #[arg(long, default_value = "rustylag0")]
    tun_name: String,

    /// Local TUN IPv4 address and prefix.
    #[arg(long, default_value = "10.77.0.1/32")]
    tun_address: String,

    /// Print the exact routing plan without changing the system.
    #[arg(long, default_value_t = false)]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args = Args::parse();
    if args.game_port == 0 {
        return Err("game port must be between 1 and 65535".into());
    }
    if args.tun_name.is_empty() || args.tun_name.len() > 15 {
        return Err("TUN interface name must contain 1 to 15 bytes".into());
    }

    if args.dry_run {
        RoutingGuard::print_plan(
            &args.tun_name,
            &args.tun_address,
            args.game_ip,
            args.game_port,
            args.uid,
            TUN_MTU,
        );
        return Ok(());
    }

    let session_seed = random_session_seed()?;
    let tun_device = TunDevice::create(&args.tun_name)?;
    let tun = Arc::new(AsyncFd::new(tun_device)?);

    let _routing = RoutingGuard::install(
        &args.tun_name,
        &args.tun_address,
        args.game_ip,
        args.game_port,
        args.uid,
        TUN_MTU,
    )?;

    let relay_socket = UdpSocket::bind("0.0.0.0:0").await?;
    relay_socket.connect(args.relay).await?;
    let relay_socket = Arc::new(relay_socket);

    info!(
        uid = args.uid,
        game_ip = %args.game_ip,
        game_port = args.game_port,
        relay = %args.relay,
        tun = %args.tun_name,
        "RustyLag Linux UDP route active"
    );
    info!("Only IPv4 UDP packets matching the configured UID, address, and port are selected.");

    let flows = Arc::new(Mutex::new(FlowTable::new(session_seed)));
    let probes = Arc::new(Mutex::new(ProbeTracker::default()));
    let (reply_tx, reply_rx) = mpsc::channel::<Vec<u8>>(512);

    let tun_reader = tokio::spawn(read_tun_packets(
        Arc::clone(&tun),
        Arc::clone(&relay_socket),
        Arc::clone(&flows),
        args.game_ip,
        args.game_port,
    ));
    let relay_reader = tokio::spawn(read_relay_packets(
        Arc::clone(&relay_socket),
        Arc::clone(&flows),
        Arc::clone(&probes),
        reply_tx,
    ));
    let tun_writer = tokio::spawn(write_tun_packets(Arc::clone(&tun), reply_rx));
    let probe_task = tokio::spawn(run_probes(
        Arc::clone(&relay_socket),
        Arc::clone(&probes),
    ));

    tokio::select! {
        result = wait_for_task(tun_reader) => {
            warn!(result = %result, "TUN reader stopped");
        }
        result = wait_for_task(relay_reader) => {
            warn!(result = %result, "relay reader stopped");
        }
        result = wait_for_task(tun_writer) => {
            warn!(result = %result, "TUN writer stopped");
        }
        result = wait_for_task(probe_task) => {
            warn!(result = %result, "probe task stopped");
        }
        result = tokio::signal::ctrl_c() => {
            result?;
            info!("shutting down RustyLag route");
        }
    }

    drop(tun);
    drop(_routing);
    Ok(())
}

async fn wait_for_task<T>(mut task: JoinHandle<T>) -> Result<(), String> {
    match (&mut task).await {
        Ok(_) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn random_session_seed() -> io::Result<u64> {
    let mut bytes = [0_u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes).max(1))
}

struct ProbeTracker {
    next_sequence: u32,
    pending: std::collections::HashMap<u32, Instant>,
    telemetry: Telemetry,
}

impl Default for ProbeTracker {
    fn default() -> Self {
        Self {
            next_sequence: 0,
            pending: std::collections::HashMap::new(),
            telemetry: Telemetry::default(),
        }
    }
}

async fn read_tun_packets(
    tun: Arc<AsyncFd<TunDevice>>,
    relay: Arc<UdpSocket>,
    flows: Arc<Mutex<FlowTable>>,
    game_ip: Ipv4Addr,
    game_port: u16,
) -> io::Result<()> {
    loop {
        let packet = loop {
            let mut readiness = tun.readable().await?;
            let mut buffer = vec![0_u8; MAX_PACKET_SIZE];
            match readiness.try_io(|inner| {
                let length = inner.get_ref().receive_packet(&mut buffer)?;
                buffer.truncate(length);
                Ok(buffer)
            }) {
                Ok(Ok(packet)) => break packet,
                Ok(Err(error)) => return Err(error),
                Err(_) => continue,
            }
        };

        let udp_packet = match UdpIpv4Packet::parse(&packet) {
            Ok(packet) => packet,
            Err(error) => {
                debug!(%error, "ignoring unsupported packet from TUN");
                continue;
            }
        };

        if udp_packet.destination != game_ip || udp_packet.destination_port != game_port {
            debug!("ignoring packet outside configured game endpoint");
            continue;
        }

        let payload = udp_packet.payload.to_vec();
        let Some((session_id, sequence)) = flows.lock().await.prepare_outbound(&udp_packet) else {
            warn!("active client flow limit reached; dropping packet");
            continue;
        };

        let frame = Frame::new(FrameKind::Data, session_id, sequence, &payload).encode();
        relay.send(frame.as_ref()).await?;
    }
}

async fn read_relay_packets(
    relay: Arc<UdpSocket>,
    flows: Arc<Mutex<FlowTable>>,
    probes: Arc<Mutex<ProbeTracker>>,
    reply_tx: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut buffer = vec![0_u8; MAX_PACKET_SIZE];

    loop {
        let length = relay.recv(&mut buffer).await?;
        let frame = match Frame::decode(&buffer[..length]) {
            Ok(frame) => frame,
            Err(error) => {
                debug!(%error, "discarding malformed relay frame");
                continue;
            }
        };

        match frame.kind {
            FrameKind::ProbeAck if frame.session_id == PROBE_SESSION_ID => {
                let mut tracker = probes.lock().await;
                if let Some(started) = tracker.pending.remove(&frame.sequence) {
                    tracker.telemetry.record_probe_result(started.elapsed());
                }
            }
            FrameKind::Data => {
                let packet = flows.lock().await.prepare_inbound(
                    frame.session_id,
                    frame.sequence,
                    frame.payload,
                );
                if let Some(packet) = packet {
                    if reply_tx.send(packet).await.is_err() {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "TUN writer channel closed",
                        ));
                    }
                }
            }
            FrameKind::Probe | FrameKind::ProbeAck => {
                debug!(kind = ?frame.kind, "ignoring unexpected relay frame");
            }
        }
    }
}

async fn write_tun_packets(
    tun: Arc<AsyncFd<TunDevice>>,
    mut replies: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    while let Some(packet) = replies.recv().await {
        let mut offset = 0;
        while offset < packet.len() {
            let mut readiness = tun.writable().await?;
            match readiness.try_io(|inner| {
                inner.get_ref().send_packet(&packet[offset..])
            }) {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TUN write returned zero bytes",
                    ));
                }
                Ok(Ok(written)) => offset += written,
                Ok(Err(error)) => return Err(error),
                Err(_) => continue,
            }
        }
    }
    Ok(())
}

async fn run_probes(
    relay: Arc<UdpSocket>,
    probes: Arc<Mutex<ProbeTracker>>,
) -> io::Result<()> {
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut report_timer = interval(Duration::from_secs(5));
    report_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = timer.tick() => {
                let mut tracker = probes.lock().await;
                let sequence = tracker.next_sequence;
                tracker.next_sequence = tracker.next_sequence.wrapping_add(1);

                tracker.pending.retain(|_, started| started.elapsed() < Duration::from_secs(30));
                if tracker.pending.len() >= 32 {
                    continue;
                }

                tracker.telemetry.record_probe_sent();
                tracker.pending.insert(sequence, Instant::now());
                let frame = Frame::new(FrameKind::Probe, PROBE_SESSION_ID, sequence, &[]).encode();
                if let Err(error) = relay.send(frame.as_ref()).await {
                    tracker.pending.remove(&sequence);
                    return Err(error);
                }
            }
            _ = report_timer.tick() => {
                let snapshot = probes.lock().await.telemetry.snapshot();
                info!(
                    relay_rtt_ms = format_args!("{:.2}", snapshot.average_rtt_ms),
                    jitter_ms = format_args!("{:.2}", snapshot.jitter_ms),
                    packet_loss_percent = format_args!("{:.2}", snapshot.packet_loss_percent),
                    probes_sent = snapshot.probes_sent,
                    probes_received = snapshot.probes_received,
                    "relay telemetry"
                );
            }
        }
    }
}
