use bytes::Bytes;
use clap::Parser;
use rustylag_core::{Frame, FrameKind};
use std::{
    collections::HashMap,
    error::Error,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{sleep, Instant},
};
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

const MAX_ACTIVE_SESSIONS: usize = 1_024;
const SESSION_QUEUE_CAPACITY: usize = 256;
const MAX_DATAGRAM_SIZE: usize = 65_535;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

type SessionKey = (u64, SocketAddr);

#[derive(Debug, Parser)]
#[command(name = "rustylag-relay", about = "RustyLag local UDP probe and datagram relay")]
struct Args {
    /// Local address to listen on. Unauthenticated builds are restricted to loopback.
    #[arg(long, default_value = "127.0.0.1:7788")]
    bind: SocketAddr,

    /// Fixed game-server UDP endpoint for DATA frames.
    #[arg(long, conflicts_with = "echo_data", value_name = "HOST:PORT")]
    upstream: Option<SocketAddr>,

    /// Echo DATA frames instead of forwarding them. Intended for local protocol tests.
    #[arg(long, default_value_t = false, conflicts_with = "upstream")]
    echo_data: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args = Args::parse();
    if !args.bind.ip().is_loopback() {
        return Err(
            "refusing a non-loopback bind: public relay access requires authenticated transport"
                .into(),
        );
    }

    let socket = UdpSocket::bind(args.bind).await?;
    info!(address = %socket.local_addr()?, "RustyLag relay listening");

    if let Some(upstream) = args.upstream {
        info!(%upstream, "fixed UDP upstream configured");
    }
    if args.echo_data {
        warn!("DATA echo mode is for local tests; it is not game-server forwarding");
    }

    run(socket, args.upstream, args.echo_data).await?;
    Ok(())
}

async fn run(
    socket: UdpSocket,
    upstream_address: Option<SocketAddr>,
    echo_data: bool,
) -> std::io::Result<()> {
    let relay_socket = Arc::new(socket);
    let mut sessions: HashMap<SessionKey, mpsc::Sender<Bytes>> = HashMap::new();
    let mut input = vec![0_u8; MAX_DATAGRAM_SIZE];

    loop {
        let (length, peer) = relay_socket.recv_from(&mut input).await?;
        let frame = match Frame::decode(&input[..length]) {
            Ok(frame) => frame,
            Err(error) => {
                debug!(%peer, %error, "discarding malformed frame");
                continue;
            }
        };

        prune_closed_sessions(&mut sessions);

        match frame.kind {
            FrameKind::Probe => {
                let response = Frame::new(
                    FrameKind::ProbeAck,
                    frame.session_id,
                    frame.sequence,
                    frame.payload,
                )
                .encode();

                if let Err(error) = relay_socket.send_to(response.as_ref(), peer).await {
                    warn!(%peer, %error, "failed to send probe acknowledgement");
                }
            }
            FrameKind::ProbeAck => {
                debug!(%peer, "unexpected probe acknowledgement received by relay");
            }
            FrameKind::Data if echo_data => {
                let response = Frame::new(
                    FrameKind::Data,
                    frame.session_id,
                    frame.sequence,
                    frame.payload,
                )
                .encode();

                if let Err(error) = relay_socket.send_to(response.as_ref(), peer).await {
                    warn!(%peer, %error, "failed to echo data frame");
                }
            }
            FrameKind::Data => {
                let Some(upstream_address) = upstream_address else {
                    debug!(
                        %peer,
                        session_id = frame.session_id,
                        "DATA received without an upstream; dropping"
                    );
                    continue;
                };

                let key = (frame.session_id, peer);
                let sender = match get_or_create_session(
                    &mut sessions,
                    &relay_socket,
                    key,
                    upstream_address,
                )
                .await
                {
                    Ok(Some(sender)) => sender,
                    Ok(None) => {
                        warn!(%peer, "active relay session limit reached");
                        continue;
                    }
                    Err(error) => {
                        warn!(%peer, %error, "could not create UDP forwarding session");
                        continue;
                    }
                };

                let payload = Bytes::copy_from_slice(frame.payload);
                match sender.try_send(payload) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        warn!(%peer, "forwarding queue full; dropping UDP datagram");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        sessions.remove(&key);
                        debug!(%peer, "removed expired forwarding session");
                    }
                }
            }
        }
    }
}

fn prune_closed_sessions(sessions: &mut HashMap<SessionKey, mpsc::Sender<Bytes>>) {
    sessions.retain(|_, sender| !sender.is_closed());
}

async fn get_or_create_session(
    sessions: &mut HashMap<SessionKey, mpsc::Sender<Bytes>>,
    relay_socket: &Arc<UdpSocket>,
    key: SessionKey,
    upstream_address: SocketAddr,
) -> std::io::Result<Option<mpsc::Sender<Bytes>>> {
    if let Some(sender) = sessions.get(&key) {
        if !sender.is_closed() {
            return Ok(Some(sender.clone()));
        }
    }
    sessions.remove(&key);

    if sessions.len() >= MAX_ACTIVE_SESSIONS {
        return Ok(None);
    }

    let bind_address = match upstream_address.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let upstream_socket = UdpSocket::bind(bind_address).await?;
    upstream_socket.connect(upstream_address).await?;

    let (sender, receiver) = mpsc::channel(SESSION_QUEUE_CAPACITY);
    let relay_socket = Arc::clone(relay_socket);
    tokio::spawn(forward_udp_session(
        key.0,
        key.1,
        relay_socket,
        upstream_socket,
        receiver,
    ));

    sessions.insert(key, sender.clone());
    Ok(Some(sender))
}

async fn forward_udp_session(
    session_id: u64,
    client: SocketAddr,
    relay_socket: Arc<UdpSocket>,
    upstream_socket: UdpSocket,
    mut outbound: mpsc::Receiver<Bytes>,
) {
    let mut response_buffer = vec![0_u8; MAX_DATAGRAM_SIZE];
    let mut response_sequence = 0_u32;
    let mut idle_timer = Box::pin(sleep(SESSION_IDLE_TIMEOUT));

    loop {
        tokio::select! {
            packet = outbound.recv() => {
                let Some(packet) = packet else {
                    break;
                };

                match upstream_socket.send(packet.as_ref()).await {
                    Ok(_) => {
                        idle_timer
                            .as_mut()
                            .reset(Instant::now() + SESSION_IDLE_TIMEOUT);
                    }
                    Err(error) => {
                        warn!(%client, %error, "failed to forward UDP datagram upstream");
                    }
                }
            }
            received = upstream_socket.recv(&mut response_buffer) => {
                match received {
                    Ok(length) => {
                        let response = Frame::new(
                            FrameKind::Data,
                            session_id,
                            response_sequence,
                            &response_buffer[..length],
                        )
                        .encode();
                        response_sequence = response_sequence.wrapping_add(1);

                        if let Err(error) = relay_socket.send_to(response.as_ref(), client).await {
                            warn!(%client, %error, "failed to return UDP response to client");
                        }

                        idle_timer
                            .as_mut()
                            .reset(Instant::now() + SESSION_IDLE_TIMEOUT);
                    }
                    Err(error) => {
                        warn!(%client, %error, "upstream UDP socket failed");
                        break;
                    }
                }
            }
            _ = &mut idle_timer => {
                debug!(%client, session_id, "closing idle UDP forwarding session");
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    async fn mock_client_receives_probe_ack_and_optional_data_echo() {
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay bind");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let relay_task = tokio::spawn(run(relay_socket, None, true));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let mut buffer = [0_u8; 2048];

        let probe = Frame::new(FrameKind::Probe, 99, 7, b"probe-token").encode();
        client
            .send_to(probe.as_ref(), relay_address)
            .await
            .expect("send probe");

        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("probe response timeout")
            .expect("receive probe response");
        {
            let response = Frame::decode(&buffer[..length]).expect("decode probe response");
            assert_eq!(response.kind, FrameKind::ProbeAck);
            assert_eq!(response.session_id, 99);
            assert_eq!(response.sequence, 7);
            assert_eq!(response.payload, b"probe-token");
        }

        let data = Frame::new(FrameKind::Data, 99, 8, b"mock-game-datagram").encode();
        client
            .send_to(data.as_ref(), relay_address)
            .await
            .expect("send data");

        let (length, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("data response timeout")
            .expect("receive data response");
        let response = Frame::decode(&buffer[..length]).expect("decode data response");
        assert_eq!(response.kind, FrameKind::Data);
        assert_eq!(response.payload, b"mock-game-datagram");

        relay_task.abort();
    }

    #[test]
    fn closed_sessions_are_removed_before_capacity_checks() {
        let mut sessions = HashMap::new();
        let key = (
            77,
            "127.0.0.1:40000".parse::<SocketAddr>().expect("client address"),
        );
        let (sender, receiver) = mpsc::channel(1);
        sessions.insert(key, sender);
        drop(receiver);

        prune_closed_sessions(&mut sessions);

        assert!(sessions.is_empty());
    }

    #[tokio::test]
    async fn forwards_data_to_mock_game_server_and_returns_response() {
        let mock_game = UdpSocket::bind("127.0.0.1:0").await.expect("game bind");
        let game_address = mock_game.local_addr().expect("game address");

        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay bind");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let relay_task = tokio::spawn(run(relay_socket, Some(game_address), false));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let packet = Frame::new(FrameKind::Data, 123, 1, b"mock-game-request").encode();
        client
            .send_to(packet.as_ref(), relay_address)
            .await
            .expect("send tunneled request");

        let mut game_buffer = [0_u8; 2048];
        let (game_length, game_peer) =
            timeout(Duration::from_secs(2), mock_game.recv_from(&mut game_buffer))
                .await
                .expect("mock game request timeout")
                .expect("receive mock game request");
        assert_eq!(&game_buffer[..game_length], b"mock-game-request");

        mock_game
            .send_to(b"mock-game-response", game_peer)
            .await
            .expect("send mock game response");

        let mut client_buffer = [0_u8; 2048];
        let (client_length, _) =
            timeout(Duration::from_secs(2), client.recv_from(&mut client_buffer))
                .await
                .expect("tunneled response timeout")
                .expect("receive tunneled response");
        let response = Frame::decode(&client_buffer[..client_length])
            .expect("decode tunneled response");
        assert_eq!(response.kind, FrameKind::Data);
        assert_eq!(response.session_id, 123);
        assert_eq!(response.payload, b"mock-game-response");

        relay_task.abort();
    }
}
