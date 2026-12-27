use clap::Parser;
use rustylag_core::{Frame, FrameKind};
use std::{error::Error, net::SocketAddr};
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "rustylag-relay", about = "RustyLag local UDP probe relay")]
struct Args {
    /// Local address to listen on. Unauthenticated builds are restricted to loopback.
    #[arg(long, default_value = "127.0.0.1:7788")]
    bind: SocketAddr,

    /// Echo DATA frames for local protocol tests. This is not game-server forwarding.
    #[arg(long, default_value_t = false)]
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
    info!(address = %socket.local_addr()?, "RustyLag probe relay listening");
    if args.echo_data {
        warn!("DATA echo mode is for local testing only; it does not forward game traffic");
    }

    run(socket, args.echo_data).await?;
    Ok(())
}

async fn run(socket: UdpSocket, echo_data: bool) -> std::io::Result<()> {
    let mut input = vec![0_u8; 65_535];

    loop {
        let (length, peer) = socket.recv_from(&mut input).await?;
        let frame = match Frame::decode(&input[..length]) {
            Ok(frame) => frame,
            Err(error) => {
                debug!(%peer, %error, "discarding malformed frame");
                continue;
            }
        };

        let response_kind = match frame.kind {
            FrameKind::Probe => FrameKind::ProbeAck,
            FrameKind::Data if echo_data => FrameKind::Data,
            FrameKind::Data => {
                debug!(%peer, session_id = frame.session_id, "DATA received; forwarding is not enabled in this milestone");
                continue;
            }
            FrameKind::ProbeAck => {
                debug!(%peer, "unexpected probe acknowledgement received by relay");
                continue;
            }
        };

        let response = Frame::new(
            response_kind,
            frame.session_id,
            frame.sequence,
            frame.payload,
        )
        .encode();

        if let Err(error) = socket.send_to(response.as_ref(), peer).await {
            warn!(%peer, %error, "failed to send relay response");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test]
    async fn mock_client_receives_probe_ack_and_optional_data_echo() {
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.expect("relay bind");
        let relay_address = relay_socket.local_addr().expect("relay address");
        let relay_task = tokio::spawn(run(relay_socket, true));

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
}
