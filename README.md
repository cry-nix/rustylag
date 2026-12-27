# RustyLag

A free, open-source, cross-platform network-routing experiment written in Rust.

RustyLag is intended to measure and compare direct and relayed paths for selected applications. It is an experimental MVP, not a production game-traffic optimizer.

## Workspace

- crates/core: packet framing, UDP flow/session management, sequence deduplication, IPv4 UDP packet codec, telemetry, and shared interceptor interface.
- crates/relay-server: local UDP probe relay and fixed-upstream UDP datagram forwarding.
- crates/interceptor-linux: Linux TUN device creation through /dev/net/tun.
- crates/interceptor-windows: Windows WinDivert adapter using FLOW PID events matched to narrowly filtered NETWORK packets.
- crates/interceptor-android: Android VpnService descriptor adapter with a minimal JNI ownership bridge.
- apps/linux-cli: Linux per-UID, per-game-endpoint UDP tunnel client.
- apps/desktop-ui: desktop control-surface scaffold.
- apps/android-shell: runnable Kotlin VpnService adapter-check app.

## Requirements

- Rust stable with Edition 2024 support.
- Linux kernel with TUN support, iproute2 (ip), and nftables (nft).
- Root privileges or equivalent CAP_NET_ADMIN privileges to create a TUN interface and configure routes/firewall rules.
- A dedicated non-root UID for the game process.
- For Android app builds: Java 17, Android SDK/NDK, Gradle 8.9, Rust stable, and cargo-ndk.

## Linux UDP MVP

This milestone supports one exact IPv4 UDP destination (address + port) for sockets owned by one UID. It does not transparently intercept TCP, IPv6, fragments, or other game endpoints.

Build and test:

~~~sh
cargo test --workspace --all-targets
cargo run -p rustylag-linux -- --uid 1001 --game-ip 203.0.113.10 --game-port 27015 --relay 127.0.0.1:7788 --dry-run
~~~

The dry-run command prints the planned ip and nft changes without modifying the host.

Start the relay on the relay machine with the exact game server endpoint:

~~~sh
cargo run -p rustylag-relay -- --bind 127.0.0.1:7788 --upstream 203.0.113.10:27015
~~~

For a remote relay, the relay must bind to an appropriately protected interface and the tunnel protocol needs authentication/encryption first. This repository intentionally refuses non-loopback relay binds until that work is complete.

After starting the local relay, start the Linux client as root:

~~~sh
sudo cargo run -p rustylag-linux -- \
  --uid 1001 \
  --game-ip 203.0.113.10 \
  --game-port 27015 \
  --relay 127.0.0.1:7788
~~~

Launch the game under the selected dedicated non-root UID. The nftables output rule marks only IPv4 UDP packets matching that UID, destination address, and destination port. An fwmark policy rule looks up a dedicated routing table containing only the selected game-server /32 route. Other UIDs and other destinations continue through the normal routing rules.

On shutdown (Ctrl+C), the client removes its nftables table, policy rule, route, TUN address, and link state. Do not run another firewall manager that reuses the same inet rustylag nftables table concurrently.

## Android adapter check

The Android app requests user-approved VPN permission, starts a foreground VpnService, establishes a TUN interface with no routes, and transfers the detached descriptor into the Rust library through JNI. Stopping the service releases the Rust-owned descriptor.

This validates the Android-to-Rust descriptor ownership path only. No Android app traffic is routed or forwarded yet; the app deliberately adds no routes or allowed applications so it cannot black-hole game traffic while the packet data plane is unfinished.

Build the ARM64 Android shared library and debug APK:

~~~sh
rustup target add aarch64-linux-android
cargo ndk -t arm64-v8a -o apps/android-shell/app/src/main/jniLibs build -p rustylag-interceptor-android --release
gradle -p apps/android-shell :app:assembleDebug
~~~

See apps/android-shell/README.md for install and smoke-test steps.

## Relay command

For a local protocol echo test:

~~~sh
cargo run -p rustylag-relay -- --bind 127.0.0.1:7788 --echo-data
~~~

For fixed-upstream UDP forwarding:

~~~sh
cargo run -p rustylag-relay -- --bind 127.0.0.1:7788 --upstream 203.0.113.10:27015
~~~

The current relay accepts loopback bind addresses only. It is intentionally not an open proxy.

## Protocol

Every datagram starts with a 16-byte header:

| Offset | Width | Field |
|---:|---:|---|
| 0 | 2 | Magic bytes RL |
| 2 | 1 | Protocol version |
| 3 | 1 | Frame kind: DATA, PROBE, PROBE_ACK |
| 4 | 8 | Session ID (big-endian) |
| 12 | 4 | Sequence number (big-endian) |
| 16 | variable | Payload |

DATA payloads in this MVP contain the original UDP payload. The client tracks each original IPv4/UDP five-tuple by a random session ID and reconstructs the response IP/UDP packet when a DATA frame returns. Flow/session allocation, sequence tracking, duplicate suppression, and packet reconstruction now live in crates/core so platform adapters can reuse the same behavior.

## Telemetry

The Linux client sends one-second relay probes and reports smoothed relay RTT, jitter, cumulative probe loss, sent probes, and received probes every five seconds. These are relay-path measurements. A trustworthy direct-vs-relayed comparison requires a game-compatible direct probe or a separate echo endpoint; the client does not invent a direct ping measurement.

## Current implementation status

### Implemented

- Shared protocol framing and validation.
- Shared UDP flow/session tracking and per-flow sequence numbers.
- Bounded sequence deduplication.
- IPv4 UDP packet parsing and response-packet construction with checksums.
- RTT, jitter, and packet-loss calculations.
- Loopback UDP probe relay.
- Fixed-upstream UDP forwarding sessions with queue bounds and idle timeout.
- Linux TUN creation and an AsyncFd packet loop.
- Exact UID + IPv4 destination + UDP port selection via nftables output marking and fwmark routing.
- Flow/session mapping and duplicate response suppression.
- Linux relay RTT/jitter/loss reporting.
- Dry-run routing plan and automatic routing cleanup on normal shutdown.
- Windows WinDivert FLOW-to-NETWORK adapter with per-packet reinjection context.
- Android Kotlin VpnService, foreground notification, JNI TUN-descriptor ownership transfer, non-blocking packet read/write, and shared-core UDP frame encode/decode methods.
- Linux unit and loopback integration tests.

### Windows adapter (initial capture milestone)

The Windows adapter uses WinDivert FLOW events to learn a process ID and its network 5-tuple, then matches those tuples against packets captured at the NETWORK layer. The NETWORK layer itself does not expose a PID.

The adapter is scoped to one IPv4 remote address and port and accepts both UDP and TCP flows. It passes packets from other processes that happen to contact that same endpoint straight back into the network stack. Start the adapter before launching the game, because WinDivert does not replay flow events that were created before its FLOW handle opened.

Requirements:
- Windows 10 or newer and administrator privileges.
- The WinDivert DLL and matching driver SYS file available to the application at runtime.
- WinDivert is dual-licensed LGPL-3.0 or GPL-2.0; RustyLag loads it as a separately loaded LGPL component. The Rust dynamic-loader dependency is MIT/Apache-2.0.

This is a capture/reinjection adapter, not yet a complete Windows relay client. The caller must preserve each returned PacketContext and provide valid interface indices when injecting a new inbound response. IPv6, TCP stream handling, and game-flow tunneling are not implemented by this adapter milestone.

### Not implemented yet

- Full Windows TCP stream tunneling and end-to-end relay integration.
- Android protected relay-socket worker, per-application selection/routing, and end-to-end packet forwarding.
- IPv6 game traffic and fragmented IPv4 packets.
- Linux cgroup/eBPF process attachment or a built-in game launcher.
- Multipath routing/redundancy and congestion control.
- Authenticated/encrypted relay transport and public VPS operation.
- Desktop graphical UI and live IPC telemetry.
- Independent direct-path comparison.

Do not expose the relay to the public internet or use this build for competitive game sessions yet.

## Development plan

1. Establish the shared protocol and local relay foundation.
2. Add a constrained Linux UDP tunnel and per-UID routing.
3. Complete the Windows adapter.
4. Connect Android VpnService to the Rust packet loop and relay.
5. Add secure transport, multipath controls, desktop UI, and cross-platform integration tests.

## License

RustyLag is licensed under the MIT License. See LICENSE.
