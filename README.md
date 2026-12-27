# RustyLag

A free, open-source, cross-platform network-routing experiment written in Rust.

RustyLag is intended to measure and compare direct and relayed paths for selected applications. It is not yet a production game-traffic optimizer.

## Workspace

- crates/core: packet framing, sequence deduplication, telemetry, and the shared interceptor trait.
- crates/relay-server: local UDP probe relay and optional DATA echo for tests.
- crates/interceptor-linux: Linux TUN device creation using the native /dev/net/tun interface.
- crates/interceptor-windows: Windows adapter scaffold.
- crates/interceptor-android: Android VpnService descriptor adapter scaffold.
- apps/desktop-ui: desktop control-surface scaffold.
- apps/android-shell: planned Kotlin shell notes.

## Requirements

- Rust stable with Edition 2024 support.
- Linux TUN access for the Linux adapter. Creating a TUN interface normally requires CAP_NET_ADMIN or suitable privileges.

## Build and test

~~~sh
cargo test --workspace
cargo run -p rustylag-relay -- --bind 127.0.0.1:7788
~~~

For a local protocol echo test:

~~~sh
cargo run -p rustylag-relay -- --bind 127.0.0.1:7788 --echo-data
~~~

The relay accepts loopback bind addresses only. It deliberately refuses public interfaces because this milestone does not yet authenticate or encrypt relay sessions.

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

DATA payloads are reserved for original IP packets. The destination remains in the IP packet rather than being repeated in the tunnel header.

## Current implementation status

### Implemented in milestone 1
- Explicit frame encode/decode with malformed-frame validation.
- 16-byte fixed protocol header.
- Bounded sequence deduplication with reordering and sequence-wrap handling.
- RTT, smoothed average RTT, jitter, and probe-loss calculations.
- Loopback UDP PROBE/PROBE_ACK relay.
- Optional local DATA echo mode and a mock-client relay test.
- Linux TUN interface creation primitive.

### Not implemented yet
- Actual forwarding of arbitrary game UDP/TCP traffic.
- Authenticated/encrypted relay transport and public VPS operation.
- Linux cgroup/eBPF process selection and policy-routing lifecycle.
- Windows WinDivert process interception and reinjection.
- Android Kotlin VpnService app, package selection, and JNI/UniFFI bindings.
- Multipath scheduling, redundant delivery at the network edge, and congestion control.
- Desktop graphical UI and live IPC telemetry.

The relay is intentionally not an open proxy. Do not expose this milestone's relay to the public internet.

## Development plan

1. Complete the protocol and relay foundation.
2. Implement and test Linux and Windows process-scoped interception.
3. Connect Android VpnService to the Rust packet loop.
4. Build the desktop UI and Android shell.
5. Add authenticated transport, deployment tooling, and end-to-end network tests.

## License

RustyLag is licensed under the MIT License. See LICENSE.
