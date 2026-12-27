# RustyLag Android shell

This is an early native Kotlin app with a foreground VpnService and a JNI bridge into the Rust interceptor crate.

## Current behavior

- Requests Android's user-approved VPN permission.
- Accepts one game-server IPv4 address and UDP port.
- Starts a foreground VpnService.
- Establishes a TUN interface without adding routes or allowed applications.
- Detaches the TUN descriptor and transfers ownership to the Rust library.
- Configures the endpoint filter in the shared Rust flow/session layer.
- Closes the Rust-owned descriptor when the service stops.

This is a configuration and packet-processing bridge milestone, not yet an active relay tunnel. **No game traffic is routed or forwarded.** The service intentionally adds no routes so it does not black-hole other game protocols or device traffic while app selection and the relay socket worker are unfinished.

The native library packages ARM64 Android builds. Its JNI bridge exposes non-blocking packet read/write calls plus the shared Rust flow/session table. nativeEncodePacket returns a DATA frame only for IPv4 UDP packets matching the configured remote IPv4 address and port. nativeDecodeFrame accepts only DATA frames belonging to an active session and suppresses duplicate response sequences.

## Build

From the repository root, with Android SDK/NDK, Java 17, Rust stable, and cargo-ndk installed:

~~~sh
rustup target add aarch64-linux-android
cargo ndk -t arm64-v8a -o apps/android-shell/app/src/main/jniLibs build -p rustylag-interceptor-android --release
gradle -p apps/android-shell :app:assembleDebug
~~~

Install the generated debug APK on an ARM64 Android device. Open RustyLag, enter the game's IPv4 address and UDP port, tap **Configure adapter**, approve Android's VPN prompt, and check the persistent notification. Tap **Stop** to release the Rust-owned descriptor.

The GitHub Actions Android job builds the ARM64 Rust shared library and packages the Android app.
