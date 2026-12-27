# RustyLag Android shell

This is the first runnable Android shell milestone. It is a native Kotlin app with a foreground VpnService and a JNI bridge into the Rust interceptor crate.

## Current behavior

- Requests Android's user-approved VPN permission.
- Starts a foreground VpnService.
- Establishes a TUN interface without adding any routes or allowed applications.
- Detaches the TUN descriptor and transfers ownership to the Rust library.
- Closes the Rust-owned descriptor when the service stops.
- Exposes JNI functions to configure one IPv4 UDP game endpoint, encapsulate matching TUN packets into RustyLag DATA frames, and reconstruct inbound DATA frames into reversed UDP/IP packets.

This is a packet-processing bridge milestone, not yet an active relay tunnel. **No game traffic is routed or forwarded.** The service intentionally adds no routes so it does not black-hole a selected game's connection while the relay socket worker, app selection, and secure remote transport are unfinished.

The native library packages ARM64 Android builds. Its JNI bridge exposes non-blocking packet read/write calls plus the shared Rust flow/session table. nativeEncodePacket returns a DATA frame only for IPv4 UDP packets matching the configured remote IPv4 address and port. nativeDecodeFrame accepts only DATA frames belonging to an active session and suppresses duplicate response sequences.

## Build

From the repository root, with Android SDK/NDK, Java 17, Rust stable, and cargo-ndk installed:

~~~sh
rustup target add aarch64-linux-android
cargo ndk -t arm64-v8a -o apps/android-shell/app/src/main/jniLibs build -p rustylag-interceptor-android --release
gradle -p apps/android-shell :app:assembleDebug
~~~

Install the generated debug APK on an ARM64 Android device. Open RustyLag, tap **Run adapter check**, approve Android's VPN prompt, and check the persistent notification. Tap **Stop** to release the Rust-owned descriptor.

The GitHub Actions Android job builds the ARM64 Rust shared library and packages the Android app.
