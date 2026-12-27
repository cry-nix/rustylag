# RustyLag Android shell

This is the first runnable Android shell milestone. It is a native Kotlin app with a foreground VpnService and a small JNI bridge into the Rust interceptor crate.

## Current behavior

- Requests Android's user-approved VPN permission.
- Starts a foreground VpnService.
- Establishes a TUN interface without adding any routes or allowed applications.
- Detaches the TUN descriptor and transfers ownership to the Rust library.
- Closes the Rust-owned descriptor when the service stops.

This is an adapter/ownership smoke test only. **No game traffic is routed or forwarded yet.** The service intentionally adds no routes so it does not black-hole a selected game's connection while the data plane is unfinished.

The native library currently packages ARM64 Android builds. Its JNI bridge exposes non-blocking packet read/write calls for a worker-thread data plane. nativeReadPacket returns a packet length, 0 when no packet is ready, or -1 on error. nativeWritePacket returns the number of bytes written, 0 when not ready, or -1 on error. A close call removes the native handle. The app does not start a packet worker or forward packets yet.

## Build

From the repository root, with Android SDK/NDK, Java 17, Rust stable, and cargo-ndk installed:

~~~sh
rustup target add aarch64-linux-android
cargo ndk -t arm64-v8a -o apps/android-shell/app/src/main/jniLibs build -p rustylag-interceptor-android --release
gradle -p apps/android-shell :app:assembleDebug
~~~

Install the generated debug APK on an ARM64 Android device. Open RustyLag, tap **Run adapter check**, approve Android's VPN prompt, and check the persistent notification. Tap **Stop** to release the Rust-owned descriptor.

The GitHub Actions Android job builds the ARM64 Rust shared library and packages the Android app.
