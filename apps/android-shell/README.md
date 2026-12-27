# RustyLag Android shell

The Android application will be a Kotlin wrapper around the Rust core.

Planned integration:
- Request Android's user-approved VpnService permission.
- Let the user choose an installed application.
- Configure VpnService.Builder.addAllowedApplication(packageName).
- Call establish(), detach the resulting TUN descriptor, and transfer ownership to the Rust adapter.
- Keep the VPN service lifecycle and notification in Kotlin.

This shell is documentation only in milestone 1. No Android application or JNI bindings are claimed yet.
