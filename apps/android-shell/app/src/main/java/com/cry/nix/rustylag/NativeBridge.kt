package com.cry.nix.rustylag

internal object NativeBridge {
    init {
        System.loadLibrary("rustylag_interceptor_android")
    }

    external fun nativeAdoptTun(fd: Int): Long
    external fun nativeSetEndpoint(handle: Long, ipv4Address: ByteArray, port: Int): Boolean
    external fun nativeEncodePacket(handle: Long, packet: ByteArray): ByteArray?
    external fun nativeDecodeFrame(handle: Long, frame: ByteArray): ByteArray?
    external fun nativeReadPacket(handle: Long, buffer: ByteArray): Int
    external fun nativeWritePacket(handle: Long, buffer: ByteArray): Int
    external fun nativeCloseTun(handle: Long)
}
