package com.cry.nix.rustylag

internal object NativeBridge {
    init {
        System.loadLibrary("rustylag_interceptor_android")
    }

    external fun nativeAdoptTun(fd: Int): Long
    external fun nativeReadPacket(handle: Long, buffer: ByteArray): Int
    external fun nativeWritePacket(handle: Long, buffer: ByteArray): Int
    external fun nativeCloseTun(handle: Long)
}
