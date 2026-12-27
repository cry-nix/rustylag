package com.cry.nix.rustylag

internal object NativeBridge {
    init {
        System.loadLibrary("rustylag_interceptor_android")
    }

    external fun nativeAdoptTun(fd: Int): Long
    external fun nativeCloseTun(handle: Long)
}
