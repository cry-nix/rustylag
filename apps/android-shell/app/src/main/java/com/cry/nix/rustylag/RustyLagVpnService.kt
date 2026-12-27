package com.cry.nix.rustylag

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

class RustyLagVpnService : VpnService() {
    private var nativeHandle: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> startAdapterCheck(
                intent.getByteArrayExtra(EXTRA_GAME_ADDRESS),
                intent.getIntExtra(EXTRA_GAME_PORT, 0),
            )
            ACTION_STOP -> stopSelf()
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun startAdapterCheck(address: ByteArray?, port: Int) {
        startForeground(NOTIFICATION_ID, buildNotification("Preparing VPN adapter check"))

        if (nativeHandle != 0L) {
            updateNotification("Rust already owns the TUN descriptor; routes remain disabled")
            return
        }

        if (address == null || address.size != 4 || port !in 1..65535) {
            updateNotification("A valid IPv4 address and UDP port are required")
            stopSelf()
            return
        }

        val tunnel = Builder()
            .setSession("RustyLag adapter check")
            .addAddress("10.77.0.1", 32)
            .setMtu(1400)
            .establish()

        if (tunnel == null) {
            updateNotification("Android could not establish the VPN interface")
            stopSelf()
            return
        }

        val detachedFd = tunnel.detachFd()
        val adoptedHandle = try {
            NativeBridge.nativeAdoptTun(detachedFd)
        } catch (error: UnsatisfiedLinkError) {
            ParcelFileDescriptor.adoptFd(detachedFd).close()
            updateNotification("Rust native library is missing or incompatible")
            stopSelf()
            return
        }

        if (adoptedHandle <= 0L) {
            updateNotification("Rust could not adopt the TUN descriptor")
            stopSelf()
            return
        }

        val endpointConfigured = try {
            NativeBridge.nativeSetEndpoint(adoptedHandle, address, port)
        } catch (error: UnsatisfiedLinkError) {
            NativeBridge.nativeCloseTun(adoptedHandle)
            updateNotification("Rust endpoint configuration method is missing")
            stopSelf()
            return
        }

        if (!endpointConfigured) {
            NativeBridge.nativeCloseTun(adoptedHandle)
            updateNotification("Rust rejected the game endpoint")
            stopSelf()
            return
        }

        nativeHandle = adoptedHandle
        val ip = address.joinToString(".") { (it.toInt() and 0xff).toString() }
        updateNotification("Endpoint configured: $ip:$port — routes disabled")
    }

    private fun updateNotification(message: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(message))
    }

    private fun buildNotification(message: String): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "RustyLag adapter",
                    NotificationManager.IMPORTANCE_LOW,
                ),
            )
        }

        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("RustyLag adapter")
            .setContentText(message)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (nativeHandle != 0L) {
            NativeBridge.nativeCloseTun(nativeHandle)
            nativeHandle = 0L
        }
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.cry.nix.rustylag.START_ADAPTER_CHECK"
        const val ACTION_STOP = "com.cry.nix.rustylag.STOP_ADAPTER_CHECK"
        const val EXTRA_GAME_ADDRESS = "com.cry.nix.rustylag.GAME_IPV4"
        const val EXTRA_GAME_PORT = "com.cry.nix.rustylag.GAME_UDP_PORT"

        private const val CHANNEL_ID = "rustylag_adapter"
        private const val NOTIFICATION_ID = 4108
    }
}
