package com.cry.nix.rustylag

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(28, 32, 28, 32)
            setBackgroundColor(0xFF101114.toInt())
        }

        val title = TextView(this).apply {
            text = "RustyLag"
            textSize = 30f
            setTextColor(0xFFF3F4F6.toInt())
        }

        val subtitle = TextView(this).apply {
            text = "Android adapter check"
            textSize = 16f
            setTextColor(0xFF9CA3AF.toInt())
            setPadding(0, 8, 0, 24)
        }

        val explanation = TextView(this).apply {
            text = "This test checks VPN permission, TUN creation, and descriptor ownership in Rust. It does not route or optimize game traffic yet."
            textSize = 14f
            setTextColor(0xFFD1D5DB.toInt())
            setPadding(0, 0, 0, 24)
        }

        status = TextView(this).apply {
            text = "Status: stopped"
            textSize = 14f
            setTextColor(0xFF93C5FD.toInt())
            setPadding(0, 0, 0, 20)
        }

        val start = Button(this).apply {
            text = "Run adapter check"
            setOnClickListener { requestVpnPermission() }
        }

        val stop = Button(this).apply {
            text = "Stop"
            setOnClickListener {
                stopService(Intent(this@MainActivity, RustyLagVpnService::class.java))
                status.text = "Status: stop requested"
            }
        }

        root.addView(title, matchWrap())
        root.addView(subtitle, matchWrap())
        root.addView(explanation, matchWrap())
        root.addView(status, matchWrap())
        root.addView(start, matchWrap())
        root.addView(stop, matchWrap())
        setContentView(root)
    }

    private fun matchWrap(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        )

    private fun requestVpnPermission() {
        val permissionIntent = VpnService.prepare(this)
        if (permissionIntent == null) {
            startAdapterCheck()
        } else {
            startActivityForResult(permissionIntent, REQUEST_VPN)
        }
    }

    private fun startAdapterCheck() {
        val serviceIntent = Intent(this, RustyLagVpnService::class.java).apply {
            action = RustyLagVpnService.ACTION_START
        }
        startForegroundService(serviceIntent)
        status.text = "Status: starting — check the RustyLag notification"
    }

    @Deprecated("Uses the platform VPN consent activity result contract")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN) {
            if (resultCode == RESULT_OK) {
                startAdapterCheck()
            } else {
                status.text = "Status: VPN permission was not granted"
            }
        }
    }

    private companion object {
        const val REQUEST_VPN = 4107
    }
}
