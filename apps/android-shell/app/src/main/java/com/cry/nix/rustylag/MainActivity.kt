package com.cry.nix.rustylag

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var gameAddress: EditText
    private lateinit var gamePort: EditText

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
            text = "Android packet adapter"
            textSize = 16f
            setTextColor(0xFF9CA3AF.toInt())
            setPadding(0, 8, 0, 20)
        }

        val explanation = TextView(this).apply {
            text = "Configure the game's IPv4 UDP endpoint. This build validates packet handling only; it does not route or optimize game traffic yet."
            textSize = 14f
            setTextColor(0xFFD1D5DB.toInt())
            setPadding(0, 0, 0, 18)
        }

        gameAddress = EditText(this).apply {
            hint = "Game server IPv4 address"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_FLAG_DECIMAL
            setSingleLine(true)
            setTextColor(0xFFF3F4F6.toInt())
            setHintTextColor(0xFF6B7280.toInt())
            setPadding(12, 8, 12, 8)
        }

        gamePort = EditText(this).apply {
            hint = "Game server UDP port"
            inputType = InputType.TYPE_CLASS_NUMBER
            setSingleLine(true)
            setTextColor(0xFFF3F4F6.toInt())
            setHintTextColor(0xFF6B7280.toInt())
            setPadding(12, 8, 12, 8)
        }

        status = TextView(this).apply {
            text = "Status: stopped"
            textSize = 14f
            setTextColor(0xFF93C5FD.toInt())
            setPadding(0, 18, 0, 20)
        }

        val start = Button(this).apply {
            text = "Configure adapter"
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
        root.addView(gameAddress, matchWrap())
        root.addView(gamePort, matchWrap())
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

    private fun parseEndpoint(): Pair<ByteArray, Int>? {
        val octets = gameAddress.text.toString().trim().split(".")
        if (octets.size != 4) return null

        val address = ByteArray(4)
        for (index in octets.indices) {
            val value = octets[index].toIntOrNull() ?: return null
            if (value !in 0..255) return null
            address[index] = value.toByte()
        }

        val port = gamePort.text.toString().trim().toIntOrNull() ?: return null
        if (port !in 1..65535) return null
        return address to port
    }

    private fun requestVpnPermission() {
        val endpoint = parseEndpoint()
        if (endpoint == null) {
            status.text = "Status: enter a valid IPv4 address and UDP port"
            return
        }

        val permissionIntent = VpnService.prepare(this)
        if (permissionIntent == null) {
            startAdapterCheck(endpoint.first, endpoint.second)
        } else {
            startActivityForResult(permissionIntent, REQUEST_VPN)
        }
    }

    private fun startAdapterCheck(address: ByteArray, port: Int) {
        val serviceIntent = Intent(this, RustyLagVpnService::class.java).apply {
            action = RustyLagVpnService.ACTION_START
            putExtra(RustyLagVpnService.EXTRA_GAME_ADDRESS, address)
            putExtra(RustyLagVpnService.EXTRA_GAME_PORT, port)
        }
        startForegroundService(serviceIntent)
        status.text = "Status: configuring endpoint in Rust"
    }

    @Deprecated("Uses the platform VPN consent activity result contract")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN) {
            if (resultCode == RESULT_OK) {
                val endpoint = parseEndpoint()
                if (endpoint == null) {
                    status.text = "Status: enter a valid IPv4 address and UDP port"
                } else {
                    startAdapterCheck(endpoint.first, endpoint.second)
                }
            } else {
                status.text = "Status: VPN permission was not granted"
            }
        }
    }

    private companion object {
        const val REQUEST_VPN = 4107
    }
}
