package io.github.m4hdisa.bridge

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

/**
 * After the phone restarts (or Bulldozer is updated), Android's VPN is gone and nothing blocks
 * traffic until the user opens Bulldozer. With the kill switch on and a connection the user never
 * disconnected, that gap is exactly what the kill switch exists to prevent: Bulldozer starts
 * itself, puts the block up first, and reconnects as before. Without the kill switch, or after
 * the user's own Disconnect, a restart changes nothing and Bulldozer stays off.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED && intent?.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val store = Store(context)
        if (!shouldStart(store.killSwitch, store.wantConnected)) return
        runCatching {
            ContextCompat.startForegroundService(
                context,
                Intent(context, BridgeVpnService::class.java).setAction(BridgeVpnService.ACTION_BOOT),
            )
        }
    }

    companion object {
        /** Only a kill-switch connection the user left on is brought back by itself. */
        fun shouldStart(killSwitch: Boolean, wantConnected: Boolean): Boolean = killSwitch && wantConnected
    }
}
