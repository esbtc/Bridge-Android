package io.github.m4hdisa.bridge

/**
 * Bulldozer's kill switch, as a small state machine without Android in it, so unit tests can check it.
 * BridgeVpnService asks it what to do at each step and does the Android part (KillSwitchTun):
 *
 * - while a connect runs, while the tunnel is down and being brought back, and while the user switches
 *   to another way or exit, a VPN interface that carries nothing stays up, so apps on the VPN cannot fall
 *   back to the phone's own network;
 * - a connect that fails after the connection was up (or when Bulldozer itself connects again) keeps that
 *   block and tries again after a pause, for as long as it takes;
 * - only the user's own Disconnect (or turning the kill switch off, or another VPN taking over) lets go.
 *
 * A first connect the user started that fails before it was ever up lets go too: the user sees the error,
 * rather than a phone that is offline for no reason they can see.
 */
class KillSwitch(private val enabled: () -> Boolean) {
    /** What a failed connect leads to. */
    enum class After { Release, Block }

    /** The connection came up since the user last connected. */
    @Volatile
    var wasUp = false
        private set

    /** Traffic is being held back now (the empty interface is up, or must be). */
    @Volatile
    var blocking = false
        private set

    /** Failed connects in a row while blocking, for the pause before the next. */
    @Volatile
    var tries = 0
        private set

    /** A connect starts; `again` is Bulldozer connecting by itself. Returns whether to hold traffic back while it runs. */
    fun starting(again: Boolean): Boolean {
        if (!again) {
            wasUp = false
            tries = 0
        }
        blocking = enabled()
        return blocking
    }

    /** The tunnel is up and carrying traffic: the block is not needed any more. */
    fun up() {
        wasUp = true
        blocking = false
        tries = 0
    }

    /** The tunnel stopped carrying traffic, or the user switched ways or exits: returns whether to hold traffic back until it is back. */
    fun lost(): Boolean {
        blocking = enabled()
        return blocking
    }

    /** A connect failed. `again`: it was Bulldozer connecting by itself (after a drop, or after Android restarted it). */
    fun failed(again: Boolean): After {
        if (enabled() && (wasUp || again)) {
            tries++
            blocking = true
            return After.Block
        }
        stopped()
        return After.Release
    }

    /** The user disconnected, or the kill switch was turned off, or the VPN was taken away. */
    fun stopped() {
        wasUp = false
        blocking = false
        tries = 0
    }

    /** How long to wait before the next try while blocking: a little longer each time, a minute at most. */
    fun retryInMs(): Long = RETRY_MS[(tries - 1).coerceIn(0, RETRY_MS.size - 1)]

    companion object {
        val RETRY_MS = listOf(3_000L, 8_000L, 15_000L, 30_000L, 60_000L)
    }
}
