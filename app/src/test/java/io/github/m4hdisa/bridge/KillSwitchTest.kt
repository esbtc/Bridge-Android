package io.github.m4hdisa.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KillSwitchTest {
    private var on = true
    private val kill = KillSwitch { on }

    @Test
    fun `off it never blocks`() {
        on = false
        assertFalse(kill.starting(false))
        kill.up()
        assertFalse(kill.lost())
        assertEquals(KillSwitch.After.Release, kill.failed(true))
        assertFalse(kill.blocking)
    }

    @Test
    fun `on it blocks while connecting and lets go once up`() {
        assertTrue(kill.starting(false))
        assertTrue(kill.blocking)
        kill.up()
        assertFalse(kill.blocking)
        assertTrue(kill.wasUp)
    }

    @Test
    fun `a first connect the user started that fails lets go`() {
        kill.starting(false)
        assertEquals(KillSwitch.After.Release, kill.failed(false))
        assertFalse(kill.blocking)
    }

    @Test
    fun `a drop blocks and failed reconnects keep blocking with longer waits`() {
        kill.starting(false)
        kill.up()
        assertTrue(kill.lost())
        assertTrue(kill.starting(true))
        assertEquals(KillSwitch.After.Block, kill.failed(true))
        val first = kill.retryInMs()
        assertTrue(kill.starting(true))
        assertEquals(KillSwitch.After.Block, kill.failed(true))
        assertTrue(kill.retryInMs() > first)
        repeat(10) { kill.starting(true); kill.failed(true) }
        assertEquals(KillSwitch.RETRY_MS.last(), kill.retryInMs())
        assertTrue(kill.blocking)
        // Back at last: the block goes and the waits start over.
        kill.starting(true)
        kill.up()
        assertFalse(kill.blocking)
        assertEquals(0, kill.tries)
    }

    @Test
    fun `a connection that was up blocks even when the user's own switch fails`() {
        kill.starting(false)
        kill.up()
        kill.lost()
        // The user picked another way while connected (restart): byItself, and it was up.
        kill.starting(true)
        assertEquals(KillSwitch.After.Block, kill.failed(true))
    }

    @Test
    fun `Android starting it again blocks even before it was ever up in this process`() {
        assertTrue(kill.starting(true))
        assertEquals(KillSwitch.After.Block, kill.failed(true))
    }

    @Test
    fun `turned off while blocking, the next failure lets go`() {
        kill.starting(false)
        kill.up()
        kill.lost()
        assertEquals(KillSwitch.After.Block, kill.failed(true))
        on = false
        assertEquals(KillSwitch.After.Release, kill.failed(true))
        assertFalse(kill.blocking)
        assertFalse(kill.wasUp)
    }

    @Test
    fun `disconnect lets go of everything`() {
        kill.starting(false)
        kill.up()
        kill.lost()
        kill.failed(true)
        kill.stopped()
        assertFalse(kill.blocking)
        assertFalse(kill.wasUp)
        assertEquals(0, kill.tries)
        // A new connect by the user that fails lets go again.
        kill.starting(false)
        assertEquals(KillSwitch.After.Release, kill.failed(false))
    }
}

class BootReceiverTest {
    @Test
    fun `only a kill-switch connection left on comes back after a restart`() {
        assertTrue(BootReceiver.shouldStart(killSwitch = true, wantConnected = true))
        assertFalse(BootReceiver.shouldStart(killSwitch = true, wantConnected = false))
        assertFalse(BootReceiver.shouldStart(killSwitch = false, wantConnected = true))
        assertFalse(BootReceiver.shouldStart(killSwitch = false, wantConnected = false))
    }
}
