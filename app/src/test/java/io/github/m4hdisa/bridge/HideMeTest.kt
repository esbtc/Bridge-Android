package io.github.m4hdisa.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** hide.me's locations as libamnezia.so hands them over, and which servers a location tries. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class HideMeTest {
    // What `libamnezia.so hideme-places` prints after "BRIDGE-AMNEZIA PLACES ", from hide.me's free list of 2026-12-28.
    private val printed = """[{"code":"FR","host":"free-fr-v4","name":"France","city":"Paris"},{"code":"DE","host":"free-de-v4","name":"Germany","city":"Frankfurt"},""" +
        """{"code":"NL","host":"free-nl-v4","name":"Netherlands","city":"Amsterdam"},{"code":"CH","host":"free-ch-v4","name":"Switzerland"},""" +
        """{"code":"US","host":"free-us-v4","name":"United States"},{"code":"FI","host":"free-fi-v4","name":"Finland","city":"Helsinki"},""" +
        """{"code":"GB","host":"free-uk-v4","name":"United Kingdom"}]"""

    @Test
    fun `reads the places and leaves out bad ones`() {
        val places = HideMe.parsePlaces(printed)
        assertEquals(7, places.size)
        assertEquals(HideMe.Place("NL", "free-nl-v4", "Netherlands", "Amsterdam"), places[2])
        assertEquals("", places[3].city)
        val bad = HideMe.parsePlaces("""[{"code":"Netherlands","host":"free-nl-v4"},{"code":"NL","host":"free-nl-v4.hideservers.net:432"},{"code":"de","host":"FREE-DE-V4","name":"Germany"},7]""")
        assertEquals(listOf(HideMe.Place("DE", "free-de-v4", "Germany")), bad)
        assertTrue(HideMe.parsePlaces("not json").isEmpty())
    }

    @Test
    fun `a location tries its own server, Auto every free one`() {
        val places = HideMe.parsePlaces(printed)
        assertEquals(listOf("free-uk-v4"), HideMe.hostsFor("GB", places))
        assertEquals(listOf("free-nl-v4"), HideMe.hostsFor("nl", places))
        assertEquals(places.map { it.host }, HideMe.hostsFor("", places))
        // Before hide.me's own list came: the free ones it listed when this was written.
        assertEquals(HideMe.FREE.map { it.host }, HideMe.hostsFor("", emptyList()))
        assertEquals(listOf("free-ch-v4"), HideMe.hostsFor("CH", emptyList()))
        // A location hide.me no longer has: every free one rather than none.
        assertEquals(places.map { it.host }, HideMe.hostsFor("SE", places))
    }

    @Test
    fun `places show as the other networks' places`() {
        val free = HideMe.asFree(HideMe.FREE)
        assertEquals(FreePlace("NL", "NL", "Amsterdam"), free[0])
        assertEquals(FreePlace("GB", "GB", "United Kingdom"), free.first { it.code == "GB" })
    }
}
