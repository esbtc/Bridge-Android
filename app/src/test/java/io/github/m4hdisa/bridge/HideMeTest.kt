package io.github.m4hdisa.bridge

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.File

/** hide.me's free plan: its one server, and the sign-ins an older Bulldozer kept from country servers. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class HideMeTest {
    @Test
    fun `the free plan has one server, Unlimited FREE`() {
        assertEquals("free-unlimited", HideMe.HOST)
        assertEquals("Unlimited FREE", HideMe.PLACE_NAME)
    }

    @Test
    fun `only a sign-in made on free-unlimited counts`() {
        assertTrue(HideMe.signedInHere(JSONObject("""{"user":"someone","token":"dG9r","host":"free-unlimited","fresh":true}""")))
        // From an older Bulldozer: no host, or a country server the free plan no longer has.
        assertFalse(HideMe.signedInHere(JSONObject("""{"user":"someone","token":"dG9r"}""")))
        assertFalse(HideMe.signedInHere(JSONObject("""{"user":"someone","token":"dG9r","host":"free-uk-v4"}""")))
        assertFalse(HideMe.signedInHere(JSONObject("""{"user":"someone","host":"free-unlimited"}""")))
    }

    @Test
    fun `an old sign-in and the old list of locations go on upgrade`() {
        val context = ApplicationProvider.getApplicationContext<android.app.Application>()
        val token = File(HideMe.dir(context), "token.json")
        val places = File(context.filesDir, "free/bridge-places-hideme.json").also { it.parentFile?.mkdirs() }
        token.writeText("""{"user":"someone","token":"dG9r"}""")
        places.writeText("""[{"code":"GB","host":"free-uk-v4","name":"United Kingdom"}]""")
        assertNull(HideMe.user(context))
        assertFalse(token.exists())
        assertFalse(places.exists())

        token.writeText("""{"user":"someone","token":"dG9r","host":"free-unlimited"}""")
        assertEquals("someone", HideMe.user(context))
        assertTrue(token.exists())
    }
}
