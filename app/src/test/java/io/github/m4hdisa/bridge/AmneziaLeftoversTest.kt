package io.github.m4hdisa.bridge

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import java.io.File

@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = android.app.Application::class)
class AmneziaLeftoversTest {
    @Test
    fun `leftover conf and key files are taken out, the installation id stays`() {
        val app = ApplicationProvider.getApplicationContext<android.app.Application>()
        val dir = File(app.filesDir, "amnezia").apply { mkdirs() }
        val conf = File(dir, "abc.conf").apply { writeText("PrivateKey = x") }
        val key = File(dir, "key-1234.json").apply { writeText("{}") }
        val id = File(dir, "installation_uuid").apply { writeText("uuid") }
        Amnezia.cleanLeftovers(app)
        assertFalse(conf.exists())
        assertFalse(key.exists())
        assertTrue(id.exists())
    }
}
