package io.github.m4hdisa.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.KeyGenerator

/** Store's encryption: round trip, tampering, and the migration rule that never loses a value. */
class VaultTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val other = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun `a value encrypts and decrypts back, differently each time`() {
        val plain = """[{"id":"a","link":"vless://secret@203.0.113.1:443"}]"""
        val made = Vault.encrypt(plain, key)!!
        assertTrue(Vault.isEncrypted(made))
        assertFalse(made.contains("secret"))
        assertEquals(plain, Vault.decrypt(made, key))
        assertNotEquals(made, Vault.encrypt(plain, key))
        assertEquals("", Vault.decrypt(Vault.encrypt("", key)!!, key))
    }

    @Test
    fun `a wrong key, a tampered value and plain text decrypt to nothing`() {
        val made = Vault.encrypt("secret", key)!!
        assertNull(Vault.decrypt(made, other))
        assertNull(Vault.decrypt(made.dropLast(2) + "00", key))
        assertNull(Vault.decrypt("secret", key))
        assertNull(Vault.decrypt("enc:v1:zz:00", key))
        assertFalse(Vault.isEncrypted("secret"))
        assertFalse(Vault.isEncrypted(null))
    }

    @Test
    fun `migration only replaces a plain value with a form that reads back as itself`() {
        val made = Vault.migrated("my-config", key)!!
        assertEquals("my-config", Vault.decrypt(made, key))
        // Already encrypted: nothing to migrate, and it is never encrypted twice.
        assertNull(Vault.migrated(made, key))
    }
}
