package io.github.m4hdisa.bridge

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encryption for what Store keeps that must not sit in plain text: the user's configs, subscription
 * URLs, account/API keys, starred exits and the pinned public exit. The key lives in the Android
 * Keystore and never leaves it; values are AES-GCM with a fresh IV each time, written as
 * "enc:v1:" + hex(IV) + ":" + hex(ciphertext), so an old plain value is told apart from an
 * encrypted one and migration can move it over without losing it.
 *
 * The cipher part takes any SecretKey, so unit tests can check it without Android; only [key]
 * talks to the Keystore. When the Keystore is unavailable (or a value won't decrypt), callers keep
 * what they have: migration leaves plain text alone rather than risk the user's configs, and an
 * undecryptable value is left in place, not wiped.
 */
object Vault {
    private const val PREFIX = "enc:v1:"
    private const val ALIAS = "bulldozer.store.v1"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    @Volatile
    private var cached: SecretKey? = null
    @Volatile
    private var tried = false

    /** The Keystore key, made on first use; null when this phone's Keystore won't give one. */
    fun key(): SecretKey? {
        if (tried) return cached
        synchronized(this) {
            if (tried) return cached
            cached = runCatching {
                val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                (store.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey ?: run {
                    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                    generator.init(
                        KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setKeySize(256)
                            .build(),
                    )
                    generator.generateKey()
                }
            }.getOrNull()
            tried = true
            return cached
        }
    }

    fun isEncrypted(value: String?): Boolean = value != null && value.startsWith(PREFIX)

    /** Encrypts `plain`; null when it couldn't be done (the caller then keeps the plain value). */
    fun encrypt(plain: String, key: SecretKey): String? = runCatching {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val body = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        PREFIX + iv.hex() + ":" + body.hex()
    }.getOrNull()

    /** Decrypts a value [encrypt] made; null when it is not one, or the key/tag doesn't fit. */
    fun decrypt(value: String, key: SecretKey): String? {
        if (!isEncrypted(value)) return null
        val parts = value.removePrefix(PREFIX).split(":")
        if (parts.size != 2) return null
        val iv = parts[0].unhex() ?: return null
        val body = parts[1].unhex() ?: return null
        if (iv.size != IV_BYTES || body.isEmpty()) return null
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
            String(cipher.doFinal(body), Charsets.UTF_8)
        }.getOrNull()
    }

    /**
     * The encrypted form to store instead of `plain`, or null to keep `plain` as it is: only a
     * value that decrypts back to exactly itself may replace the plain one, so migration can
     * never lose a config to a broken key or cipher.
     */
    fun migrated(plain: String, key: SecretKey): String? {
        if (isEncrypted(plain)) return null
        val made = encrypt(plain, key) ?: return null
        return made.takeIf { decrypt(it, key) == plain }
    }

    /**
     * A kept value that is encrypted but cannot be read back (Keystore key lost or changed, or no
     * key at all right now). Such a value must never be overwritten: the list it holds reads as
     * empty, so the first thing the user adds would silently replace the old data for good.
     * Keeping the ciphertext leaves the data recoverable if the key comes back.
     */
    fun unreadable(kept: String?, key: SecretKey?): Boolean =
        isEncrypted(kept) && (key == null || decrypt(kept!!, key) == null)

    /** Whether a kept value may be replaced by a new one; only an unreadable one may not. */
    fun mayOverwrite(kept: String?, key: SecretKey?): Boolean = !unreadable(kept, key)

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

    private fun String.unhex(): ByteArray? {
        if (length % 2 != 0) return null
        return runCatching {
            ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }.getOrNull()
    }
}
