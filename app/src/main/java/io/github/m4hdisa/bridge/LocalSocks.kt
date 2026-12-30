package io.github.m4hdisa.bridge

import java.io.DataInputStream
import java.io.IOException
import java.io.OutputStream
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

/**
 * The user name and password of Bulldozer's own local SOCKS5 ports (its helper programs' and Xray's), so another app
 * on the phone can't send its traffic into a tunnel (and around the per-app choice) through 127.0.0.1. They are made
 * at random once per run of the app, kept only in memory, and handed to the helper programs in their environment
 * (never on the command line, which other apps may read).
 *
 * Every port that asks for them is marked here, so whatever connects to a port (sing-box's outbounds, Xray's
 * "through", Tor's and Aether's upstream, Bulldozer's own checks) knows whether to give them. Ports of programs that
 * can't ask for a password (Tor's SocksPort, Geph's, Aether's and Psiphon's, Lantern's, Firefox VPN's core) stay
 * open to the phone; see docs/SECURITY.md.
 *
 * Without Android in it, so unit tests can check it.
 */
object LocalSocks {
    const val ENV_USER = "BULLDOZER_SOCKS_USER"
    const val ENV_PASS = "BULLDOZER_SOCKS_PASS"

    private val random = SecureRandom()

    private fun hex(bytes: Int): String = ByteArray(bytes).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }

    val user: String = "bz" + hex(8)
    val pass: String = hex(16)

    private val authed = ConcurrentHashMap.newKeySet<Int>()

    /** The port asks for the password (the program behind it was started with it). */
    fun mark(port: Int) {
        if (port > 0) authed += port
    }

    fun unmark(port: Int) {
        authed -= port
    }

    fun needsAuth(port: Int?): Boolean = port != null && port in authed

    /** For a helper program's environment: its own ports ask for these, and it gives them to the ports it goes through. */
    fun env(): Map<String, String> = mapOf(ENV_USER to user, ENV_PASS to pass)

    /** A socks5:// URL for `port`, with the password when the port asks for one (Aether's --upstream). */
    fun url(port: Int): String = if (needsAuth(port)) "socks5://$user:$pass@127.0.0.1:$port" else "socks5://127.0.0.1:$port"

    /**
     * The client's side of a SOCKS5 greeting: offers no password and user name/password (RFC 1929) both, and answers
     * whichever the port picks, so it works with Bulldozer's ports that ask and with programs' ports that don't.
     */
    fun greet(out: OutputStream, input: DataInputStream) {
        out.write(byteArrayOf(5, 2, 0, 2))
        out.flush()
        if (input.readUnsignedByte() != 5) throw IOException("SOCKS: not SOCKS5")
        when (val method = input.readUnsignedByte()) {
            0 -> return
            2 -> {
                out.write(credentials())
                out.flush()
                input.readUnsignedByte()
                if (input.readUnsignedByte() != 0) throw IOException("SOCKS: the password was refused")
            }
            else -> throw IOException("SOCKS: no way in (method $method)")
        }
    }

    /** The RFC 1929 request with the user name and password. */
    fun credentials(): ByteArray {
        val u = user.toByteArray(Charsets.US_ASCII)
        val p = pass.toByteArray(Charsets.US_ASCII)
        return byteArrayOf(1, u.size.toByte()) + u + byteArrayOf(p.size.toByte()) + p
    }
}
