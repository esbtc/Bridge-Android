package io.github.m4hdisa.bridge

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * AmneziaWG and plain WireGuard configs of the user's own, through libamnezia.so (native/amnezia,
 * built on amneziawg-go, MIT): it opens the tunnel in its own network stack and offers it as a local
 * SOCKS port, which sing-box goes through, as Proton VPN's does. A plain WireGuard .conf is AmneziaWG
 * with no obfuscation settings.
 *
 * A .conf is kept among the servers as one line, `awg://<the .conf in base64url>#<name>`, so it is
 * stored, listed and copied like any share link.
 */
object Amnezia {
    const val SCHEME = "awg"

    /** AmneziaWG's own settings: with any of them, it is AmneziaWG rather than WireGuard. */
    private val OBFUSCATION = setOf(
        "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
        // AWG 3 and 3.1, which Amnezia Free uses
        "headerprotectionkey", "contentpaddingaddition", "randomtrailers",
    )

    /** Until then its port must be open; the handshake itself may come later. */
    private const val READY_MS = 8_000L

    private val LOG_LOCK = Any()

    private val INTERFACE = Regex("^\\s*\\[Interface]\\s*$", setOf(RegexOption.MULTILINE, RegexOption.IGNORE_CASE))
    private val PEER = Regex("^\\s*\\[Peer]\\s*$", setOf(RegexOption.MULTILINE, RegexOption.IGNORE_CASE))

    fun exe(context: Context) = File(context.applicationInfo.nativeLibraryDir, "libamnezia.so")

    /** Whether the text is a WireGuard or AmneziaWG .conf rather than share links. */
    fun isConf(text: String) = INTERFACE.containsMatchIn(text) && PEER.containsMatchIn(text)

    /** The .conf as a link; `name` is the server's name, else its address is. */
    fun toLink(conf: String, name: String? = null): String {
        val body = Base64Text.encode(conf.trim().replace("\r\n", "\n")).replace('+', '-').replace('/', '_').trimEnd('=')
        return "$SCHEME://$body" + (name?.trim()?.takeIf { it.isNotEmpty() }?.let { "#" + URLEncoder.encode(it, "UTF-8").replace("+", "%20") } ?: "")
    }

    /** The .conf a link holds. */
    fun confOf(link: String): String {
        val body = link.trim().substringAfter("://").substringBefore('#')
        return try {
            Base64Text.decode(body)
        } catch (_: IllegalArgumentException) {
            throw LinkException("This AmneziaWG config can't be read")
        }
    }

    /** The settings of a .conf, by section ("interface" or "peer", the first peer only) and lower-case name. */
    fun settings(conf: String): Map<String, Map<String, String>> {
        val out = mutableMapOf<String, MutableMap<String, String>>()
        var section = ""
        for (raw in conf.lines()) {
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty() || line.startsWith(";")) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.drop(1).dropLast(1).trim().lowercase()
                // Only the first peer says where the server is.
                if (section == "peer" && "peer" in out) section = "other peer"
                continue
            }
            val key = line.substringBefore('=', "").trim().lowercase()
            if (key.isEmpty()) continue
            out.getOrPut(section) { mutableMapOf() }[key] = line.substringAfter('=').trim()
        }
        return out
    }

    /** The link as a server for the list; sing-box reaches it on libamnezia.so's port, made at connect time. */
    fun parse(link: String): ParsedLink {
        val conf = confOf(link)
        val s = settings(conf)
        val iface = s["interface"].orEmpty()
        val peer = s["peer"].orEmpty()
        if (iface["privatekey"].isNullOrEmpty() || iface["address"].isNullOrEmpty()) throw LinkException("This WireGuard config has no PrivateKey or Address")
        if (peer["publickey"].isNullOrEmpty()) throw LinkException("This WireGuard config has no [Peer] PublicKey")
        val endpoint = peer["endpoint"]?.takeIf { it.isNotEmpty() } ?: throw LinkException("This WireGuard config has no Endpoint")
        val host = endpoint.substringBeforeLast(':').removePrefix("[").removeSuffix("]")
        val port = endpoint.substringAfterLast(':', "").toIntOrNull()?.takeIf { it in 1..65535 } ?: throw LinkException("This WireGuard config's Endpoint has no port")
        val amnezia = iface.any { (k, v) -> k in OBFUSCATION && v.isNotEmpty() && v != "0" && v != "false" }
        val name = URLDecoder.decode(link.substringAfter('#', "").replace("+", "%2B"), "UTF-8").trim()
        // Only says where the server is; the real hop is made at connect time.
        val placeholder = JSONObject().put("type", "wireguard").put("server", host).put("server_port", port)
        return ParsedLink(name.ifEmpty { "$host:$port" }, host, port, if (amnezia) "amneziawg" else "wireguard", placeholder, amnezia = conf)
    }

    /**
     * Starts libamnezia.so for one server on `port` and returns once the port answers. `through` is
     * the local SOCKS port of a way the tunnel's UDP goes inside (see Store.through), or null.
     */
    fun start(context: Context, id: String, conf: String, port: Int, through: Int?, log: File): Opened {
        if (!exe(context).exists()) throw IOException("this build has no libamnezia.so")
        val dir = File(context.filesDir, "amnezia").apply { mkdirs() }
        // The key stays in the app's own folder, only while connected.
        val file = File(dir, "${id.filter { it.isLetterOrDigit() || it == '-' }}.conf")
        file.writeText(conf)
        file.setReadable(false, false)
        file.setReadable(true, true)
        fun note(text: String) = runCatching { synchronized(LOG_LOCK) { log.appendText("$text\n") } }
        val args = listOf(exe(context).path, "connect", "--conf", file.path, "--port", "$port") + Proton.dns(context) +
            (through?.let { listOf("--relay", "127.0.0.1:$it") } ?: emptyList())
        val builder = ProcessBuilder(args).directory(dir).redirectErrorStream(true)
        CaCerts.apply(context, builder.environment())
        builder.environment()["HOME"] = dir.path
        builder.environment()["TMPDIR"] = context.cacheDir.path
        val p = builder.start()
        val ready = AtomicBoolean(false)
        val problem = AtomicReference("")
        Thread {
            runCatching {
                p.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        val t = line.removePrefix("BRIDGE-AMNEZIA ")
                        when {
                            t.startsWith("READY") -> ready.set(true).also { note("AmneziaWG: ready (local SOCKS $port)") }
                            t.startsWith("ERROR ") -> problem.set(t.removePrefix("ERROR ")).also { note("[amnezia] $t") }
                            t.isNotBlank() -> note("[amnezia] ${t.take(300)}")
                        }
                    }
                }
            }
            file.delete()
        }.apply { isDaemon = true }.start()
        val until = System.currentTimeMillis() + READY_MS
        while (System.currentTimeMillis() < until && !ready.get() && Programs.exitCode(p) == null) Thread.sleep(100)
        if (ready.get()) return Opened(port, p) { p.destroy(); file.delete() }
        if (Programs.exitCode(p) != null) Programs.pause(300) { problem.get().isNotEmpty() }
        p.destroy()
        file.delete()
        throw IOException("AmneziaWG: ${problem.get().ifEmpty { "it didn't start" }.take(200)}")
    }
}
