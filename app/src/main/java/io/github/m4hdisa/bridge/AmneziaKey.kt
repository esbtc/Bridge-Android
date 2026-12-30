package io.github.m4hdisa.bridge

import android.content.Context
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * AmneziaVPN's `vpn://` keys, read as the AmneziaVPN app reads them (amnezia-client,
 * client/core/controllers/selfhosted/importController.cpp): base64url, padding optional, of Qt's
 * qCompress (four bytes of length, big-endian, then zlib) around JSON; plain zlib or plain JSON too.
 *
 * - A self-hosted key (from "Share" in AmneziaVPN) carries its servers: containers whose `awg` or
 *   `wireguard` holds a `last_config` with the client's keys. Each becomes a .conf at once.
 * - An Amnezia Free or Premium key (from Amnezia's Telegram bots, or the account page) only says how
 *   to ask Amnezia's API: this phone makes its own WireGuard key and libamnezia.so asks the API for a
 *   config for it (native/amnezia/register.go), straight or through another of Bridge's ways.
 *
 * Either way the result is kept as awg:// servers (see Amnezia), so nothing here runs at connect time.
 */
object AmneziaKey {
    const val PREFIX = "vpn://"
    private const val PRIVATE_KEY_PLACEHOLDER = "\$WIREGUARD_CLIENT_PRIVATE_KEY"

    /** libamnezia.so gives up on Amnezia's API after two minutes itself. */
    private const val ASK_MS = 150_000L

    /** AmneziaWG's own settings, by their names in last_config (as in a .conf). */
    private val AWG_KEYS = listOf(
        "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
        "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
        "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
    )

    private val CONTAINERS = mapOf("amnezia-awg" to "awg", "amnezia-awg2" to "awg", "amnezia-wireguard" to "wireguard")

    fun isKey(text: String) = text.trim().startsWith(PREFIX, ignoreCase = true)

    /** The JSON a key holds. */
    fun decode(text: String): JSONObject {
        var body = text.trim()
        if (body.startsWith(PREFIX, ignoreCase = true)) body = body.substring(PREFIX.length).trim()
        val raw = if (body.startsWith("{")) {
            body.toByteArray()
        } else {
            val bytes = try {
                Base64Text.decodeBytes(body.substringBefore('#').filterNot { it.isWhitespace() })
            } catch (_: IllegalArgumentException) {
                throw LinkException("This vpn:// key isn't base64")
            }
            unpack(bytes)
        }
        return try {
            JSONObject(raw.toString(Charsets.UTF_8))
        } catch (_: JSONException) {
            throw LinkException("This vpn:// key holds no AmneziaVPN config")
        }
    }

    /** Undoes qCompress, or plain zlib; anything else comes back as it is. */
    fun unpack(bytes: ByteArray): ByteArray {
        fun inflate(from: Int): ByteArray? {
            if (bytes.size <= from) return null
            val inflater = Inflater()
            return try {
                inflater.setInput(bytes, from, bytes.size - from)
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (!inflater.finished()) {
                    val n = inflater.inflate(buffer)
                    if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) return null
                    out.write(buffer, 0, n)
                    if (out.size() > 4 shl 20) return null
                }
                out.toByteArray()
            } catch (_: DataFormatException) {
                null
            } finally {
                inflater.end()
            }
        }
        return inflate(4) ?: inflate(0) ?: bytes
    }

    /** Whether the key has to ask Amnezia's API (Amnezia Free or Premium) rather than carry its servers. */
    fun needsApi(key: JSONObject): Boolean =
        (key.optJSONObject("api_config") != null && key.optJSONObject("auth_data") != null) ||
            (key.optString("api_endpoint").isNotEmpty() && key.optString("api_key").isNotEmpty())

    /** The key's name for its servers: "AmneziaFree IR" and the like. */
    fun nameOf(key: JSONObject, server: JSONObject? = null): String? =
        listOf(key.optString("name"), server?.optString("name").orEmpty(), key.optString("description"), server?.optString("description").orEmpty(), server?.optString("hostName").orEmpty())
            .map { it.trim() }.firstOrNull { it.isNotEmpty() && it != "null" }

    /**
     * The servers of a self-hosted key, or of the config Amnezia's API sent, as awg:// links.
     * `privateKey` is this phone's, for a config whose key was left for the app to fill in.
     */
    fun links(server: JSONObject, name: String?, privateKey: String? = null): List<String> {
        val confs = confs(server, privateKey)
        return confs.mapIndexed { i, conf -> Amnezia.toLink(conf, name?.let { if (confs.size > 1) "$it ${i + 1}" else it }) }
            .onEach { Amnezia.parse(it) }
    }

    /** One .conf for each AmneziaWG or WireGuard container that has a client config. */
    fun confs(server: JSONObject, privateKey: String? = null): List<String> {
        val containers = server.optJSONArray("containers") ?: return emptyList()
        val out = mutableListOf<String>()
        for (i in 0 until containers.length()) {
            val container = containers.optJSONObject(i) ?: continue
            val protocol = CONTAINERS[container.optString("container")] ?: continue
            val proto = container.optJSONObject(protocol) ?: continue
            val last = when (val l = proto.opt("last_config")) {
                is JSONObject -> l
                is String -> runCatching { JSONObject(l) }.getOrNull()
                else -> null
            } ?: continue
            conf(server, proto, last, privateKey)?.let { out += it }
        }
        return out
    }

    private fun JSONObject.text(key: String): String = when (val v = opt(key)) {
        null, JSONObject.NULL -> ""
        is String -> v.trim()
        else -> v.toString()
    }

    private fun isIp(s: String) = ConfCheck.isIp(s)

    /**
     * A .conf from the client's settings, as the AmneziaVPN app reads them on Android
     * (client/android/wireguard/.../Wireguard.kt): last_config's fields, the AmneziaWG settings from
     * last_config or else from the container, the DNS servers from the server. When the fields are
     * incomplete, its ready `config` text is used.
     */
    private fun conf(server: JSONObject, proto: JSONObject, last: JSONObject, privateKey: String?): String? {
        val own = last.text("client_priv_key").takeIf { it.isNotEmpty() && it != PRIVATE_KEY_PLACEHOLDER }
        val key = own ?: privateKey
        val dns = listOf(server.text("dns1"), server.text("dns2")).filter { isIp(it) }.distinct()
        val host = last.text("hostName").ifEmpty { server.text("hostName") }
        val port = last.text("port").ifEmpty { proto.text("port") }
        val address = last.text("client_ip")
        val serverKey = last.text("server_pub_key")
        if (key == null || address.isEmpty() || serverKey.isEmpty() || host.isEmpty() || port.toIntOrNull() == null) {
            // A ready .conf, its placeholders filled in as the app fills them.
            var native = last.text("config")
            if (!Amnezia.isConf(native)) return null
            if (PRIVATE_KEY_PLACEHOLDER in native) native = native.replace(PRIVATE_KEY_PLACEHOLDER, ConfCheck.key("the client's private key", key ?: return null))
            native = native.replace("\$PRIMARY_DNS", dns.getOrElse(0) { "1.1.1.1" }).replace("\$SECONDARY_DNS", dns.getOrElse(1) { "1.0.0.1" })
            // Checked line by line, one [Peer] only (ConfCheck); a config that fails is refused with its reason.
            Amnezia.parse(Amnezia.toLink(native))
            return native
        }
        val allowed = last.optJSONArray("allowed_ips")?.let { a -> (0 until a.length()).map { a.optString(it).trim() }.filter { it.isNotEmpty() } }
            ?: last.text("allowed_ips").split(',').map { it.trim() }.filter { it.isNotEmpty() }
        // Each field is checked before it goes in: a line break in one would add lines of its own to the .conf
        // (another [Peer] with narrower AllowedIPs, say). One bad field and the key is refused.
        val b = StringBuilder()
        b.append("[Interface]\n")
        b.append("PrivateKey = ${ConfCheck.key("the client's private key", key)}\n")
        b.append("Address = ${ConfCheck.cidrList("client_ip", address).joinToString(", ")}\n")
        if (dns.isNotEmpty()) b.append("DNS = ${dns.joinToString(", ")}\n")
        last.text("mtu").takeIf { it.isNotEmpty() }?.let { b.append("MTU = ${ConfCheck.mtu(it)}\n") }
        for (k in AWG_KEYS) {
            val v = last.text(k).ifEmpty { proto.text(k) }
            if (v.isNotEmpty()) b.append("$k = ${ConfCheck.awg(k, v)}\n")
        }
        b.append("\n[Peer]\n")
        b.append("PublicKey = ${ConfCheck.key("server_pub_key", serverKey)}\n")
        last.text("psk_key").takeIf { it.isNotEmpty() }?.let { b.append("PresharedKey = ${ConfCheck.key("psk_key", it)}\n") }
        val checkedHost = ConfCheck.host("hostName", host)
        b.append("Endpoint = ${if (':' in checkedHost) "[$checkedHost]" else checkedHost}:${ConfCheck.port("port", port)}\n")
        b.append("AllowedIPs = ${ConfCheck.cidrList("allowed_ips", allowed.ifEmpty { listOf("0.0.0.0/0", "::/0") }.joinToString(", ")).joinToString(", ")}\n")
        last.text("persistent_keep_alive").takeIf { it.isNotEmpty() && it != "0" }?.let { b.append("PersistentKeepalive = ${ConfCheck.keepalive(it)}\n") }
        val conf = b.toString()
        // The whole .conf once more, as libamnezia.so will read it.
        Amnezia.parse(Amnezia.toLink(conf))
        return conf
    }

    // ---------- asking Amnezia's API ----------

    /** The gateway asks for the digits in a picture; the second try needs the same private key. */
    class Captcha(val key: String, val id: String, val image: ByteArray, val hint: String, internal val privateKey: String)

    sealed class Outcome {
        class Added(val links: List<String>) : Outcome()
        class NeedsCaptcha(val captcha: Captcha) : Outcome()
    }

    /**
     * Turns a key into servers: at once for a self-hosted key, else through Amnezia's API. `answer`
     * is the captcha shown last time with what the user typed.
     */
    fun importKey(context: Context, text: String, answer: Pair<Captcha, String>? = null, halt: () -> Boolean = { false }, note: (String) -> Unit = {}): Outcome {
        val key = decode(text)
        if (!needsApi(key)) {
            val links = links(key, nameOf(key))
            if (links.isEmpty()) {
                throw LinkException(
                    if (key.has("userName") || key.has("password")) "This is a full-access AmneziaVPN key with the server's password; share a connection from AmneziaVPN instead"
                    else "This vpn:// key has no AmneziaWG or WireGuard server",
                )
            }
            return Outcome.Added(links)
        }
        val file = File(File(context.filesDir, "amnezia").apply { mkdirs() }, "key-${UUID.randomUUID()}.json")
        try {
            // The key and this phone's private key stay in the app's own folder, only while asking.
            file.writeText(
                if (answer == null) text.trim()
                else JSONObject().put("vpn_key", text.trim()).put("private_key", answer.first.privateKey).put("captcha_id", answer.first.id).put("captcha_solution", answer.second).toString(),
            )
            file.setReadable(false, false)
            file.setReadable(true, true)
            var result = ask(context, file, null, note)
            if (result is Asked.Unreachable && !halt()) {
                note("AmneziaVPN key: Amnezia's API isn't reachable straight; trying another of Bridge's ways")
                val route = Proton.apiRoute(context, halt, who = "Amnezia's API")
                if (route != null) {
                    try {
                        result = ask(context, file, route.port, note)
                    } finally {
                        route.stop()
                    }
                }
            }
            return when (result) {
                is Asked.Config -> {
                    val server = result.json.getJSONObject("server")
                    val links = links(server, nameOf(key, server), result.json.optString("private_key").ifEmpty { null })
                    if (links.isEmpty()) throw LinkException("Amnezia's API sent no AmneziaWG server for this key")
                    Outcome.Added(links)
                }
                is Asked.NeedsCaptcha -> {
                    val c = result.json
                    Outcome.NeedsCaptcha(Captcha(text.trim(), c.getString("captcha_id"), Base64Text.decodeBytes(c.getString("captcha_image")), c.optString("hint"), c.getString("private_key")))
                }
                is Asked.Unreachable -> throw IOException(result.why)
                is Asked.Failed -> throw IOException(result.why)
            }
        } finally {
            file.delete()
        }
    }

    private sealed class Asked {
        class Config(val json: JSONObject) : Asked()
        class NeedsCaptcha(val json: JSONObject) : Asked()
        class Unreachable(val why: String) : Asked()
        class Failed(val why: String) : Asked()
    }

    private fun ask(context: Context, file: File, via: Int?, note: (String) -> Unit): Asked {
        val exe = Amnezia.exe(context)
        if (!exe.exists()) return Asked.Failed("this build has no libamnezia.so")
        val args = listOf(exe.path, "register", "--key", file.path, "--uuid", installationId(context)) + Proton.dns(context) +
            (via?.let { listOf("--via", "127.0.0.1:$it") } ?: emptyList())
        val builder = ProcessBuilder(args).directory(file.parentFile).redirectErrorStream(true)
        CaCerts.apply(context, builder.environment())
        builder.environment()["HOME"] = file.parentFile!!.path
        builder.environment()["TMPDIR"] = context.cacheDir.path
        val p = builder.start()
        var result: Asked? = null
        val reader = Thread {
            runCatching {
                p.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        val t = line.removePrefix("BRIDGE-AMNEZIA ")
                        when {
                            // Never into the log: these carry this phone's private key.
                            t.startsWith("CONFIG ") -> result = Asked.Config(JSONObject(Base64Text.decode(t.removePrefix("CONFIG "))))
                            t.startsWith("CAPTCHA ") -> result = Asked.NeedsCaptcha(JSONObject(Base64Text.decode(t.removePrefix("CAPTCHA "))))
                            t.startsWith("UNREACHABLE ") -> result = Asked.Unreachable(t.removePrefix("UNREACHABLE "))
                            t.startsWith("ERROR ") -> result = Asked.Failed(t.removePrefix("ERROR "))
                            t.startsWith("NOTE ") -> note("AmneziaVPN key: ${t.removePrefix("NOTE ").take(200)}")
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }
        val until = System.currentTimeMillis() + ASK_MS
        while (Programs.exitCode(p) == null) {
            if (System.currentTimeMillis() > until) {
                p.destroy()
                return Asked.Unreachable("Amnezia's API didn't answer in time")
            }
            Thread.sleep(200)
        }
        reader.join(2_000)
        return result ?: Asked.Failed("libamnezia.so stopped without an answer")
    }

    /** One id for this installation, as the AmneziaVPN app sends its own. */
    private fun installationId(context: Context): String = synchronized(this) {
        val file = File(File(context.filesDir, "amnezia").apply { mkdirs() }, "installation_uuid")
        file.takeIf { it.exists() }?.readText()?.trim()?.takeIf { it.isNotEmpty() }
            ?: UUID.randomUUID().toString().also { file.writeText(it) }
    }
}
