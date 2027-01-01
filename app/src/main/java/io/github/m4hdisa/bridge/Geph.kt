package io.github.m4hdisa.bridge

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Geph (geph.io) with an account of its own: Bulldozer's code for the network's own client, geph5-client,
 * built from Geph's public source (MPL-2.0) as libgeph.so with one small change of Bulldozer's (native/geph):
 * GEPH_UPSTREAM_SOCKS5 sends all of its connections through another way's local SOCKS port.
 *
 * An account is made the first time Geph is used, with no e-mail or password: Geph's own proof of work
 * (start_registration / poll_registration on its control socket) gives an account code, kept encrypted
 * with the app's other secrets (Store.gephSecret). The user may type in an account code of their own
 * instead. A free account leaves only from Geph's free exits. Geph is not made, sponsored or endorsed by Gephyra OÜ or the Geph project.
 *
 * Without Android in it (but the settings), so unit tests can check the config, the lists and the choice.
 */
object Geph {
    const val PREFS = "geph"
    private const val KEY_SECRET = "secret"
    private const val KEY_OWN = "own"
    private const val KEY_PLUS = "plus"
    private const val KEY_EXITS = "exits"
    private const val KEY_LATENCY = "latency"

    /** How long a measured latency counts for Auto. */
    const val LATENCY_FRESH_MS = 3L * 24 * 3600_000

    /** Where Geph's free exits were on 2026-12-29 (its net_status), shown until its own list has come once. */
    val FREE_COUNTRIES = listOf("CA", "LT", "NL", "PL")

    /** One of Geph's exits: its country, city, and whether a free account may use it. */
    data class Exit(val country: String, val city: String, val free: Boolean, val load: Double)

    // ---------- the account ----------

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /**
     * The account code in use, or null before one has been made or typed in. It is kept encrypted
     * with the other secrets (Store.gephSecret, in Vault/SECRET_KEYS); a code an older version
     * left in plain text in Geph's own settings is moved over on first read and only then taken
     * out of there, so a failed move loses nothing.
     */
    fun secret(context: Context): String? {
        val store = Store(context)
        store.gephSecret?.let { return it }
        val legacy = prefs(context).getString(KEY_SECRET, null)?.takeIf { it.isNotBlank() } ?: return null
        store.gephSecret = legacy
        if (store.gephSecret == legacy) prefs(context).edit().remove(KEY_SECRET).apply()
        return legacy
    }

    /** Whether the code is one the user typed in, not one Bulldozer made. */
    fun ownAccount(context: Context): Boolean = prefs(context).getBoolean(KEY_OWN, false)

    /** Whether Geph said the account is Plus (paid) the last time it was asked. */
    fun plus(context: Context): Boolean = prefs(context).getBoolean(KEY_PLUS, false)

    fun keep(context: Context, secret: String, own: Boolean) {
        Store(context).gephSecret = secret.trim()
        // No plain copy is left behind in Geph's own settings.
        prefs(context).edit().remove(KEY_SECRET).putBoolean(KEY_OWN, own).putBoolean(KEY_PLUS, false).apply()
    }

    fun keepPlus(context: Context, plus: Boolean) = prefs(context).edit().putBoolean(KEY_PLUS, plus).apply()

    /** Forgets the account; the next use makes a new free one. */
    fun forget(context: Context) {
        Store(context).clearGephSecret()
        prefs(context).edit().remove(KEY_SECRET).remove(KEY_OWN).remove(KEY_PLUS).apply()
        File(context.filesDir, "geph").deleteRecursively()
    }

    /**
     * Whether text looks like a Geph account code. Geph's codes are digits (shown in groups of four with
     * spaces); spaces and dashes are taken out.
     */
    fun cleanCode(text: String): String? = text.filter { !it.isWhitespace() && it != '-' }.takeIf { Regex("^[0-9]{8,64}$").matches(it) }

    // ---------- the config ----------

    /** Geph's own brokers and their keys, as geph5-client's default config at the tag that is built (binaries/geph5-app/default-config.yaml). */
    private fun broker(): JSONObject = JSONObject().put(
        "priority_race",
        JSONObject()
            .put("1500", JSONObject().put("aws_lambda", JSONObject().put("function_name", "geph-lambda-bouncer").put("region", "us-east-1").put("obfs_key", "855MJGAMB58MCPJBB97NADJ36D64WM2T:C4TN2M1H68VNMRVCCH57GDV2C5VN6V3RB8QMWP235D0P4RT2ACV7GVTRCHX3EC37")))
            .put("1000", JSONObject().put("fronted", JSONObject().put("front", "https://gcore.com/").put("host", "broker-gcore.geph.io")))
            .put("0", JSONObject().put("fronted", JSONObject().put("front", "https://fonts.bunny.net/").put("host", "geph-broker-d5ff98b7.b-cdn.net")))
            .put("500", JSONObject().put("fronted", JSONObject().put("front", "https://www.cdn77.com/").put("host", "1826209743.rsc.cdn77.org"))),
    )

    private fun brokerKeys(): JSONObject = JSONObject()
        .put("master", "88c1d2d4197bed815b01a22cadfc6c35aa246dddb553682037a118aebfaa3954")
        .put("mizaru_free", "0558216cbab7a9c46f298f4c26e171add9af87d0694988b8a8fe52ee932aa754")
        .put("mizaru_plus", "cf6f58868c6d9459b3a63bc2bd86165631b3e916bad7f62b578cd9614e0bcb3b")
        .put(
            "mizaru_bw",
            "3082010a0282010100d0ae53a794ea37bf2e100cb3a872177ec6c11e8375fdcbf92960ce0293465674eb1426a1841b7622a58979a5ff3f8aa2301a621545e9b90bb39d1a6bfda19d6ca1aae74a3192ddfd2b9558eb652c3c2c22f42bdde272852fb67d93cae5846213512c474bf799844aee019bf718f6fa64223be06364459fc8dec66796b141d450d730c4fffe1cac7df8f05591560afa44bcf274f6c0e2303b39c21ab09d19b459ee594512b8341f3d407c026e2509f42c6d89f82f6a3a36fd5c05ad423cd99ad39089403eb9122ea60ef6648afff65438e8e26ce41fa55b9b18741965c77a627bae947bd38fc345e9adab42d6c458f6e194e4232cfd3f04924d5a5e932fe769610203010001",
        )

    /** Where to leave from, as Geph's ExitConstraint: "auto" or one country. */
    fun exitConstraint(country: String?): Any = country?.uppercase()?.takeIf { Regex("^[A-Z]{2}$").matches(it) }?.let { JSONObject().put("country", it) } ?: "auto"

    /**
     * geph5-client's config (YAML, which JSON is), with exactly its keys: it refuses unknown ones. `socks` null
     * and `dryRun` set make an engine that only answers on its control socket (making an account, the lists).
     */
    fun config(socks: Int?, control: String, cache: String, secret: String?, country: String?, dryRun: Boolean): JSONObject = JSONObject()
        .put("socks5_listen", socks?.let { "127.0.0.1:$it" } ?: JSONObject.NULL)
        .put("http_proxy_listen", JSONObject.NULL)
        .put("pac_listen", JSONObject.NULL)
        .put("control_listen", JSONObject.NULL)
        .put("control_listen_unix", control)
        .put("exit_constraint", exitConstraint(country))
        // Only through bridges: a direct connection to an exit is what a firewall sees first.
        .put("allow_direct", false)
        .put("cache", cache)
        .put("broker", broker())
        .put("tunneled_broker", JSONObject().put("direct", "https://broker.geph.io"))
        .put("broker_keys", brokerKeys())
        .put("port_forward", JSONArray())
        .put("spoof_dns", false)
        .put("passthrough_china", false)
        .put("allow_lan", false)
        .put("dry_run", dryRun)
        .put("credentials", if (secret != null) JSONObject().put("secret", secret) else JSONObject().put("secret", ""))
        .put("sess_metadata", JSONObject())
        .put("task_limit", JSONObject.NULL)

    /** The keys geph5-client's Config has at the built tag (it refuses any other). */
    val CONFIG_KEYS = setOf(
        "socks5_listen", "http_proxy_listen", "pac_listen", "control_listen", "control_listen_unix", "exit_constraint", "allow_direct",
        "cache", "broker", "tunneled_broker", "broker_keys", "port_forward", "spoof_dns", "passthrough_china", "allow_lan", "dry_run",
        "credentials", "sess_metadata", "task_limit",
    )

    // ---------- the control socket (newline-delimited JSON-RPC 2.0) ----------

    private var ids = 0

    fun request(method: String, vararg params: Any?): String = JSONObject()
        .put("jsonrpc", "2.0")
        .put("method", method)
        .put("params", JSONArray().also { a -> params.forEach { a.put(it ?: JSONObject.NULL) } })
        .put("id", synchronized(this) { ++ids })
        .toString()

    class RpcError(message: String) : java.io.IOException(message)

    /** The result of an answer; a JSON-RPC error, or a method's own Err, is thrown. */
    fun result(answer: String): Any? {
        val o = JSONObject(answer)
        o.optJSONObject("error")?.let { throw RpcError(it.optString("message", "error")) }
        val r = o.opt("result")
        // Methods that return Result<T, String> answer {"Ok": ...} or {"Err": "..."}.
        if (r is JSONObject && r.length() == 1) {
            if (r.has("Err")) throw RpcError(r.opt("Err").toString())
            if (r.has("Ok")) return r.opt("Ok")
        }
        return r
    }

    /** poll_registration's answer: how far the proof of work is (0..1), and the account code once it is done. */
    fun registration(result: Any?): Pair<Double, String?> {
        val o = result as? JSONObject ?: return 0.0 to null
        return o.optDouble("progress", 0.0) to o.optString("secret").takeIf { !o.isNull("secret") && it.isNotBlank() }
    }

    /**
     * conn_info's answer: the exit's country and city once connected, null while connecting. Tagged by "state":
     * {"state":"Connected","sessions":[{"protocol":"sosistab3","bridge":..,"exit":{"country":"LT","city":"Siauliai",..}}]}
     * or {"state":"Connecting"}.
     */
    fun connectedExit(result: Any?): Exit? {
        val o = result as? JSONObject ?: return null
        if (!o.optString("state").equals("Connected", ignoreCase = true)) return null
        val s = o.optJSONArray("sessions")?.optJSONObject(0) ?: return null
        val e = s.optJSONObject("exit") ?: return null
        return Exit(e.optString("country").uppercase(), e.optString("city"), true, e.optDouble("load", 0.0))
    }

    /** net_status's answer: every exit, each with the account levels allowed on it. */
    fun exits(result: Any?): List<Exit> {
        val all = (result as? JSONObject)?.optJSONObject("exits") ?: return emptyList()
        return all.keys().asSequence().mapNotNull { key ->
            val a = all.optJSONArray(key) ?: return@mapNotNull null
            val d = a.optJSONObject(1) ?: return@mapNotNull null
            val meta = a.optJSONObject(2)
            val levels = meta?.optJSONArray("allowed_levels")
            val free = levels != null && (0 until levels.length()).any { levels.optString(it).equals("free", ignoreCase = true) }
            val country = d.optString("country").uppercase().takeIf { it.length == 2 } ?: return@mapNotNull null
            Exit(country, d.optString("city"), free, d.optDouble("load", 0.0))
        }.toList()
    }

    /** The countries a user may leave from: a free account only Geph's free exits'. */
    fun countries(exits: List<Exit>, plus: Boolean): List<String> = exits.filter { plus || it.free }.map { it.country }.distinct().sorted()

    /** get_user_info_by_cred's answer: whether the account is Plus. */
    fun isPlus(result: Any?): Boolean {
        val o = result as? JSONObject ?: return false
        val level = o.optString("level")
        if (level.equals("plus", ignoreCase = true)) return true
        val expires = o.optLong("plus_expires_unix", 0)
        return expires > System.currentTimeMillis() / 1000
    }

    // ---------- the exit list and Auto ----------

    fun keepExits(context: Context, exits: List<Exit>) {
        val a = JSONArray(exits.map { JSONObject().put("country", it.country).put("city", it.city).put("free", it.free).put("load", it.load) })
        prefs(context).edit().putString(KEY_EXITS, a.toString()).apply()
    }

    fun knownExits(context: Context): List<Exit> = runCatching {
        val a = JSONArray(prefs(context).getString(KEY_EXITS, "[]"))
        (0 until a.length()).map { a.getJSONObject(it) }.map { Exit(it.getString("country"), it.optString("city"), it.optBoolean("free"), it.optDouble("load")) }
    }.getOrDefault(emptyList())

    /** The latencies measured through each country's exit: country to (ms, when). */
    fun latencies(context: Context): Map<String, Pair<Int, Long>> = runCatching {
        val o = JSONObject(prefs(context).getString(KEY_LATENCY, "{}"))
        o.keys().asSequence().associateWith { o.getJSONArray(it).let { a -> a.getInt(0) to a.getLong(1) } }
    }.getOrDefault(emptyMap())

    fun keepLatency(context: Context, country: String, ms: Int, now: Long = System.currentTimeMillis()) {
        val o = runCatching { JSONObject(prefs(context).getString(KEY_LATENCY, "{}")) }.getOrDefault(JSONObject())
        o.put(country.uppercase(), JSONArray().put(ms).put(now))
        prefs(context).edit().putString(KEY_LATENCY, o.toString()).apply()
    }

    /**
     * Auto: the allowed country whose exit answered quickest in the last LATENCY_FRESH_MS; null (Geph's own
     * choice) when none was measured lately. A country not allowed (a free account and a Plus exit) is never picked.
     */
    fun pickAuto(allowed: List<String>, latencies: Map<String, Pair<Int, Long>>, now: Long = System.currentTimeMillis()): String? =
        latencies.filter { (c, v) -> (allowed.isEmpty() || c in allowed) && now - v.second < LATENCY_FRESH_MS && v.first > 0 }
            .minByOrNull { it.value.first }?.key
}
