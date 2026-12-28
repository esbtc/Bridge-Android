package io.github.m4hdisa.bridge

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * hide.me with the user's own hide.me account (the free plan is enough), through libamnezia.so's
 * hide.me commands (native/amnezia/hideme.go): it signs in once and keeps only the Access-Token
 * hide.me gives, never the password; each connection makes a WireGuard key of this phone's, asks
 * hide.me's API on the chosen free server for the peer, and runs the tunnel as a local SOCKS port.
 * Not made, sponsored or endorsed by eVenture Ltd. (hide.me).
 */
object HideMe {
    /** One of hide.me's free locations: the country, the server's short name for its API, and its name. */
    data class Place(val code: String, val host: String, val name: String, val city: String = "")

    /** The free locations as hide.me listed them on 2026-12-28, until it gives its own list. */
    val FREE = listOf(
        Place("NL", "free-nl-v4", "Netherlands", "Amsterdam"),
        Place("DE", "free-de-v4", "Germany", "Frankfurt"),
        Place("FR", "free-fr-v4", "France", "Paris"),
        Place("CH", "free-ch-v4", "Switzerland"),
        Place("FI", "free-fi-v4", "Finland", "Helsinki"),
        Place("GB", "free-uk-v4", "United Kingdom"),
        Place("US", "free-us-v4", "United States"),
    )

    /** Where a free account is made: an e-mail, then a user name and a password of one's own. */
    const val SIGN_UP_URL = "https://member.hide.me/en/checkout?plan=free"

    /** Codes for [Step.Failed]: hide.me refused the name or password; nothing of hide.me's answered; too long. */
    const val WRONG = 401
    const val UNREACHABLE = -1
    const val TIMED_OUT = -2

    private const val LOGIN_LIMIT_MS = 5 * 60_000L

    fun exe(context: Context) = File(context.applicationInfo.nativeLibraryDir, "libamnezia.so")

    fun dir(context: Context) = File(context.filesDir, "free/hideme").also { it.mkdirs() }

    private fun tokenFile(context: Context) = File(dir(context), "token.json")

    fun placesFile(context: Context) = File(context.filesDir, "free/bridge-places-${WayKind.HideMe.id}.json")

    /** The account signed in, or null. */
    fun user(context: Context): String? = runCatching { JSONObject(tokenFile(context).readText()).optString("user") }.getOrNull()?.ifEmpty { null }

    sealed interface Step {
        data object Idle : Step
        data object Working : Step
        /** hide.me's servers don't answer straight from here: another way to reach them is tried; `via` is it. */
        data class Routing(val via: String? = null) : Step
        data class Failed(val why: String, val code: Int? = null) : Step
    }

    private fun note(context: Context, text: String) {
        runCatching { File(context.filesDir, BridgeVpnService.WARP_LOG_FILE).appendText("$text\n") }
    }

    /** The places as libamnezia.so prints them (`[{code, host, name, city}]`); a bad one is left out. */
    fun parsePlaces(text: String): List<Place> = runCatching {
        val a = JSONArray(text)
        (0 until a.length()).mapNotNull { i ->
            val o = a.optJSONObject(i) ?: return@mapNotNull null
            val code = o.optString("code").uppercase()
            val host = o.optString("host").lowercase()
            if (!Regex("^[A-Z]{2}$").matches(code) || !Regex("^[a-z0-9-]+$").matches(host)) null else Place(code, host, o.optString("name"), o.optString("city"))
        }
    }.getOrDefault(emptyList())

    /** As the other networks' places: the country code is the location. */
    fun asFree(places: List<Place>): List<FreePlace> = places.map { FreePlace(it.code, it.code, it.city.ifEmpty { it.name }) }

    fun known(context: Context): List<Place> = runCatching { parsePlaces(placesFile(context).readText()) }.getOrDefault(emptyList()).ifEmpty { FREE }

    /** The servers to try for `location` (a country code; empty is Auto, every free one in hide.me's order). */
    fun hostsFor(location: String, places: List<Place>): List<String> {
        val list = places.ifEmpty { FREE }
        if (location.isEmpty()) return list.map { it.host }.distinct()
        val here = list.filter { it.code.equals(location, ignoreCase = true) }.map { it.host }
        return here.ifEmpty { FREE.filter { it.code.equals(location, ignoreCase = true) }.map { it.host } }.ifEmpty { list.map { it.host } }.distinct()
    }

    fun start(context: Context, args: List<String>): Process {
        val d = dir(context)
        val builder = ProcessBuilder(listOf(exe(context).path) + args + listOf("--data", d.path) + Proton.dns(context)).directory(d).redirectErrorStream(true)
        CaCerts.apply(context, builder.environment())
        builder.environment()["HOME"] = d.path
        builder.environment()["TMPDIR"] = context.cacheDir.path
        return builder.start()
    }

    /** The output's line for `what` ("OK", "PLACES", "ERROR", "UNREACHABLE"), without its tag. */
    private fun line(out: String, what: String) = out.lines().map { it.trim() }.firstOrNull { it.startsWith("BRIDGE-AMNEZIA $what") }?.removePrefix("BRIDGE-AMNEZIA $what")?.trim()

    /** Asks hide.me for its free locations (straight, else through another way), and keeps them. */
    fun places(context: Context): List<FreePlace> {
        fun ask(route: Opened?): String {
            val p = start(context, listOf("hideme-places") + (route?.let { listOf("--via", "127.0.0.1:${it.port}") } ?: emptyList()))
            return p.inputStream.bufferedReader().readText()
        }
        var out = ask(null)
        if (line(out, "PLACES") == null && line(out, "UNREACHABLE") != null) {
            val route = Proton.apiRoute(context, { false }, who = "hide.me")
            out = try { if (route != null) ask(route) else out } finally { route?.stop() }
        }
        val places = parsePlaces(line(out, "PLACES") ?: throw IOException(line(out, "ERROR") ?: line(out, "UNREACHABLE") ?: "hide.me gave no locations"))
        if (places.isEmpty()) throw IOException("hide.me gave no free locations")
        runCatching { placesFile(context).writeText(JSONArray(places.map { JSONObject().put("code", it.code).put("host", it.host).put("name", it.name).put("city", it.city) }).toString()) }
        return asFree(places)
    }

    /**
     * One sign-in. hide.me's API is on its VPN servers themselves, so it is tried straight first; when
     * nothing answers, through another of Bulldozer's ways (`signInVia` "auto"), or only the way chosen
     * ("direct", "warp", "psiphon", "lantern", "tor" or "server:<id>").
     */
    class Login(private val context: Context, user: String, password: String, signInVia: String = "auto", private val onStep: (Step, String?) -> Unit) {
        @Volatile private var process: Process? = null
        @Volatile private var route: Opened? = null
        @Volatile private var cancelled = false
        @Volatile private var ended = false

        init {
            Thread {
                try {
                    var failed: Step.Failed? = null
                    if (signInVia == "auto" || signInVia == "direct") {
                        onStep(Step.Working, null)
                        failed = attempt(user, password)
                    }
                    if (!cancelled && signInVia != "direct" && (signInVia != "auto" || failed?.code == UNREACHABLE)) {
                        onStep(Step.Routing(), null)
                        route = Proton.apiRoute(context, { cancelled }, { v -> if (!cancelled) onStep(Step.Routing(v), null) }, only = signInVia.takeIf { it != "auto" }, who = "hide.me")
                        failed = if (cancelled) null else if (route == null) Step.Failed("None of Bulldozer's ways reached hide.me", UNREACHABLE) else {
                            onStep(Step.Working, null)
                            attempt(user, password)
                        }
                    }
                    if (!cancelled && failed != null) onStep(failed, null)
                } catch (e: Throwable) {
                    if (!cancelled) onStep(Step.Failed(e.message ?: e.javaClass.simpleName), null)
                } finally {
                    ended = true
                    close()
                }
            }.apply { isDaemon = true }.start()
            Thread {
                val until = System.currentTimeMillis() + LOGIN_LIMIT_MS
                while (!ended && !cancelled && System.currentTimeMillis() < until) runCatching { Thread.sleep(1000) }
                if (!ended && !cancelled) {
                    cancel()
                    note(context, "hide.me sign-in: stopped after ${LOGIN_LIMIT_MS / 60_000} minutes")
                    onStep(Step.Failed("Signing in took too long", TIMED_OUT), null)
                }
            }.apply { isDaemon = true }.start()
        }

        /** One run of the sign-in; null when it worked, else why not. */
        private fun attempt(user: String, password: String): Step.Failed? {
            val hosts = known(context).map { it.host }.joinToString(",")
            val via = route?.let { listOf("--via", "127.0.0.1:${it.port}") } ?: emptyList()
            val p = runCatching { start(context, listOf("hideme-login", "--hosts", hosts) + via) }.getOrElse { return Step.Failed(it.message ?: "hide.me isn't in this build") }
            process = p
            if (cancelled) {
                p.destroy()
                return null
            }
            runCatching {
                p.outputStream.bufferedWriter().apply {
                    write(user.trim() + "\n")
                    write(password + "\n")
                    flush()
                    close()
                }
            }
            val out = runCatching { p.inputStream.bufferedReader().readText() }.getOrDefault("")
            line(out, "OK")?.let {
                note(context, "hide.me sign-in: signed in")
                onStep(Step.Idle, runCatching { JSONObject(it).optString("user") }.getOrNull()?.ifEmpty { null } ?: user.trim())
                return null
            }
            line(out, "UNREACHABLE")?.let {
                note(context, "hide.me sign-in: hide.me didn't answer (${it.take(200)})")
                return Step.Failed(it, UNREACHABLE)
            }
            val why = line(out, "ERROR") ?: out.lines().lastOrNull { it.isNotBlank() }?.take(200) ?: "hide.me's sign-in stopped"
            note(context, "hide.me sign-in: $why")
            return Step.Failed(why, if (why.contains("(401)")) WRONG else null)
        }

        private fun close() {
            process?.destroy()
            val r = synchronized(this) { route.also { route = null } }
            r?.stop()
        }

        fun cancel() {
            cancelled = true
            close()
        }
    }

    /** Signs out on this phone: the token goes. hide.me has no call to end a token; it expires by itself. */
    fun signOut(context: Context) {
        tokenFile(context).delete()
    }
}
