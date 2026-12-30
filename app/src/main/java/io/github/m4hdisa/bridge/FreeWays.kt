package io.github.m4hdisa.bridge

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.URL
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

/**
 * An open tunnel: its local SOCKS port, what runs it, and how to end it. `authed`: the port asks for Bulldozer's
 * local password (LocalSocks), so whatever goes through it gives it.
 */
class Opened(val port: Int, private val process: Process? = null, private val check: (() -> Boolean)? = null, val authed: Boolean = false, private val close: () -> Unit) {
    init {
        if (authed) LocalSocks.mark(port)
    }

    val alive get() = check?.invoke() ?: (process == null || Programs.exitCode(process) == null)

    fun stop() = runCatching { close() }.let { if (authed) LocalSocks.unmark(port) }
}

/** Running Bridge's helper programs, the same on every Android version it supports. */
object Programs {
    fun exitCode(p: Process): Int? = try {
        p.exitValue()
    } catch (_: IllegalThreadStateException) {
        null
    }

    private val issued = java.util.concurrent.ConcurrentHashMap<Int, Long>()

    /**
     * A port free on 127.0.0.1 now, for a program to listen on. Not one handed out in the last minute, so two
     * programs started at once never get the same one; a port handed out afresh asks for no password until its
     * program is up (LocalSocks). The program itself fails when another app took the port meanwhile, and is then
     * started again on another (see retryOnPortTaken).
     */
    fun freePort(): Int {
        val now = System.currentTimeMillis()
        issued.entries.removeIf { now - it.value > 60_000 }
        repeat(20) {
            val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            if (issued.putIfAbsent(port, now) == null) {
                LocalSocks.unmark(port)
                return port
            }
        }
        return ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }.also { LocalSocks.unmark(it) }
    }

    /** Whether a program's error says its port was taken (by another app between freePort and its start). */
    fun portTaken(message: String?): Boolean = message != null && (message.contains("address already in use", ignoreCase = true) || message.contains("EADDRINUSE"))

    /** Runs `start` on a fresh port, again on another one (up to three times) when the port turned out to be taken. */
    fun <T> retryOnPortTaken(start: (Int) -> T): T {
        var last: Exception? = null
        repeat(3) {
            try {
                return start(freePort())
            } catch (e: IOException) {
                if (!portTaken(e.message)) throw e
                last = e
            }
        }
        throw last ?: IOException("no free port")
    }

    /** Waits up to `ms`, in short steps, until `over`. */
    fun pause(ms: Long, over: () -> Boolean) {
        val until = System.nanoTime() + ms * 1_000_000
        while (!over() && System.nanoTime() < until) Thread.sleep(100)
    }
}

/** A bridge of Tor's that answered a test, and how quickly. */
data class TorBridge(val line: String, val ms: Int)

/** A location a network offers: its own code, and the country it is in when the code says. */
data class FreePlace(val code: String, val country: String?, val name: String)

/**
 * Opera's free VPN, VeePN's free locations, VPN Gate's volunteer servers, and Tor: networks that
 * each end as a local SOCKS5 port, for sing-box to use or for another tunnel to run inside or
 * around (see Tunnels). As on Windows (src/main/ways.ts). The first three run in Bridge's own
 * libfree.so (native/free); Tor is the Tor Project's own program with its lyrebird for bridges.
 * None is made, sponsored or endorsed by the companies and the projects behind those networks.
 */
class FreeWays(private val context: Context, private val note: (String) -> Unit) {
    // Lantern repeats the same error every few seconds while its servers are out of reach; in the Logs page
    // (its last 800 lines) that pushed out everything else. Each message goes in once, at most 15 a run.
    private val lanternSeen = HashSet<String>()
    private fun noteLantern(line: String) {
        val key = line.replace(Regex("time=\"[^\"]*\""), "").replace(Regex("\\[(ipv4|ipv6|domain)]|\\d+(\\.\\d+)?(ms|s)\\b"), "").trim()
        synchronized(lanternSeen) {
            if (lanternSeen.size >= 15 || !lanternSeen.add(key)) return
            if (lanternSeen.size == 15) return note("[lantern] ${line.take(300)} (more of Lantern's messages left out)")
        }
        note("[lantern] ${line.take(300)}")
    }
    private val libs = File(context.applicationInfo.nativeLibraryDir)
    private val exe = File(libs, "libfree.so")
    private val torExe = File(libs, "libtor.so")
    private val lyrebird = File(libs, "liblyrebird.so")
    private val lanternExe = File(libs, "liblantern.so")
    private val dir = File(context.filesDir, "free")
    private val torDir = File(dir, "tor")
    private val running = CopyOnWriteArraySet<Process>()

    class Options(
        /** The local SOCKS port of the tunnel it runs inside; null uses the phone's own line. */
        val through: Int? = null,
        /** What that tunnel is, for a data folder of its own. */
        val inside: String? = null,
        /** Set for a Tor that only carries a sign-in: it keeps its files apart, since another Tor may be running. */
        val apart: String? = null,
        val progress: (Int, String) -> Unit = { _, _ -> },
        val cancelled: () -> Boolean,
        /** Firefox VPN's core goes inside this one and can't give the local password: its port asks for none (LocalSocks). */
        val openPort: Boolean = false,
    )

    /** The network's own API didn't answer, so there was no server to try. */
    private class SignInFailed(message: String) : IOException(message)

    fun installed(kind: WayKind): Boolean = isInstalled(context, kind)

    /** Ends every program started here. */
    fun stop() {
        for (p in running) p.destroy()
        running.clear()
        // Geph's configs hold the account code; none is left once its programs are stopped.
        File(context.filesDir, "geph").listFiles { f -> f.name.endsWith(".json") }?.forEach { it.delete() }
    }

    private fun run(args: List<String>, env: Map<String, String> = emptyMap(), openPort: Boolean = false, onLine: (String) -> Unit): Process {
        dir.mkdirs()
        val builder = ProcessBuilder(args).directory(dir).redirectErrorStream(true)
        // Go looks for certificates in Linux folders; Android keeps them here.
        CaCerts.apply(context, builder.environment())
        builder.environment()["HOME"] = dir.path
        builder.environment()["TMPDIR"] = context.cacheDir.path
        builder.environment().putAll(env)
        // A port that asks for no password (for Firefox VPN's core, which can't give it): the program isn't given one.
        if (openPort) LocalSocks.env().keys.forEach { builder.environment().remove(it) }
        val p = builder.start()
        running += p
        Thread {
            runCatching { p.inputStream.bufferedReader().useLines { lines -> lines.forEach { if (it.isNotBlank()) onLine(it.trim()) } } }
            running -= p
        }.apply { isDaemon = true }.start()
        return p
    }

    private fun end(p: Process) {
        p.destroy()
        running -= p
    }

    /** libfree.so prints one JSON event a line. */
    private fun runFree(args: List<String>, tag: String, openPort: Boolean = false, onEvent: (JSONObject) -> Unit): Process {
        if (!exe.exists()) throw IOException("this build has no libfree.so")
        return run(listOf(exe.path) + args, openPort = openPort) { line ->
            val e = runCatching { JSONObject(line) }.getOrNull() ?: return@run note("[$tag] $line")
            if (e.optString("type") == "log") note("[$tag] ${e.optString("text")}")
            onEvent(e)
        }
    }

    // ---------- Opera, VeePN and VPN Gate ----------

    private fun placesFile(kind: WayKind) = File(dir, "bridge-places-${kind.id}.json")

    /** The locations a network offered last; empty until it has been asked once. */
    fun knownPlaces(kind: WayKind): List<FreePlace> = if (kind == WayKind.Geph) gephPlaces() else if (kind == WayKind.Pool) ExitPool.places(context) else if (kind == WayKind.Browsec) browsecPlaces(Browsec.cached(context)) else runCatching { readPlaces(JSONArray(placesFile(kind).readText())) }.getOrDefault(emptyList())

    /** Browsec's countries with a free server, from its list. */
    private fun browsecPlaces(servers: List<Browsec.Server>): List<FreePlace> = Browsec.countries(servers).map { FreePlace(it, it, "") }

    private fun readPlaces(a: JSONArray): List<FreePlace> = (0 until a.length()).map { a.getJSONObject(it) }.map {
        FreePlace(it.getString("code"), it.optString("country").ifEmpty { null }?.uppercase(), it.optString("name"))
    }

    private fun keepPlaces(kind: WayKind, e: JSONObject) {
        val a = e.optJSONArray("locations")?.takeIf { it.length() > 0 } ?: return
        runCatching { placesFile(kind).writeText(a.toString()) }
    }

    /** Asks a network for its locations, when none are known yet. Takes a few seconds. */
    fun findPlaces(kind: WayKind): List<FreePlace> {
        knownPlaces(kind).takeIf { it.isNotEmpty() }?.let { return it }
        if (!installed(kind)) return emptyList()
        if (kind == WayKind.Lantern) return findLanternPlaces()
        if (kind == WayKind.Proton) return runCatching { Proton.places(context) }.getOrElse { note("Proton VPN: no countries (${it.message})"); emptyList() }
        if (kind == WayKind.Browsec) return browsecPlaces(Browsec.fetch(context))
        if (kind == WayKind.Geph) return findGephPlaces()
        if (kind == WayKind.Pool) return ExitPool.places(context)
        val p = runFree(listOf(kind.id, "--locations", "--dir", dir.path), kind.id) { if (it.optString("type") == "locations") keepPlaces(kind, it) }
        Programs.pause(PLACES_MS) { Programs.exitCode(p) != null }
        // Its last line may still be on its way to the file.
        Programs.pause(500) { knownPlaces(kind).isNotEmpty() }
        end(p)
        return knownPlaces(kind)
    }

    /**
     * `patient` (see native/free): the network is asked again for a while when it has no server to give.
     * Without it that counts as signing in not working from here, and Tor is tried for it. As on Windows (ways.ts).
     */
    fun openNetwork(kind: WayKind, location: String, o: Options): Opened = try {
        startNetwork(kind, location, o, null, patient = o.through != null || !installed(WayKind.Tor))
    } catch (e: SignInFailed) {
        if (o.through != null || o.cancelled() || !installed(WayKind.Tor)) throw e
        // Only signing in fails from here: do that one thing through Tor, then go straight to the servers.
        // Opera's API tells Iranian addresses it has no server, whatever the hour; its servers take them.
        note("${kind.label}: signing in from this network gives no server (${e.message}), so Bridge signs in through Tor")
        o.progress(R.string.progress_sign_in_tor, kind.label)
        val tor = try {
            openTor("", Options(apart = "sign-in-${kind.id}", cancelled = o.cancelled))
        } catch (why: IOException) {
            if (o.cancelled()) throw why
            note("${kind.label}: Tor didn't open either (${why.message}), so Bridge goes on asking from here")
            null
        }
        if (tor == null) {
            startNetwork(kind, location, o, null, patient = true)
        } else {
            try {
                startNetwork(kind, location, o, tor.port, patient = true)
            } finally {
                tor.stop()
            }
        }
    }

    private fun startNetwork(kind: WayKind, location: String, o: Options, signInThrough: Int?, patient: Boolean): Opened {
        val port = Programs.freePort()
        val args = buildList {
            addAll(listOf(kind.id, "--bind", "127.0.0.1:$port", "--dir", dir.path))
            if (location.isNotEmpty()) addAll(listOf("--region", location))
            o.through?.let { addAll(listOf("--upstream", "127.0.0.1:$it")) }
            if (patient) add("--patient")
            signInThrough?.let { addAll(listOf("--api-proxy", "127.0.0.1:$it")) }
        }
        val said = LinkedBlockingQueue<Any>()
        val p = runFree(args, kind.id, o.openPort) { e ->
            when (e.optString("type")) {
                "locations" -> keepPlaces(kind, e)
                "ready" -> said.offer(true)
                "error" -> said.offer(if (e.optBoolean("signIn")) SignInFailed(e.optString("text")) else IOException(e.optString("text")))
            }
        }
        val until = System.currentTimeMillis() + READY_MS
        while (true) {
            val answer = said.poll(150, TimeUnit.MILLISECONDS)
            // libfree.so's port asks for the local password (LocalSocks).
            if (answer == true) return Opened(port, p, authed = !o.openPort) { end(p) }
            val ended = Programs.exitCode(p) != null
            if (answer == null && !ended && !o.cancelled() && System.currentTimeMillis() < until) continue
            // Its reason may come just after it ended.
            val why = answer as? IOException ?: (if (ended) said.poll(500, TimeUnit.MILLISECONDS) as? IOException else null)
            end(p)
            throw why ?: IOException(if (o.cancelled()) "cancelled" else if (ended) "${kind.label} stopped" else "${kind.label} did not connect within ${READY_MS / 1000} s")
        }
    }

    // ---------- Lantern ----------

    private val lanternDir get() = File(dir, "lantern")

    /** "BRIDGE-LANTERN PLACES [...]": Lantern's countries, kept as the other networks' are. */
    private fun lanternPlaces(line: String): Boolean {
        val json = line.removePrefix("BRIDGE-LANTERN PLACES ").takeIf { it != line } ?: return false
        runCatching { keepPlaces(WayKind.Lantern, JSONObject().put("locations", JSONArray(json))) }
        return true
    }

    /**
     * One Lantern at a time: its settings and its device id live in one folder, which two cores
     * shouldn't share. Null when another one is still running.
     */
    private fun runLantern(args: List<String>, onLine: (String) -> Unit): Process? = synchronized(LANTERN_LOCK) {
        val listing = "--list" in args
        lantern?.takeIf { Programs.exitCode(it) == null }?.let { running ->
            // A connection doesn't wait for, or fail on, a run that only asks for the countries (Windows
            // never makes it wait either): that one ends. Another connection's Lantern stays.
            if (listing || !lanternListing) return null
            end(running)
            runCatching { running.waitFor(2, TimeUnit.SECONDS) }
        }
        lanternDir.mkdirs()
        run(listOf(lanternExe.path) + args + listOf("--data", lanternDir.path) + realNetwork(), onLine = onLine).also {
            lantern = it
            lanternListing = listing
        }
    }

    /**
     * The phone's real network (Wi-Fi or mobile data) for Lantern's core: Android doesn't let its
     * sing-box look it up (netlink), so Bridge tells it. Bridge is left out of its own VPN, so the
     * active network is the real one; when it isn't, the first network with internet that isn't a VPN.
     */
    private fun realNetwork(): List<String> = runCatching {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        fun real(n: android.net.Network) = connectivity.getNetworkCapabilities(n)?.let {
            it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } == true
        @Suppress("DEPRECATION")
        val network = connectivity.activeNetwork?.takeIf { real(it) } ?: connectivity.allNetworks.firstOrNull { real(it) } ?: return emptyList()
        val name = connectivity.getLinkProperties(network)?.interfaceName ?: return emptyList()
        val index = runCatching { NetworkInterface.getByName(name)?.index }.getOrNull() ?: 0
        val caps = connectivity.getNetworkCapabilities(network)
        val type = when {
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
            caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ethernet"
            else -> "wifi"
        }
        listOf("--iface", name, "--iface-index", "$index", "--iface-type", type)
    }.getOrDefault(emptyList())

    private fun findLanternPlaces(): List<FreePlace> {
        val p = runLantern(listOf("--list", "--timeout", "90s")) { line -> if (!lanternPlaces(line) && Regex("could not|level=(WARN|ERROR)").containsMatchIn(line)) noteLantern(line) } ?: return knownPlaces(WayKind.Lantern)
        Programs.pause(LANTERN_PLACES_MS) { Programs.exitCode(p) != null }
        Programs.pause(500) { knownPlaces(WayKind.Lantern).isNotEmpty() }
        end(p)
        return knownPlaces(WayKind.Lantern)
    }

    /**
     * Lantern's own client core (radiance) as a local SOCKS/HTTP proxy: it fetches its servers through
     * its own ways past filtering. Inside a relay (`o.through`), its servers are dialled through that
     * relay's local SOCKS port (--through; Bridge's small hook inside radiance), and that run keeps its
     * files apart from the one without a relay. As on Windows (openLantern).
     */
    fun openLantern(location: String, o: Options): Opened {
        val port = Programs.freePort()
        note("Lantern: connecting${if (location.isNotEmpty()) ", leaving from $location" else ""}${o.through?.let { " through local SOCKS $it" } ?: ""}")
        val ready = AtomicBoolean(false)
        val problem = AtomicReference("")
        // Its last lines, and a Go crash's first line, for when it stops without saying why.
        val tail = ArrayDeque<String>()
        val crash = AtomicReference("")
        val args = listOf("--port", "$port", "--timeout", "${LANTERN_READY_MS / 1000}s") + (if (location.isNotEmpty()) listOf("--country", location) else emptyList()) +
            (o.through?.let { listOf("--through", "127.0.0.1:$it") + if (LocalSocks.needsAuth(it)) listOf("--through-auth") else emptyList() } ?: emptyList())
        val p = runLantern(args) { line ->
            if (line.isNotBlank() && !line.startsWith("BRIDGE-LANTERN ")) synchronized(tail) {
                tail.addLast(line.trim())
                while (tail.size > LANTERN_TAIL) tail.removeFirst()
            }
            if (crash.get().isEmpty() && LANTERN_CRASH.containsMatchIn(line)) crash.set(line.trim())
            when {
                lanternPlaces(line) -> {}
                line.startsWith("BRIDGE-LANTERN CAP ") -> runCatching {
                    val c = JSONObject(line.removePrefix("BRIDGE-LANTERN CAP "))
                    val u = c.optJSONObject("usage")
                    fun mb(key: String) = ((u?.optString(key)?.toDoubleOrNull() ?: 0.0) / 1e6).toLong()
                    if (c.optBoolean("enabled") && u != null) note("Lantern: ${mb("bytesUsed")} of ${mb("bytesAllotted")} MB used; the free allowance renews ${u.optString("allotmentEndTime").ifEmpty { "later" }}")
                }
                line.startsWith("BRIDGE-LANTERN READY") -> {
                    ready.set(true)
                    note("Lantern: connected (local proxy $port)")
                }
                else -> {
                    if (Regex("could not|error|failed", RegexOption.IGNORE_CASE).containsMatchIn(line)) problem.set(line)
                    if (Regex("could not|level=(WARN|ERROR)").containsMatchIn(line)) noteLantern(line)
                }
            }
        } ?: throw IOException("Lantern is already open for another connection; it runs one at a time")
        val until = System.currentTimeMillis() + LANTERN_READY_MS + 10_000
        while (System.currentTimeMillis() < until && !o.cancelled() && Programs.exitCode(p) == null) {
            if (ready.get() && Net.pingThroughSocks(port, 10_000)) return Opened(port, p) { end(p) }
            Thread.sleep(250)
        }
        val code = Programs.exitCode(p)
        end(p)
        if (o.cancelled()) throw IOException("cancelled")
        if (code != null) Thread.sleep(300) // its last lines may still be on their way
        val last = synchronized(tail) { tail.toList() }
        if (code != null && last.isNotEmpty()) note("Lantern stopped (exit $code); its last lines:\n${last.joinToString("\n") { "  " + it.take(300) }}")
        throw IOException(
            when {
                code != null -> {
                    val why = crash.get().ifEmpty { problem.get() }.ifEmpty { last.lastOrNull().orEmpty() }
                    "Lantern stopped (${if (why.isNotEmpty()) "${why.take(300)}; " else ""}exit $code)"
                }
                ready.get() -> "Lantern connected, but nothing passed through it"
                else -> "Lantern did not connect within ${LANTERN_READY_MS / 1000} s"
            },
        )
    }

    // ---------- Proton VPN ----------

    /**
     * Proton VPN with the user's own account (see Proton): Proton's WireGuard servers in Bridge's own
     * network stack, as a local SOCKS port. WireGuard is UDP, so through another way (`o.through`) it
     * only goes inside one that carries UDP (Ways.CARRIES_UDP, or one of the user's own servers); then
     * WireGuard and Proton's API both go through it.
     */
    fun openProton(location: String, o: Options): Opened {
        if (Proton.user(context) == null) throw IOException("Sign in to Proton VPN first, on the Servers page")
        if (o.through != null) return startProton(location, o, null, o.through)
        // With this phone's key and the saved server list, Proton's site isn't needed: WireGuard goes straight.
        if (!Proton.needsApi(context)) {
            try {
                return startProton(location, o, null)
            } catch (e: IOException) {
                if (o.cancelled() || !Proton.unreachable(e.message.orEmpty())) throw e
            }
        }
        // Proton's site is filtered here: ask it through another of Bridge's ways, then go straight to the server.
        val route = Proton.apiRoute(context, o.cancelled)
        return try {
            startProton(location, o, route)
        } finally {
            route?.stop()
        }
    }

    private fun startProton(location: String, o: Options, route: Opened?, through: Int? = null): Opened {
        val port = Programs.freePort()
        note("Proton VPN: connecting${if (location.isNotEmpty()) ", leaving from $location" else ""}${through?.let { " through local SOCKS $it" } ?: ""}")
        val ready = AtomicBoolean(false)
        val problem = AtomicReference("")
        val args = listOf(Proton.exe(context).path, "connect", "--port", "$port", "--data", Proton.dir(context).path) + (if (location.isNotEmpty()) listOf("--country", location) else emptyList()) + Proton.proxyArgs(route) +
            (through?.let { listOf("--relay", "127.0.0.1:$it") } ?: emptyList())
        val p = run(args, openPort = o.openPort) { line ->
            val t = line.removePrefix("BRIDGE-PROTON ")
            when {
                t.startsWith("READY") -> {
                    ready.set(true)
                    note("Proton VPN: connected (local SOCKS $port)")
                }
                t.startsWith("SERVER ") -> note("Proton VPN: server ${t.removePrefix("SERVER ")}")
                t.startsWith("ERROR ") -> {
                    problem.set(t.removePrefix("ERROR "))
                    note("[proton] $t")
                }
                else -> note("[proton] ${t.take(300)}")
            }
        }
        val until = System.currentTimeMillis() + PROTON_READY_MS
        while (System.currentTimeMillis() < until && !o.cancelled() && Programs.exitCode(p) == null) {
            // libproton.so's port asks for the local password (LocalSocks).
            if (ready.get() && Net.pingThroughSocks(port, 10_000)) return Opened(port, p, authed = !o.openPort) { end(p) }
            Thread.sleep(250)
        }
        val ended = Programs.exitCode(p) != null
        // Its reason may come just after it ended.
        if (ended) Programs.pause(300) { problem.get().isNotEmpty() }
        end(p)
        if (o.cancelled()) throw IOException("cancelled")
        throw IOException(
            when {
                problem.get().isNotEmpty() -> "Proton VPN: ${problem.get().take(200)}"
                ended -> "Proton VPN stopped"
                ready.get() -> "Proton VPN connected, but nothing passed through it"
                else -> "Proton VPN did not connect within ${PROTON_READY_MS / 1000} s"
            },
        )
    }

    // ---------- Browsec ----------

    /**
     * Browsec's free servers (see Browsec): an HTTPS proxy on each, reached by Xray as a local SOCKS port.
     * Its list is asked for afresh each time, straight or inside the way it runs in (`o.through`); when
     * that doesn't answer, the last list that came is used, and with none (or when none of its servers
     * open) the list is asked for through another of Bulldozer's ways. Inside another way the servers'
     * names are looked up at its far end; straight they are looked up here, and Fastest goes to the one
     * that answers quickest. A server that doesn't open gives its place to the next of the same country.
     */
    fun openBrowsec(location: String, o: Options): Opened {
        if (!XrayProcess(context).available) throw IOException("this build has no Xray")
        val tried = HashSet<String>()
        val why = mutableListOf<String>()
        var fresh = Browsec.fetch(context, o.through)
        var servers = fresh.ifEmpty { Browsec.cached(context).also { if (it.isNotEmpty()) note("Browsec: its list didn't come, so Bulldozer uses the last one it gave") } }
        for (round in 0..1) {
            if (servers.isEmpty() || round == 1) {
                if (o.through != null || o.cancelled() || fresh.isNotEmpty()) break
                note("Browsec: asking for its list through another way")
                val route = Proton.apiRoute(context, o.cancelled, who = "Browsec") ?: break
                fresh = try {
                    Browsec.fetch(context, route.port, 20_000)
                } finally {
                    route.stop()
                }
                if (fresh.isEmpty()) break
                servers = fresh
            }
            val opened = tryBrowsec(servers.filter { it.address !in tried }, location, o, tried, why)
            if (opened != null) return opened
            if (o.cancelled()) throw IOException("cancelled")
        }
        if (o.cancelled()) throw IOException("cancelled")
        if (servers.isEmpty()) throw IOException("Browsec: its list of free servers didn't come")
        if (tried.isEmpty() && location.isNotEmpty()) throw IOException(context.getString(R.string.browsec_no_servers) + " ($location)")
        throw IOException("Browsec: none of its free servers opened (${why.joinToString("; ").take(400)})")
    }

    private fun tryBrowsec(servers: List<Browsec.Server>, location: String, o: Options, tried: MutableSet<String>, why: MutableList<String>): Opened? {
        val mine = Browsec.order(servers, location)
        if (mine.isEmpty()) return null
        // Straight, the names are looked up here (Xray can't use the phone's DNS) and the quickest goes first.
        val ips = if (o.through == null) mine.map { it.host }.distinct().associateWith { Browsec.resolve(it) } else emptyMap()
        val ms = if (o.through == null && mine.size > 1) Browsec.measure(mine, ips) else emptyMap()
        val order = Browsec.order(mine, location, Browsec.lastServer(context), ms)
        val (opened, failed) = Browsec.firstThatOpens(order, o.cancelled) { s ->
            tried += s.address
            startBrowsec(s, if (o.through == null) ips[s.host] ?: throw IOException("its name can't be looked up from here") else null, o)
        }
        failed.forEach { note("Browsec: $it") }
        why += failed
        return opened
    }

    private fun startBrowsec(s: Browsec.Server, ip: String?, o: Options): Opened {
        note("Browsec: connecting to ${s.host} (${s.country})${o.through?.let { " through local SOCKS $it" } ?: ""}")
        val port = Programs.freePort()
        val name = "xray-browsec-${BROWSEC_RUNS.incrementAndGet()}"
        val xrayLog = File(context.cacheDir, "$name.log")
        xrayLog.delete()
        val xray = XrayProcess(context, name)
        val config = if (o.openPort) Xray.config(listOf(Xray.Entry(port, Browsec.outbound(s, ip))), "", "", through = o.through)
        else Xray.config(listOf(Xray.Entry(port, Browsec.outbound(s, ip))), LocalSocks.user, LocalSocks.pass, through = o.through)
        try {
            xray.start(config, port, xrayLog)
        } catch (e: IOException) {
            xrayLog.delete()
            throw e
        }
        val until = System.currentTimeMillis() + if (o.through != null) BROWSEC_RELAYED_MS else BROWSEC_READY_MS
        while (!o.cancelled() && xray.running && System.currentTimeMillis() < until) {
            if (Net.pingThroughSocks(port, 8_000)) {
                Browsec.keepLast(context, s)
                note("Browsec: connected to ${s.host} (local SOCKS $port)")
                return Opened(port, check = { xray.running }, authed = !o.openPort) {
                    xray.stop()
                    xrayLog.delete()
                }
            }
            Thread.sleep(300)
        }
        val last = runCatching { xrayLog.readLines().filter { it.isNotBlank() }.takeLast(2).joinToString(" | ") }.getOrDefault("")
        xray.stop()
        xrayLog.delete()
        throw IOException(if (o.cancelled()) "cancelled" else "nothing passed through it${if (last.isNotEmpty()) " ($last)" else ""}")
    }

    // ---------- Geph ----------

    private val gephExe get() = File(libs, "libgeph.so")
    private val gephDir get() = File(context.filesDir, "geph")

    /** One newline-delimited JSON-RPC call on a geph5-client control socket; its result, or an IOException. */
    private fun gephCall(path: String, timeoutMs: Int, method: String, vararg params: Any?): Any? {
        val socket = android.net.LocalSocket()
        try {
            socket.connect(android.net.LocalSocketAddress(path, android.net.LocalSocketAddress.Namespace.FILESYSTEM))
            socket.soTimeout = timeoutMs
            socket.outputStream.write((Geph.request(method, *params) + "\n").toByteArray())
            socket.outputStream.flush()
            val line = socket.inputStream.bufferedReader().readLine() ?: throw IOException("Geph's control socket closed")
            return Geph.result(line)
        } finally {
            runCatching { socket.close() }
        }
    }

    /** Starts geph5-client with `config`; inside another way (`through`) all of its connections go through that way's SOCKS port. */
    private fun startGeph(config: JSONObject, name: String, through: Int?): Process {
        gephDir.mkdirs()
        val file = File(gephDir, "$name.json")
        // Holds the account code; the app's own folder is private to it.
        file.writeText(config.toString())
        val env = buildMap {
            put("RUST_LOG", "geph5_client=warn")
            through?.let { put("GEPH_UPSTREAM_SOCKS5", "127.0.0.1:$it") }
            // A port of Bulldozer's own asks for its local password (LocalSocks; Bulldozer's patch, native/geph).
            if (LocalSocks.needsAuth(through)) {
                put("GEPH_UPSTREAM_SOCKS5_USER", LocalSocks.user)
                put("GEPH_UPSTREAM_SOCKS5_PASS", LocalSocks.pass)
            }
        }
        val quiet = AtomicInteger()
        val p = run(listOf(gephExe.path, "--config", file.path), env) { line ->
            if (quiet.incrementAndGet() <= GEPH_LOG_LINES) note("[geph] ${line.take(300)}")
        }
        // The config holds the account code: it goes as soon as this Geph has ended.
        Thread {
            runCatching { p.waitFor() }
            file.delete()
        }.apply { isDaemon = true }.start()
        return p
    }

    private fun waitForSocket(path: String, p: Process, ms: Long, o: Options) {
        Programs.pause(ms) { File(path).exists() || Programs.exitCode(p) != null || o.cancelled() }
        if (!File(path).exists()) throw IOException(if (o.cancelled()) "cancelled" else "Geph didn't start")
    }

    /**
     * The account: the one kept, or a new free one, made with Geph's own proof of work on an engine that
     * doesn't connect (dry run). The same engine asks for the list of exits. Inside another way both go through it.
     */
    private fun gephAccount(o: Options): String {
        Geph.secret(context)?.let { return it }
        note("Geph: making a free account (Geph's own proof of work, no e-mail or password)")
        o.progress(R.string.progress_geph_account, "0%")
        val ctl = File(gephDir, "reg-${GEPH_RUNS.incrementAndGet()}.sock").path
        File(ctl).delete()
        val p = startGeph(Geph.config(null, ctl, File(gephDir, "cache-reg.db").path, null, null, dryRun = true), "geph-reg", o.through)
        try {
            waitForSocket(ctl, p, 10_000, o)
            val idx = gephCall(ctl, 60_000, "start_registration")
            val until = System.currentTimeMillis() + GEPH_REGISTER_MS
            var shown = -1
            while (!o.cancelled() && System.currentTimeMillis() < until && Programs.exitCode(p) == null) {
                val (progress, secret) = Geph.registration(runCatching { gephCall(ctl, 10_000, "poll_registration", idx) }.getOrNull())
                if (secret != null) {
                    Geph.keep(context, secret, own = false)
                    note("Geph: free account made")
                    runCatching { Geph.exits(gephCall(ctl, 30_000, "net_status")) }.getOrNull()?.takeIf { it.isNotEmpty() }?.let { Geph.keepExits(context, it) }
                    return secret
                }
                val pct = (progress * 100).toInt()
                if (pct != shown) {
                    shown = pct
                    o.progress(R.string.progress_geph_account, "$pct%")
                }
                Thread.sleep(1_000)
            }
            throw IOException(if (o.cancelled()) "cancelled" else "Geph: making a free account didn't finish")
        } finally {
            runCatching { gephCall(ctl, 2_000, "stop") }
            end(p)
            File(ctl).delete()
        }
    }

    /** Asks Geph for its exits (and whether the account is Plus) on an engine that doesn't connect. For the Servers page. */
    fun findGephPlaces(): List<FreePlace> {
        if (!gephExe.exists()) return emptyList()
        val o = Options(cancelled = { false })
        val secret = Geph.secret(context)
        val ctl = File(gephDir, "list-${GEPH_RUNS.incrementAndGet()}.sock").path
        File(ctl).delete()
        val p = startGeph(Geph.config(null, ctl, File(gephDir, "cache-reg.db").path, secret, null, dryRun = true), "geph-list", null)
        try {
            waitForSocket(ctl, p, 10_000, o)
            Geph.exits(gephCall(ctl, 30_000, "net_status")).takeIf { it.isNotEmpty() }?.let { Geph.keepExits(context, it) }
            if (secret != null) runCatching { gephCall(ctl, 30_000, "broker_rpc", "get_user_info_by_cred", JSONArray().put(JSONObject().put("secret", secret))) }.getOrNull()?.let { Geph.keepPlus(context, Geph.isPlus(it)) }
        } catch (e: IOException) {
            note("Geph: no list of exits (${e.message})")
        } finally {
            runCatching { gephCall(ctl, 2_000, "stop") }
            end(p)
            File(ctl).delete()
        }
        return gephPlaces()
    }

    fun gephPlaces(): List<FreePlace> = Geph.countries(Geph.knownExits(context), Geph.plus(context)).map { FreePlace(it, it, "") }

    /**
     * Geph (see Geph): geph5-client as a local SOCKS port, with the account kept (a free one is made the first
     * time). A country goes as chosen; with none, Auto takes the allowed country that answered quickest lately,
     * or Geph's own choice when none was measured. Inside another way (`o.through`) every connection of Geph's
     * goes through it. Connected once Geph says so and a real request passes; then that exit's latency is kept.
     */
    fun openGeph(location: String, o: Options): Opened {
        if (!gephExe.exists()) throw IOException("this build has no Geph")
        val secret = gephAccount(o)
        if (o.cancelled()) throw IOException("cancelled")
        val allowed = Geph.countries(Geph.knownExits(context), Geph.plus(context))
        val country = location.ifEmpty { null } ?: Geph.pickAuto(allowed, Geph.latencies(context))
        if (location.isEmpty() && country != null) note("Geph: Auto picks $country, whose exit answered quickest lately")
        val port = Programs.freePort()
        val ctl = File(gephDir, "run-${GEPH_RUNS.incrementAndGet()}.sock").path
        File(ctl).delete()
        // One cache an account: Geph hands out a few connect tokens a day, and a cold cache spends one each start.
        val cache = File(gephDir, "cache-${Integer.toHexString(secret.hashCode())}${o.through?.let { "-in" } ?: ""}.db").path
        note("Geph: connecting${country?.let { ", leaving from $it" } ?: ""}${o.through?.let { " through local SOCKS $it" } ?: ""}")
        val p = startGeph(Geph.config(port, ctl, cache, secret, country, dryRun = false), "geph-run", o.through)
        val until = System.currentTimeMillis() + if (o.through != null) GEPH_RELAYED_MS else GEPH_READY_MS
        try {
            waitForSocket(ctl, p, 10_000, o)
            var exit: Geph.Exit? = null
            while (!o.cancelled() && Programs.exitCode(p) == null && System.currentTimeMillis() < until) {
                if (exit == null) exit = Geph.connectedExit(runCatching { gephCall(ctl, 5_000, "conn_info") }.getOrNull())
                if (exit != null && Net.pingThroughSocks(port, 10_000)) {
                    note("Geph: connected, leaving from ${exit.country}${exit.city.takeIf { it.isNotEmpty() }?.let { " ($it)" } ?: ""} (local SOCKS $port)")
                    val ms = Net.pingsThroughSocks(port, 3, 10_000).sorted()
                    if (ms.isNotEmpty() && exit.country.length == 2) Geph.keepLatency(context, exit.country, ms[ms.size / 2])
                    // The list of exits, for the Servers page, once in a while.
                    runCatching { Geph.exits(gephCall(ctl, 20_000, "net_status")) }.getOrNull()?.takeIf { it.isNotEmpty() }?.let { Geph.keepExits(context, it) }
                    return Opened(port, p) {
                        runCatching { gephCall(ctl, 2_000, "stop") }
                        end(p)
                        File(ctl).delete()
                    }
                }
                Thread.sleep(500)
            }
        } catch (e: IOException) {
            end(p)
            File(ctl).delete()
            throw e
        }
        val ended = Programs.exitCode(p) != null
        end(p)
        File(ctl).delete()
        if (o.cancelled()) throw IOException("cancelled")
        throw IOException(if (ended) "Geph stopped" else "Geph did not connect within ${(if (o.through != null) GEPH_RELAYED_MS else GEPH_READY_MS) / 1000} s")
    }

    // ---------- Tor ----------

    /** Straight to Tor, over obfs4 and webtunnel bridges that answered, and over its two ways that look like other traffic; `startsAt` is when each begins if none is known to work here. */
    private enum class TorWay(val startsAt: Long) { Direct(0), Bridges(2_000), Snowflake(10_000), Meek(25_000) }

    private val stateFile get() = File(torDir, "bridge-state.json")

    private fun state(): JSONObject = runCatching { JSONObject(stateFile.readText()) }.getOrDefault(JSONObject())

    private fun saveState(change: JSONObject.() -> Unit): Unit = synchronized(STATE_LOCK) {
        torDir.mkdirs()
        runCatching { stateFile.writeText(state().apply(change).toString()) }
    }

    private fun lines(key: String): List<String> = state().optJSONArray(key)?.let { a -> (0 until a.length()).map { a.getString(it) } }.orEmpty()

    private val ownFile get() = File(torDir, "own-bridges.txt")

    /** The user's own bridges. */
    val ownBridges: List<String> get() = runCatching { Tor.bridgeLines(ownFile.readText()) }.getOrDefault(emptyList())

    fun setOwnBridges(text: String): List<String> {
        val lines = Tor.bridgeLines(text)
        torDir.mkdirs()
        ownFile.writeText(lines.joinToString("\n"))
        saveState {
            remove("last")
            if (lines.isNotEmpty()) put("last", TorWay.Bridges.name)
        }
        return lines
    }

    /** The bridges the Tor Project ships with its programs. */
    private fun shipped(kind: String): List<String> = runCatching {
        val all = context.assets.open("tor/pt_config.json").use { JSONObject(it.readBytes().toString(Charsets.UTF_8)) }.getJSONObject("bridges").getJSONArray(kind)
        Tor.bridgeLines((0 until all.length()).joinToString("\n") { all.getString(it) })
    }.getOrDefault(emptyList())

    /** Asks the Tor Project's own service which bridges it suggests for Iran, at most once a day. */
    private fun refreshBridges() {
        if (System.currentTimeMillis() - state().optLong("fetchedAt") < BRIDGES_FRESH_MS) return
        // Blocked on many networks in Iran: the bridges that ship with Tor are still there.
        runCatching {
            val c = URL(BRIDGES_URL).openConnection() as HttpsURLConnection
            try {
                c.connectTimeout = 8_000
                c.readTimeout = 8_000
                c.requestMethod = "POST"
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/vnd.api+json")
                c.outputStream.use { it.write("""{"country":"ir","transports":["obfs4","webtunnel","snowflake"]}""".toByteArray()) }
                val found = Tor.suggested(c.inputStream.use { it.readBytes().toString(Charsets.UTF_8) })
                if (found.isEmpty()) return
                note("Tor: the Tor Project suggested ${found.size} bridge(s) for Iran")
                saveState { put("fetched", JSONArray(found)).put("fetchedAt", System.currentTimeMillis()) }
            } finally {
                c.disconnect()
            }
        }
    }

    /**
     * Tests the user's own bridges (or, without any, the suggested and shipped ones) with each
     * bridge's real handshake and returns the ones that answered, fastest first. Null when the test
     * itself couldn't run here: that says nothing about the bridges.
     */
    fun testBridges(cancelled: () -> Boolean = { false }): List<TorBridge>? {
        val all = bridgesToTest()
        if (all.isEmpty()) return emptyList()
        torDir.mkdirs()
        val file = File(torDir, "to-test-${System.nanoTime()}.txt")
        file.writeText(all.joinToString("\n"))
        val found = java.util.Collections.synchronizedList(mutableListOf<TorBridge>())
        return try {
            val p = runFree(listOf("bridges", "--lyrebird", lyrebird.path, "--file", file.path, "--dir", torDir.path, "--want", "$BRIDGES_WANTED"), "tor") { e ->
                if (e.optString("type") == "bridge" && e.optString("text").isNotEmpty()) found += TorBridge(e.getString("text"), e.optInt("ms"))
            }
            Programs.pause(BRIDGE_TEST_MS) { cancelled() || Programs.exitCode(p) != null }
            val code = Programs.exitCode(p)
            end(p)
            Thread.sleep(100)
            found.toList().ifEmpty { if (code != null && code != 0) null else emptyList() }
        } catch (_: IOException) {
            null
        } finally {
            file.delete()
        }
    }

    private fun bridgesToTest(): List<String> {
        val own = ownBridges
        if (own.isEmpty()) refreshBridges()
        return own.ifEmpty { lines("fetched") + shipped("obfs4") }.filter { it.startsWith("obfs4 ") || it.startsWith("webtunnel ") }.distinct()
    }

    private fun linesFor(way: TorWay, cancelled: () -> Boolean): List<String> = when (way) {
        TorWay.Direct -> emptyList()
        TorWay.Snowflake -> (ownBridges + lines("fetched") + shipped("snowflake")).filter { it.startsWith("snowflake ") }.take(2)
        TorWay.Meek -> (ownBridges + shipped("meek")).filter { it.startsWith("meek_lite ") }.take(1)
        // Where the test can't run (Android 11 and older may not let it start lyrebird), Tor tries them itself.
        TorWay.Bridges -> testBridges(cancelled)?.map { it.line }?.take(BRIDGES_WANTED) ?: bridgesToTest().take(BRIDGES_UNTESTED)
    }

    /**
     * Opens Tor. Straight to it, over bridges, over snowflake and over meek are tried side by side,
     * starting with what worked last; the first that really carries traffic stays. Inside another
     * tunnel it goes straight.
     */
    fun openTor(country: String, o: Options): Opened {
        if (!installed(WayKind.Tor)) throw IOException("this build has no Tor")
        if (o.through != null) return startTor(TorWay.Direct, country, o, TOR_INSIDE_MS)
        val last = runCatching { TorWay.valueOf(state().optString("last")) }.getOrNull()
        val results = LinkedBlockingQueue<Any>()
        val won = java.util.concurrent.atomic.AtomicBoolean()
        val failed = java.util.concurrent.atomic.AtomicInteger()
        val over = { won.get() || o.cancelled() }
        val until = System.currentTimeMillis() + TOR_READY_MS
        for (way in TorWay.entries) {
            Thread {
                val wait = if (last == null) way.startsAt else if (way == last) 0 else TOR_LAST_ALONE_MS + way.startsAt
                // Doesn't wait once one of them is out.
                Programs.pause(wait) { over() || failed.get() > 0 }
                try {
                    if (over()) throw IOException("not needed")
                    val mine = Options(null, null, o.apart, o.progress, cancelled = { over() })
                    val opened = startTor(way, country, mine, until - System.currentTimeMillis())
                    if (won.compareAndSet(false, true)) {
                        saveState { put("last", way.name) }
                        results.offer(opened)
                    } else {
                        opened.stop()
                    }
                } catch (e: Exception) {
                    failed.incrementAndGet()
                    results.offer("${way.name.lowercase()}: ${e.message}")
                }
            }.apply { isDaemon = true }.start()
        }
        val reasons = mutableListOf<String>()
        while (reasons.size < TorWay.entries.size) {
            if (o.cancelled()) {
                won.set(true)
                throw IOException("cancelled")
            }
            when (val r = results.poll(200, TimeUnit.MILLISECONDS)) {
                is Opened -> return r
                is String -> reasons += r
            }
        }
        throw IOException("Tor could not connect on this network (${reasons.joinToString("; ")})")
    }

    private fun startTor(way: TorWay, country: String, o: Options, timeoutMs: Long): Opened {
        val bridges = linesFor(way, o.cancelled)
        if (o.cancelled()) throw IOException("cancelled")
        if (way != TorWay.Direct && bridges.isEmpty()) throw IOException("no bridge answered")
        val port = Programs.freePort()
        // One folder belongs to one running Tor.
        val data = File(if (o.apart != null) File(torDir, o.apart) else torDir, if (o.through != null) "inside-${o.inside ?: "tunnel"}" else way.name.lowercase())
        data.mkdirs()
        data.setReadable(false, false)
        data.setReadable(true, true)
        val file = File(data, "bridge.torrc")
        file.writeText(Tor.torrc(port, data.path, geoip()?.path, country, o.through, bridges, lyrebird.path, android.os.Process.myPid()))
        val how = when {
            o.through != null -> "inside the tunnel"
            way == TorWay.Direct -> "straight"
            way == TorWay.Bridges -> "over ${bridges.size} bridge(s)"
            else -> "over ${way.name.lowercase()}"
        }
        note("Tor: connecting $how${if (country.isNotEmpty()) ", leaving from $country" else ""}")
        var percent = 0
        var problem = ""
        val tag = "tor ${way.name.lowercase()}"
        val p = run(listOf(torExe.path, "-f", file.path, "--defaults-torrc", "none-here", "--ignore-missing-torrc"), mapOf("LD_LIBRARY_PATH" to libs.path)) { line ->
            val text = line.replace(Regex("^\\w{3} \\d+ [\\d:.]+ "), "")
            val at = Regex("Bootstrapped (\\d+)%").find(text)?.groupValues?.get(1)?.toInt()
            if (at != null) {
                percent = at
                o.progress(R.string.progress_tor, "$at")
                if (at % 25 == 0 || at == 15) note("[$tag] ${text.replace(Regex("^\\[\\w+\\] "), "")}")
            } else if (text.startsWith("[warn]") || text.startsWith("[err]")) {
                problem = text.replace(Regex("^\\[\\w+\\] "), "")
                note("[$tag] $problem")
            }
        }
        val until = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < until && !o.cancelled() && Programs.exitCode(p) == null) {
            if (percent == 100 && Net.pingThroughSocks(port, 10_000)) return Opened(port, p) { end(p) }
            Thread.sleep(250)
        }
        val ended = Programs.exitCode(p) != null
        end(p)
        throw IOException(if (o.cancelled()) "cancelled" else if (ended) "stopped${if (problem.isNotEmpty()) " (${problem.take(160)})" else ""}" else "stuck at $percent%")
    }

    /** Which country each relay is in, for choosing where to leave from; copied out of the APK once a version. */
    private fun geoip(): File? = synchronized(STATE_LOCK) {
        val file = File(torDir, "geoip-${BuildConfig.VERSION_CODE}")
        if (file.length() > 0) return file
        runCatching {
            torDir.mkdirs()
            torDir.listFiles { f -> f.name.startsWith("geoip-") }?.forEach { it.delete() }
            val part = File(torDir, "part-geoip")
            context.assets.open("tor/geoip").use { input -> part.outputStream().use { input.copyTo(it) } }
            part.renameTo(file)
        }.onFailure { Log.w("Bridge", "geoip", it) }
        file.takeIf { it.length() > 0 }
    }

    companion object {
        private val STATE_LOCK = Any()
        private val LANTERN_LOCK = Any()

        /** The Lantern core running now, if any (see runLantern). */
        @Volatile
        private var lantern: Process? = null
        /** Whether that one only asks for Lantern's countries (--list). */
        private var lanternListing = false
        private const val READY_MS = 75_000L
        private const val PLACES_MS = 25_000L

        /** Lantern fetches its servers first, which can take a while on a filtered line. */
        private const val LANTERN_READY_MS = 120_000L
        /** How many of Lantern's last lines go to the log when it stops. */
        private const val LANTERN_TAIL = 6
        /** A Go crash's first line: what killed it. */
        private val LANTERN_CRASH = Regex("^(panic:|fatal error:|runtime: |SIGSEGV|signal )")
        private const val PROTON_READY_MS = 130_000L
        /** How long one Browsec server gets to carry a request, straight and inside another way. */
        private const val BROWSEC_READY_MS = 15_000L
        private const val BROWSEC_RELAYED_MS = 30_000L
        private val BROWSEC_RUNS = java.util.concurrent.atomic.AtomicInteger()
        private const val LANTERN_PLACES_MS = 95_000L

        /** Geph: connecting by itself and inside another way; making a free account (its proof of work); log lines kept a run. */
        private const val GEPH_READY_MS = 90_000L
        private const val GEPH_RELAYED_MS = 120_000L
        private const val GEPH_REGISTER_MS = 6 * 60_000L
        private const val GEPH_LOG_LINES = 40
        private val GEPH_RUNS = java.util.concurrent.atomic.AtomicInteger()

        /** Tor with its own start, and inside another tunnel. */
        private const val TOR_READY_MS = 150_000L
        private const val TOR_INSIDE_MS = 90_000L

        /** How long the way into Tor that worked last is tried alone. */
        private const val TOR_LAST_ALONE_MS = 12_000L
        private const val BRIDGES_WANTED = 5
        private const val BRIDGES_UNTESTED = 12
        private const val BRIDGE_TEST_MS = 45_000L
        private const val BRIDGES_FRESH_MS = 24 * 3_600_000L
        private const val BRIDGES_URL = "https://bridges.torproject.org/moat/circumvention/settings"

        fun isInstalled(context: Context, kind: WayKind): Boolean {
            val libs = context.applicationInfo.nativeLibraryDir
            return when (kind) {
                WayKind.Opera, WayKind.VeePN, WayKind.OneVPN, WayKind.VpnGate -> File(libs, "libfree.so").exists()
                WayKind.Tor -> File(libs, "libtor.so").exists()
                WayKind.Lantern -> File(libs, "liblantern.so").exists()
                WayKind.Proton -> File(libs, "libproton.so").exists()
                WayKind.Browsec -> File(libs, "libxray.so").exists()
                WayKind.Geph -> File(libs, "libgeph.so").exists()
                WayKind.Pool -> File(libs, "libxray.so").exists()
                WayKind.Warp -> WarpRunner.isAvailable(context)
                WayKind.Psiphon -> WarpRunner.isAvailable(context) && File(libs, "libpsiphon.so").exists()
                WayKind.Firefox -> FoxCore.isAvailable(context)
            }
        }
    }
}

/** Tor's own configuration and bridge lines, without Android in them, so unit tests can check them. */
object Tor {
    private val LINE = Regex("^(obfs4|webtunnel|snowflake|meek_lite) (\\d{1,3}(\\.\\d{1,3}){3}|\\[[0-9a-fA-F:]+\\]):\\d{1,5}( [\\x21-\\x7e]+)+$")

    /** The bridge lines in `text` as Tor takes them; anything else (a setting, a comment) is dropped, since it goes into Tor's own configuration. */
    fun bridgeLines(text: String): List<String> = text.lines().map { it.trim().replace(Regex("^Bridge\\s+", RegexOption.IGNORE_CASE), "") }.filter { LINE.matches(it) }.distinct()

    /** The bridges in the answer of the Tor Project's service. */
    fun suggested(json: String): List<String> {
        val settings = JSONObject(json).optJSONArray("settings") ?: return emptyList()
        val all = (0 until settings.length()).mapNotNull { settings.getJSONObject(it).optJSONObject("bridges")?.optJSONArray("bridge_strings") }
        return bridgeLines(all.flatMap { a -> (0 until a.length()).map { a.getString(it) } }.joinToString("\n"))
    }

    private fun path(p: String) = "\"${p.replace("\"", "").replace('\\', '/')}\""

    /** Tor's settings for one way in. */
    fun torrc(port: Int, data: String, geoip: String?, country: String, through: Int?, bridges: List<String>, lyrebird: String, owner: Int): String = buildList {
        add("SocksPort 127.0.0.1:$port")
        add("DataDirectory ${path(data)}")
        geoip?.let { add("GeoIPFile ${path(it)}") }
        add("ClientOnly 1")
        add("AvoidDiskWrites 1")
        // Ends by itself when Bridge does.
        add("__OwningControllerProcess $owner")
        add("Log notice stdout")
        if (Regex("^[A-Za-z]{2}$").matches(country)) {
            add("ExitNodes {${country.lowercase()}}")
            add("StrictNodes 1")
        }
        // Tunnels that carry it may let only the web's ports out.
        if (through != null) {
            add("Socks5Proxy 127.0.0.1:$through")
            // A port of Bulldozer's own asks for its local password (LocalSocks).
            if (LocalSocks.needsAuth(through)) {
                add("Socks5ProxyUsername ${LocalSocks.user}")
                add("Socks5ProxyPassword ${LocalSocks.pass}")
            }
            add("ReachableAddresses *:443,*:80,*:8443,*:8080")
        }
        if (bridges.isNotEmpty()) {
            add("UseBridges 1")
            add("ClientTransportPlugin obfs4,webtunnel,meek_lite,snowflake exec $lyrebird")
            bridges.forEach { add("Bridge $it") }
        }
        add("")
    }.joinToString("\n")
}
