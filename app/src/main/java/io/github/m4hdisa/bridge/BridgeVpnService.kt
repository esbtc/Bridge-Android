package io.github.m4hdisa.bridge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager.NameNotFoundException
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.RoutePrefix
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.InterfaceAddress
import java.net.HttpURLConnection
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.URL
import java.util.UUID
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import io.nekohasekai.libbox.NetworkInterface as BoxInterface
import io.nekohasekai.libbox.Notification as BoxNotification

/**
 * Runs sing-box inside Android's VPN. Per-App comes from Android itself: sing-box passes the
 * chosen apps back through openTun, which allows only those on the VPN. Every other app keeps
 * using the network as if no VPN were running.
 */
class BridgeVpnService : VpnService(), PlatformInterface, CommandServerHandler {
    private var tun: ParcelFileDescriptor? = null
    private var server: CommandServer? = null
    private var monitor: NetworkMonitor? = null
    private var xray: XrayProcess? = null
    /** libamnezia.so, one for each AmneziaWG or WireGuard config in the connection. */
    private val amnezia = java.util.concurrent.CopyOnWriteArrayList<Opened>()

    /** The free way in use, and Free WARP's runner when that is WARP on the phone's own line. */
    private var tunnels: Tunnels? = null
    private var warp: WarpRunner? = null

    /** The program behind the tunnel in use ended by itself: the next check needn't wait to see it fail. */
    @Volatile
    private var programEnded = false

    /** Held while starting and while cleaning up, so a disconnect during a long start waits for it to let go. */
    private val lock = Any()

    @Volatile
    private var stopping = false
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onCreate() {
        super.onCreate()
        // A .conf or key file an older version left behind (private key in plain text) goes now,
        // before anything connects; the config and key travel on stdin these days (Amnezia).
        Amnezia.cleanLeftovers(this)
    }

    /**
     * Sticky: when Android ends Bridge while it is connected (the phone ran short of memory, or its
     * battery saver did it), Android starts this again with no intent, and Bridge connects again.
     */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            // The user's own Disconnect: no restart brings this connection back.
            Store(this).wantConnected = false
            stopVpn()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_BOOT) {
            if (VpnState.status != VpnState.Status.Stopped) return START_STICKY
            return startAfterBoot()
        }
        // Another way or exit while connected, with the kill switch on: the old connection makes way for the new one in place.
        if (intent?.action == ACTION_RESTART && VpnState.status != VpnState.Status.Stopped && !stopping) {
            restart()
            return START_STICKY
        }
        if (VpnState.status != VpnState.Status.Stopped) return START_STICKY
        if (intent == null) return startAfterPhone()
        Store(this).wantConnected = true
        KeepUp.ended(this)
        stopping = false
        recovery = WarpRecovery()
        VpnState.set(VpnState.Status.Starting)
        showNotification()
        // Connecting again after the SNI finder: its lines stay in the log, above this connection.
        val keepLogs = intent.getBooleanExtra(EXTRA_KEEP_LOGS, false)
        Thread { startVpn(again = keepLogs, byItself = false) }.start()
        return START_STICKY
    }

    /** Android ended Bridge and started this service again: connects as before, if that connection was a working one. */
    private fun startAfterPhone(): Int {
        val wasUp = KeepUp.wasCut(this)
        // Taken away first: a connection that ends Bridge itself is not started over and over.
        KeepUp.ended(this)
        // Another VPN may have taken over meanwhile.
        if (!wasUp || prepare(this) != null) {
            stopSelf()
            return START_NOT_STICKY
        }
        Store(this).cutByPhone = true
        stopping = false
        recovery = WarpRecovery()
        // Newer Android versions may refuse this with Bridge in the background; then it stays off.
        if (runCatching { showNotification() }.isFailure) {
            stopSelf()
            return START_NOT_STICKY
        }
        VpnState.set(VpnState.Status.Starting)
        warpNote("The phone closed Bridge while it was connected (${KeepUp.reason(this)}), so it connects again")
        Thread { startVpn(again = true, byItself = true) }.start()
        return START_STICKY
    }

    /**
     * The phone restarted with the kill switch on and a connection the user never disconnected
     * (BootReceiver checked both): the block goes up before anything else, then Bulldozer
     * reconnects as before, retrying while blocked when it can't. When the VPN permission is
     * gone, it says so instead of staying silent, and doesn't try again after the next restart.
     */
    private fun startAfterBoot(): Int {
        val store = Store(this)
        if (!store.killSwitch || !store.wantConnected) {
            stopSelf()
            return START_NOT_STICKY
        }
        stopping = false
        recovery = WarpRecovery()
        if (runCatching { showNotification() }.isFailure) {
            stopSelf()
            return START_NOT_STICKY
        }
        VpnState.set(VpnState.Status.Starting)
        if (prepare(this) != null) {
            store.wantConnected = false
            blockFailed(getString(R.string.kill_fail_permission))
            stopSelf()
            return START_NOT_STICKY
        }
        warpNote("The phone restarted with the kill switch on, so traffic is held back and Bulldozer connects again")
        Thread { startVpn(again = true, byItself = true) }.start()
        return START_STICKY
    }

    /** Free WARP's tries at connecting again, for the connection the user started. */
    @Volatile
    private var recovery = WarpRecovery()

    // ---------- the kill switch ----------

    private val kill = KillSwitch { Store(this).killSwitch }

    /** The kill switch's empty VPN interface while it holds traffic back; null otherwise. */
    @Volatile
    private var blocker: ParcelFileDescriptor? = null

    /** The addresses the last real tunnel left out of the VPN (Android 13 and up), so the block leaves them out too. */
    @Volatile
    private var leftOut: List<Pair<String, Int>> = emptyList()

    /** Changes when a connect in progress is replaced by another (restart): the old one then stops where it is. */
    @Volatile
    private var generation = 0

    /**
     * Puts up a VPN interface that nothing reads: every app on the VPN still sends into it, so nothing goes out
     * on the phone's own network, and nothing comes back. Android swaps it in for the tunnel in use without a gap.
     * Bulldozer itself stays outside it, as with the real tunnel, so its engines can still reach their servers;
     * with Per-App, only the chosen apps are in it, as before. Returns whether it is up.
     */
    private fun raiseBlock(): Boolean {
        synchronized(blockLock) { return raiseBlockLocked() }
    }

    private fun raiseBlockLocked(): Boolean {
        if (blocker != null) return true
        blockProblem = null
        if (prepare(this) != null) {
            blockProblem = getString(R.string.kill_fail_permission)
            return false
        }
        val store = Store(this)
        val builder = Builder().setSession(getString(R.string.app_name)).setMtu(BLOCK_MTU)
        runCatching {
            builder.addAddress(BLOCK_ADDRESS, 30).addRoute("0.0.0.0", 0).addDnsServer(BLOCK_DNS)
        }.onFailure {
            Log.w(TAG, "kill switch: no addresses", it)
            blockProblem = getString(R.string.kill_fail_interface, it.message ?: it.toString())
            return false
        }
        // IPv6 on its own: when the phone can't take it, IPv4 is still held back, and the user is told IPv6 isn't.
        var noIpv6: Throwable? = null
        runCatching { builder.addAddress(BLOCK_ADDRESS6, 126).addRoute("::", 0) }.onFailure {
            Log.w(TAG, "kill switch: no IPv6 route", it)
            noIpv6 = it
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            for ((address, prefix) in leftOut) runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
        }
        if (store.perApp) {
            var any = false
            for (name in store.apps) {
                if (name == packageName) continue
                try {
                    builder.addAllowedApplication(name)
                    any = true
                } catch (e: NameNotFoundException) {
                    Log.w(TAG, "not installed: $name", e)
                }
            }
            // No chosen app is installed: an empty list would put every app on it.
            if (!any) {
                blockProblem = getString(R.string.kill_fail_apps)
                return false
            }
        } else {
            runCatching { builder.addDisallowedApplication(packageName) }
        }
        val made = runCatching { builder.establish() }.onFailure { Log.w(TAG, "kill switch: no interface", it) }
        val fd = made.getOrNull()
        if (fd == null) {
            // establish() gives null when the VPN permission was taken away meanwhile.
            blockProblem = made.exceptionOrNull()?.let { getString(R.string.kill_fail_interface, it.message ?: it.toString()) } ?: getString(R.string.kill_fail_permission)
            return false
        }
        blocker = fd
        warpNote("Kill switch: traffic is held back until the tunnel is up again")
        noIpv6?.let { blockFailed(getString(R.string.kill_fail_ipv6, it.message ?: it.toString())) }
        return true
    }

    /** Why the last block couldn't go up, for the user. */
    @Volatile
    private var blockProblem: String? = null

    /**
     * The kill switch is on but couldn't hold traffic back: said where the user sees it (a notification of its own,
     * the dashboard and the log), never passed over in silence.
     */
    private fun blockFailed(why: String? = blockProblem) {
        val text = getString(R.string.kill_failed, why ?: getString(R.string.kill_fail_unknown))
        warpNote("Kill switch: $text")
        Log.w(TAG, "kill switch: $text")
        runCatching {
            val manager = getSystemService(NotificationManager::class.java)
            val open = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            manager.notify(
                KILL_NOTIFICATION_ID,
                NotificationCompat.Builder(this, CHANNEL)
                    .setContentTitle(getString(R.string.kill_failed_title))
                    .setContentText(text)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                    .setSmallIcon(R.drawable.ic_notification)
                    .setContentIntent(open)
                    .setAutoCancel(true)
                    .build(),
            )
        }
        VpnState.killProblem = text
    }

    /** Holds traffic back while the tunnel is down or being switched; says so when it can't. */
    private fun holdTraffic() {
        if (raiseBlock()) VpnState.blocking(true) else blockFailed()
    }

    /** Lets go of the empty interface; when no real tunnel took its place, the network is free again. */
    private fun closeBlock() {
        val fd = synchronized(blockLock) { blocker.also { blocker = null } } ?: return
        runCatching { fd.close() }
    }

    private val blockLock = Any()

    /** A connect failed. With the kill switch on and Bulldozer connecting by itself, traffic stays blocked and it tries again. */
    private fun failStart(error: String, byItself: Boolean) {
        val after = kill.failed(byItself)
        if (after == KillSwitch.After.Block && !raiseBlock()) blockFailed()
        if (after == KillSwitch.After.Block && blocker != null) {
            // Whatever of the connection did start goes; the empty tunnel stays.
            tearDown()
            val wait = kill.retryInMs()
            warpNote("Kill switch: it didn't connect (${error.lineSequence().firstOrNull()?.take(200)}); traffic stays blocked, trying again in ${wait / 1000} s")
            VpnState.blocking(true)
            VpnState.set(VpnState.Status.Starting)
            VpnState.progress(R.string.kill_retrying, listOf(error.lineSequence().firstOrNull { it.isNotBlank() }?.take(160).orEmpty(), "${wait / 1000}"))
            runCatching { getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(getString(R.string.kill_blocking_line))) }
            val gen = generation
            Thread {
                val until = SystemClock.elapsedRealtime() + wait
                while (!stopping && gen == generation && SystemClock.elapsedRealtime() < until) Thread.sleep(500)
                if (stopping || gen != generation) return@Thread
                synchronized(lock) {
                    if (stopping || gen != generation || VpnState.session != null) return@synchronized
                    startVpn(again = true, byItself = true)
                }
            }.apply { isDaemon = true }.start()
            return
        }
        cleanUp(error)
    }

    /**
     * Connects again in place for another way or exit the user picked: a connect still running is called off,
     * the kill switch's block goes up, and the old connection's parts end before the new connect starts.
     */
    private fun restart() {
        generation++
        runCatching { tunnels?.stop() }
        Thread {
            synchronized(lock) {
                if (stopping) return@synchronized
                if (kill.lost()) holdTraffic()
                tearDown()
                VpnState.set(VpnState.Status.Starting)
                runCatching { getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(statusLine())) }
                startVpn(again = true, byItself = true)
            }
        }.start()
    }

    /**
     * Connects. `again` is Bridge connecting Free WARP again by itself: the logs then go on, so they show why.
     * `byItself`: Bulldozer connects without the user asking just now (after a drop, a switch of way, or Android
     * starting it again); with the kill switch on, such a connect that fails keeps traffic blocked and tries again.
     */
    private fun startVpn(again: Boolean = false, byItself: Boolean = again): Unit = synchronized(lock) {
        // A disconnect that came while this waited for the lock wins.
        if (stopping) return@synchronized
        val gen = generation
        fun cancelled() = stopping || gen != generation
        // A connect the user started begins with no kill switch problem shown.
        if (!byItself) VpnState.killProblem = null
        // Kill switch: nothing leaves outside the tunnel while it is being made. A connect the user just started
        // shows as connecting; one Bulldozer makes by itself (after a drop or a switch) shows the block.
        if (kill.starting(byItself)) {
            if (!raiseBlock()) blockFailed() else if (byItself) VpnState.blocking(true)
        }
        try {
            val store = Store(this)
            val clash = LocalAccess(freePort(), "", secret())
            val proxy = LocalAccess(freePort(), secret().take(12), secret())
            val log = File(filesDir, LOG_FILE).apply { if (!again) delete() }
            if (!again) File(filesDir, XRAY_LOG_FILE).delete()
            val warpLog = File(filesDir, WARP_LOG_FILE).apply { if (!again) delete() }
            var input = Profile.input(store, Rules.install(this))
                // With FakeIP the made-up answers are kept in one file across connections, since
                // apps keep using them after a reconnect; otherwise each connection has a file of its own.
                .copy(logPath = log.path, clash = clash, proxy = proxy, cachePath = if (store.fakeIp) File(filesDir, FAKEIP_CACHE).path else freshCacheFile().path)
            var way: Tunnels.Result? = null
            var throughUdp = true
            // Only Auto's own connect says which way it went through; any other connection has none.
            Tunnels.autoConnected = null
            if (Ways.isWay(store.selected)) {
                programEnded = false
                val opening = Tunnels(this, warpLog) { cancelled() }.also { tunnels = it }
                opening.progress = { VpnState.progress(it.res, it.args, it.hops) }
                way = try {
                    opening.connect(store.selected, store) { programEnded = true }
                } catch (e: FoxException) {
                    throw e
                } catch (e: WarpException) {
                    throw e
                } catch (e: IOException) {
                    Log.e(TAG, "the way didn't open", e)
                    warpNote("It didn't connect: ${e.message}")
                    val name = Ways.kindOf(store.selected)?.label ?: if (store.selected == Ways.AUTO_FREE) getString(R.string.auto_free_name) else store.chain.joinToString(" → ") { it.kind.label }
                    // The way's own reason goes on the card too, so a screenshot says what went wrong.
                    val why = e.message?.lineSequence()?.firstOrNull { it.isNotBlank() }?.take(300)
                    if (!cancelled()) failStart(getString(R.string.way_failed, name) + if (why.isNullOrBlank() || why == "cancelled") "" else "\n" + getString(R.string.way_failed_why, why), byItself)
                    return@synchronized
                }
                if (cancelled()) return@synchronized
                warp = way.warp
                val spares = if (way.warp?.movable == true) listOf(freePort(), freePort()) else emptyList()
                input = input.copy(wayPort = way.port, warpSpares = spares, tcpOnly = Net.refusesUdp(way.port))
            } else if (store.throughFor(store.selected) != null) {
                // The user's own configs inside a free way, or inside another of their configs (that config's
                // own relay wins over the one for all of them): the relay opens first.
                val through = store.throughFor(store.selected)!!
                val relayServer = store.servers.firstOrNull { it.id == through }
                val name = relayServer?.name ?: Ways.kindOf(through)?.label ?: getString(R.string.auto_free_name)
                programEnded = false
                val opening = Tunnels(this, warpLog) { cancelled() }.also { tunnels = it }
                opening.progress = { VpnState.progress(it.res, it.args, it.hops) }
                val carrier = try {
                    if (relayServer != null) opening.ownServer(through, store) else opening.connect(through, store) { programEnded = true }
                } catch (e: Exception) {
                    Log.e(TAG, "the way for the configs didn't open", e)
                    warpNote("Your configs' way didn't connect: ${e.message}")
                    if (!cancelled()) failStart(getString(R.string.through_failed, name), byItself)
                    return@synchronized
                }
                if (cancelled()) return@synchronized
                warpNote("Your configs go through ${carrier.hops.joinToString(" › ") { it.kind.label }.ifEmpty { name }} (local SOCKS ${carrier.port})")
                input = input.copy(throughPort = carrier.port)
                // AmneziaWG and WireGuard are UDP: only a relay that carries UDP can take them, whatever the screen
                // offered (Auto may have picked a TCP-only way). One of the user's own configs carries it (Xray, UDP on).
                throughUdp = relayServer != null || carrier.hops.lastOrNull()?.kind?.let { it in Ways.CARRIES_UDP } == true
            }
            VpnState.progress(R.string.progress_starting)
            val forXray = input.servers.filter { it.second.usesXray }
            if (store.detailedLog) input = input.copy(logLevel = "debug")
            if (forXray.isNotEmpty()) input = startXray(input, forXray, store.includeSelf, store.detailedLog)
            val forAmnezia = input.servers.filter { it.second.usesAmnezia }
            if (forAmnezia.isNotEmpty()) input = startAmnezia(input, forAmnezia, store.selected, store.includeSelf, warpLog, throughUdp)
            var built = BoxConfig.build(input)
            val monitor = NetworkMonitor(this).also { this.monitor = it }
            monitor.start()
            val server = CommandServer(this, this).also { this.server = it }
            server.start()
            fun overrides() = OverrideOptions().apply {
                // Bridge's own requests (subscriptions, pings) stay outside the VPN, like any app left out.
                val self = if (store.includeSelf) setOf(packageName) else emptySet()
                if (store.perApp) {
                    includePackage = StringList((store.apps + self).toList())
                } else if (self.isEmpty()) {
                    excludePackage = StringList(listOf(packageName))
                }
            }
            try {
                server.startOrReloadService(built.json, overrides())
            } catch (e: Exception) {
                if (e.message?.contains("cache-file") != true) throw e
                // The kept file is still held by a connection that didn't end: start on a new one.
                Log.w(TAG, "cache file busy, starting with a new one", e)
                built = BoxConfig.build(input.copy(cachePath = freshCacheFile().path))
                server.startOrReloadService(built.json, overrides())
            }
            if (cancelled()) return@synchronized
            VpnState.session = VpnState.Session(clash, proxy, built.tags, way?.hops.orEmpty(), way?.relayed == true, way?.failed.orEmpty(), way?.note)
            VpnState.set(VpnState.Status.Running)
            // The real tunnel took over from the kill switch's empty one (in openTun).
            kill.up()
            closeBlock()
            VpnState.blocking(false)
            showSpeed(clash)
            markProven(clash)
            // The account a public starter one stood in for, made through the tunnel now that it works.
            warp?.let { w -> Thread { runCatching { w.replaceStarterAccount(proxy) } }.apply { isDaemon = true }.start() }
            if (way != null) watchWay(clash, way, input.warpSpares)
            refreshNames(clash, proxy)
        } catch (e: FoxException) {
            Log.e(TAG, "Firefox VPN failed", e)
            if (!cancelled()) failStart(getString(e.res), byItself)
        } catch (e: WarpException) {
            Log.e(TAG, "WARP failed", e)
            if (!cancelled()) failStart(getString(e.res), byItself)
        } catch (e: Exception) {
            Log.e(TAG, "start failed", e)
            if (!cancelled()) failStart(e.message ?: e.toString(), byItself)
        }
    }

    /**
     * Starts Xray for the servers only it can run, each on its own local SOCKS port, and returns
     * the input with those ports. Their addresses are looked up here first, on the phone's own
     * network: Xray is a plain Linux program to Android and can't use the phone's DNS settings.
     * If Xray can't start, those servers are left out and the rest still connect.
     */
    private fun startXray(input: BoxInput, servers: List<Pair<String, ParsedLink>>, bridgeOnVpn: Boolean, detailed: Boolean): BoxInput {
        val xray = XrayProcess(this).also { this.xray = it }
        val xrayLog = File(filesDir, XRAY_LOG_FILE)
        if (!xray.available) {
            xrayLog.writeText("This build has no Xray, so ${servers.size} servers that need it are left out\n")
            return input
        }
        val ips = resolveAll(servers.map { Xray.server(it.second.xray!!).first })
        val auth = LocalAccess(0, secret().take(12), secret())
        val ports = LinkedHashMap<String, Int>()
        val entries = servers.map { (id, parsed) ->
            val outbound = parsed.xray!!
            val pinned = ips[Xray.server(outbound).first]?.let { Xray.withServerIp(outbound, it) } ?: outbound
            val port = freePort()
            ports[id] = port
            Xray.Entry(port, pinned, if (Xray.needsRelay(pinned)) freePort() else null)
        }
        return try {
            xray.start(Xray.config(entries, auth.user, auth.secret, if (detailed) "info" else "warning", input.throughPort), entries.first().port, xrayLog)
            input.copy(xrayPorts = ports, xrayAuth = auth, directIps = if (bridgeOnVpn) ips.values.distinct() else emptyList())
        } catch (e: Exception) {
            Log.e(TAG, "Xray failed", e)
            xrayLog.appendText("Xray couldn't start, so ${servers.size} servers that need it are left out: ${e.message}\n")
            input
        }
    }

    /**
     * Starts libamnezia.so for the AmneziaWG and WireGuard configs, the chosen one first and at most
     * MAX_AMNEZIA of them, each on its own local SOCKS port, and returns the input with those ports.
     * One that doesn't start is left out and the rest still connect, as with Xray.
     */
    private fun startAmnezia(input: BoxInput, servers: List<Pair<String, ParsedLink>>, selected: String, bridgeOnVpn: Boolean, log: File, throughUdp: Boolean = true): BoxInput {
        // Through a relay that can't carry their UDP, AmneziaWG and WireGuard would only look dead: they are left out,
        // Auto's among them, and the log says why (the relay chosen for them must carry UDP).
        if (input.throughPort != null && (!throughUdp || Net.refusesUdp(input.throughPort))) {
            log.appendText("AmneziaWG/WireGuard: the relay in use carries no UDP, so ${servers.size} AmneziaWG/WireGuard configs are left out; pick a relay that carries UDP (WARP, Firefox VPN, Geph or one of your own configs)\n")
            return input
        }
        val picked = (servers.filter { it.first == selected } + servers.filter { it.first != selected }).take(MAX_AMNEZIA)
        val pool = Executors.newFixedThreadPool(picked.size)
        val ports = try {
            pool.invokeAll(
                picked.map { (id, parsed) ->
                    Callable {
                        // On another port when another app took this one meanwhile (Programs.retryOnPortTaken).
                        runCatching { Programs.retryOnPortTaken { port -> Amnezia.start(this, id, parsed.amnezia!!, port, input.throughPort, log) } }
                            .onFailure { log.appendText("${parsed.name}: ${it.message}\n") }
                            .getOrNull()?.let { opened -> amnezia += opened; id to opened.port }
                    }
                },
            ).mapNotNull { runCatching { it.get() }.getOrNull() }.toMap()
        } finally {
            pool.shutdownNow()
        }
        // With Bridge's own traffic in the VPN (the emulator test), the servers' addresses stay off it.
        val ips = if (bridgeOnVpn) resolveAll(picked.map { it.second.host }).values.distinct() else emptyList()
        return input.copy(amneziaPorts = ports, directIps = (input.directIps + ips).distinct())
    }

    /** Each name's first IPv4 address (or IPv6 if it has none), found in parallel within a few seconds. */
    private fun resolveAll(hosts: List<String>): Map<String, String> {
        val names = hosts.distinct().filter { it.isNotEmpty() }
        if (names.isEmpty()) return emptyMap()
        val pool = Executors.newFixedThreadPool(minOf(16, names.size))
        return try {
            pool.invokeAll(
                names.map { name ->
                    Callable {
                        val addresses = runCatching { InetAddress.getAllByName(name).toList() }.getOrDefault(emptyList())
                        val pick = addresses.firstOrNull { it is Inet4Address } ?: addresses.firstOrNull()
                        name to pick?.hostAddress
                    }
                },
                RESOLVE_TIMEOUT_MS,
                TimeUnit.MILLISECONDS,
            ).mapNotNull { f -> runCatching { f.get() }.getOrNull() }
                .mapNotNull { (name, ip) -> ip?.let { name to it } }
                .toMap()
        } finally {
            pool.shutdownNow()
        }
    }

    /**
     * A cache file of its own for this connection. On Android sing-box always keeps one (by
     * default files/cache.db) and locks it; if an earlier connection didn't let go of its lock,
     * every later start failed with "initialize cache-file: timeout" until the app was closed.
     * Older ones are deleted; one still held by a stuck instance just goes once that ends.
     */
    private fun freshCacheFile(): File {
        File(filesDir, "cache.db").delete()
        cacheDir.listFiles { f -> f.name.startsWith(CACHE_PREFIX) }?.forEach { it.delete() }
        return File(cacheDir, "$CACHE_PREFIX${System.currentTimeMillis()}.db")
    }

    private fun freePort(): Int = Programs.freePort()

    private fun secret(): String = UUID.randomUUID().toString().replace("-", "")

    private fun stopVpn() = fail(null)

    /** Disconnects, showing `error` if there is one. A start still running is stopped first. */
    private fun fail(error: String?) {
        if (stopping) return
        stopping = true
        KeepUp.ended(this)
        VpnState.set(VpnState.Status.Stopping)
        runCatching { tunnels?.stop() }
        runCatching { nameFinder?.stop() }
        Thread { synchronized(lock) { cleanUp(error) } }.start()
    }

    /** Once the connection has lasted a minute, Bridge brings it back if Android ends Bridge. */
    private fun markProven(clash: LocalAccess) {
        Thread {
            Thread.sleep(KeepUp.PROVEN_MS)
            // Under the lock, so a disconnect at the same moment can't be followed by the mark.
            synchronized(lock) { if (isLive(clash)) KeepUp.proven(this) }
        }.apply { isDaemon = true }.start()
    }

    private fun cleanUp(error: String?) {
        KeepUp.ended(this)
        tearDown()
        // Only now, with the tunnel gone: the network is let go all at once.
        kill.stopped()
        closeBlock()
        VpnState.blocking(false)
        runCatching { nameFinder?.stop() }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        VpnState.set(VpnState.Status.Stopped, error)
        stopSelf()
    }

    /** Ends the connection's parts: the tunnel, sing-box, Xray, WARP and the network watch. */
    private fun tearDown() {
        VpnState.session = null
        // The addresses the old tunnel left out of the VPN go with it: the next one works out its own, and a block
        // raised meanwhile leaves nothing out.
        leftOut = emptyList()
        runCatching { tun?.close() }
        tun = null
        runCatching { server?.closeService() }
        runCatching { server?.close() }
        server = null
        runCatching { xray?.stop() }
        xray = null
        for (o in amnezia) o.stop()
        amnezia.clear()
        // Firefox VPN's core keeps running for the Servers page; only its proxy goes off.
        runCatching { tunnels?.stop() }
        tunnels = null
        warp = null
        runCatching { monitor?.stop() }
        monitor = null
    }

    /**
     * Another VPN took over, or the user took Bulldozer's VPN permission away: Android has already taken the tunnel
     * (and the kill switch's block) down. The state says so, rather than a plain disconnect.
     */
    override fun onRevoke() {
        // Another VPN took over, or the user revoked Bulldozer: don't fight it after a restart.
        Store(this).wantConnected = false
        if (stopping) return
        fail(getString(if (Store(this).killSwitch) R.string.vpn_revoked_kill else R.string.vpn_revoked))
    }

    /**
     * Checks a connection through a free way every few seconds with a real request through it, and
     * mends it when it stops carrying traffic (see WarpRecovery). Free WARP alone first moves to
     * another of its ways while the VPN stays on (WarpRunner.move); otherwise Bridge connects again.
     * This runs in the service, so it works with Bridge closed too; the dashboard's own check only
     * runs while it is open.
     */
    private fun watchWay(clash: LocalAccess, way: Tunnels.Result, spares: List<Int>) {
        val recovery = recovery
        // WARP and Firefox VPN by themselves keep the shorter wait, as on Windows.
        recovery.failFor = if (way.hops.size == 1 && way.hops[0].kind in setOf(WayKind.Warp, WayKind.Firefox)) WarpRecovery.FAIL_FOR_MS else WarpRecovery.WAY_FAIL_FOR_MS
        val runner = way.warp
        // sing-box's outbounds for Free WARP, and the port each leads to.
        val slots = listOf(BoxConfig.WARP_TAG to way.port) + spares.mapIndexed { i, port -> BoxConfig.warpSpareTag(i) to port }
        Thread {
            var upAt = SystemClock.elapsedRealtime()
            var inUse = slots[0].second
            var proven = false
            // Said once: after that the usual waits between tries go on.
            var endSeen = false
            // How long the phone had slept, in all, at the last check that worked: the first clock goes on in its sleep.
            fun asleep() = SystemClock.elapsedRealtime() - SystemClock.uptimeMillis()
            var asleepAtOk = asleep()
            var again = false
            fun ended() = !endSeen && (programEnded || tunnels?.alive == false)
            if (runner != null) keepNameReserve(runner)
            while (true) {
                val until = SystemClock.elapsedRealtime() + if (again) 0 else WarpRecovery.CHECK_EVERY_MS
                while (isLive(clash) && !ended() && SystemClock.elapsedRealtime() < until) Thread.sleep(1_000)
                if (!isLive(clash)) return@Thread
                val gone = ended()
                if (gone) endSeen = true
                // Just moved to another network: a tunnel that stops answering now won't come back, as after sleep.
                val moved = SystemClock.elapsedRealtime() - (monitor?.movedAt ?: 0L) < WarpRecovery.MOVED_MS
                val slept = asleep() - asleepAtOk >= WarpRecovery.ASLEEP_MS || moved
                val ok = !gone && Clash.delay(clash, "proxy", if (slept) ASLEEP_TIMEOUT_MS else CHECK_TIMEOUT_MS) > 0
                if (!isLive(clash)) return@Thread
                if (ok) asleepAtOk = asleep()
                // Dead after the phone's sleep? Asked once more at once, not a few seconds later.
                again = slept && !ok && !again
                val lived = SystemClock.elapsedRealtime() - upAt
                if (ok && !proven && lived >= Warp.WAY_PROVEN_MS) {
                    proven = true
                    runner?.proven()
                }
                if (!ok && runner != null) keepNameReserve(runner)
                // A program that ended isn't coming back, so there is nothing to wait for.
                val now = gone && recovery.tries == 0 && internetWorks()
                if (!now && !recovery.afterCheck(ok, SystemClock.elapsedRealtime(), ::internetWorks, slept) { runner?.hasOtherName(lived) == true }) continue
                programEnded = false
                again = false
                asleepAtOk = asleep()
                runner?.lostTraffic(lived)
                if (runner?.movable == true && spares.isNotEmpty()) {
                    val port = runCatching { runner.move(slots.map { it.second }.filter { it != inUse }) }.getOrNull()
                    if (!isLive(clash)) return@Thread
                    val tag = slots.firstOrNull { it.second == port }?.first
                    if (tag != null && runCatching { Clash.select(clash, tag) }.getOrDefault(false)) {
                        inUse = port!!
                        upAt = SystemClock.elapsedRealtime()
                        proven = false
                        endSeen = false
                        continue
                    }
                }
                val tries = recovery.tries
                warpNote("${way.hops.last().kind.label} stopped carrying traffic, so Bridge connects it again${if (tries > 1) " (try $tries)" else ""}")
                Tunnels.died(way.hops)
                Tunnels.autoDied(this, Store(this))?.let { warpNote("Auto: ${it.label} stopped carrying traffic on this network, so it goes after the others that work here next time") }
                connectAgain(clash)
                return@Thread
            }
        }.apply { isDaemon = true }.start()
    }

    /**
     * Gets the day's list of server names through the VPN, whichever server it is, since GitHub is
     * often filtered: ready for when Free WARP needs names. A new connection gets a few seconds first.
     */
    private fun refreshNames(clash: LocalAccess, proxy: LocalAccess) {
        val runner = WarpRunner(this, File(filesDir, WARP_LOG_FILE))
        if (!runner.available) return
        Thread {
            for (wait in listOf(5_000L, 60_000L)) {
                Thread.sleep(wait)
                if (!isLive(clash) || runner.refreshNames(quiet = true) { Net.through(proxy, it) }) return@Thread
            }
        }.apply { isDaemon = true }.start()
    }

    /** Looks for new server names while connected; it goes on while Free WARP connects again, and ends with the VPN. */
    @Volatile
    private var nameFinder: WarpRunner? = null
    private var namesSearchedAt = -Warp.SNI_SEARCH_EVERY_MS

    /**
     * When the firewall has cut all but a name or so, runs the SNI finder in the background, on the
     * phone's own network, while the VPN stays up. If the tunnel in use then still shows a name that
     * was cut, Free WARP connects again with the best one found. As on Windows (keepSniReserve).
     */
    private fun keepNameReserve(inUse: WarpRunner) {
        val left = inUse.names().clean()
        val finder = synchronized(this) {
            val now = SystemClock.elapsedRealtime()
            if (left.size > Warp.SNI_RESERVE || stopping || nameFinder != null || WarpRunner.isFinding || now - namesSearchedAt < Warp.SNI_SEARCH_EVERY_MS) return
            namesSearchedAt = now
            WarpRunner(this, File(filesDir, WARP_LOG_FILE)).also { nameFinder = it }
        }
        warpNote("Free WARP: ${if (left.isEmpty()) "every server name was cut" else "only ${left.joinToString()} is left"}, so Bridge looks for new names in the background; the VPN stays connected")
        Thread {
            val found = runCatching { finder.findNames(background = true).names > 0 }.getOrDefault(false)
            synchronized(this) {
                // None at all: the network cuts every name, so looking again soon would only load the line.
                if (!found && nameFinder === finder) namesSearchedAt = SystemClock.elapsedRealtime() + Warp.HOPELESS_WAIT_MS - Warp.SNI_SEARCH_EVERY_MS
                if (nameFinder === finder) nameFinder = null
            }
            val clash = VpnState.session?.clash
            val name = WarpRunner.liveName.takeIf { warp != null }
            if (!found || stopping || clash == null || name == null) return@Thread
            val names = finder.names()
            if (names.current == name || !names.recentlyCut(name)) return@Thread
            warpNote("Free WARP: connecting again with ${names.current}, since $name was cut")
            connectAgain(clash)
        }.apply { isDaemon = true }.start()
    }

    // Not VpnState.status: that changes on the main thread, a moment after the session does.
    private fun isLive(clash: LocalAccess) = !stopping && VpnState.session?.clash === clash

    /**
     * Whether the phone's own internet works, asked on the real network (Wi-Fi or mobile data),
     * never through the VPN: Cloudflare first, Google's connectivity check if that is blocked.
     */
    private fun internetWorks(): Boolean {
        val network = monitor?.defaultNetwork ?: return false
        return INTERNET_CHECKS.any { url ->
            runCatching {
                val connection = network.openConnection(URL(url)) as HttpURLConnection
                try {
                    connection.connectTimeout = CHECK_TIMEOUT_MS
                    connection.readTimeout = CHECK_TIMEOUT_MS
                    connection.instanceFollowRedirects = false
                    connection.responseCode > 0
                } finally {
                    connection.disconnect()
                }
            }.getOrDefault(false)
        }
    }

    /**
     * Connects Free WARP again in place: the old connection's parts end and a new one starts, as
     * if the user had connected, but without leaving the notification. A disconnect meanwhile
     * cancels it like any connect. `from` is the connection it replaces: one that already ended is left alone.
     */
    private fun connectAgain(from: LocalAccess) {
        Thread {
            synchronized(lock) {
                if (!isLive(from)) return@synchronized
                // Kill switch: the empty tunnel takes over before the old one goes, so nothing leaks in between.
                if (kill.lost()) holdTraffic()
                tearDown()
                VpnState.set(VpnState.Status.Starting)
                runCatching { getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(statusLine())) }
                startVpn(again = true, byItself = true)
            }
        }.start()
    }

    /** A line in the Free WARP log, which the Logs page shows. */
    private fun warpNote(text: String) {
        runCatching { File(filesDir, WARP_LOG_FILE).appendText("$text\n") }
        Log.w(TAG, text)
    }

    /**
     * The speed in the notification, every second while connected, from the Clash API. Nothing is
     * read or drawn while the phone's screen is off, where it cost battery for a line nobody sees.
     */
    private fun showSpeed(clash: LocalAccess) {
        Thread {
            val manager = getSystemService(NotificationManager::class.java)
            val power = getSystemService(android.os.PowerManager::class.java)
            val live = { !stopping && VpnState.session?.clash === clash }
            var shown = ""
            while (live()) {
                if (!power.isInteractive) {
                    Thread.sleep(2_000)
                    continue
                }
                runCatching {
                    Clash.traffic(clash, { live() && power.isInteractive }) { up, down ->
                        val text = "↓ ${io.github.m4hdisa.bridge.ui.rate(down)}   ↑ ${io.github.m4hdisa.bridge.ui.rate(up)}"
                        if (live() && text != shown) {
                            shown = text
                            runCatching { manager.notify(NOTIFICATION_ID, notification(text)) }
                        }
                    }
                }
                if (live()) Thread.sleep(1_000)
            }
        }.apply { isDaemon = true }.start()
    }

    private fun showNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW))
        }
        val notification = notification(getString(R.string.status_starting))
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
    }

    /** What the notification says while connecting: the kill switch's block, when it holds traffic back. */
    private fun statusLine(): String = getString(if (blocker != null) R.string.kill_blocking else R.string.status_starting)

    private fun notification(text: String): Notification {
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, BridgeVpnService::class.java).setAction(ACTION_STOP), flags)
        return NotificationCompat.Builder(this, CHANNEL)
            .setContentTitle(getString(if (VpnState.session != null) R.string.status_on else if (blocker != null) R.string.kill_blocking else R.string.status_starting))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setShowWhen(false)
            .addAction(0, getString(R.string.disconnect), stop)
            .build()
    }

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) error("android: missing VPN permission")
        val builder = Builder().setSession(getString(R.string.app_name)).setMtu(options.mtu)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        val inet4 = options.inet4Address
        while (inet4.hasNext()) inet4.next().let { builder.addAddress(it.address(), it.prefix()) }
        val inet6 = options.inet6Address
        while (inet6.hasNext()) inet6.next().let { builder.addAddress(it.address(), it.prefix()) }

        if (options.autoRoute) {
            if (options.dnsMode.value != Libbox.DNSModeDisabled) {
                val dns = options.dnsServerAddress
                while (dns.hasNext()) builder.addDnsServer(dns.next())
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val routes4 = options.inet4RouteAddress
                if (routes4.hasNext()) {
                    while (routes4.hasNext()) builder.addRoute(routes4.next().toIpPrefix())
                } else if (options.inet4Address.hasNext()) {
                    builder.addRoute("0.0.0.0", 0)
                }
                val routes6 = options.inet6RouteAddress
                if (routes6.hasNext()) {
                    while (routes6.hasNext()) builder.addRoute(routes6.next().toIpPrefix())
                } else if (options.inet6Address.hasNext()) {
                    builder.addRoute("::", 0)
                }
                val left = ArrayList<Pair<String, Int>>()
                val exclude4 = options.inet4RouteExcludeAddress
                while (exclude4.hasNext()) exclude4.next().let { left += it.address() to it.prefix(); builder.excludeRoute(it.toIpPrefix()) }
                val exclude6 = options.inet6RouteExcludeAddress
                while (exclude6.hasNext()) exclude6.next().let { left += it.address() to it.prefix(); builder.excludeRoute(it.toIpPrefix()) }
                // The kill switch's empty tunnel leaves out the same addresses.
                leftOut = left
            } else {
                val routes4 = options.inet4RouteRange
                while (routes4.hasNext()) routes4.next().let { builder.addRoute(it.address(), it.prefix()) }
                val routes6 = options.inet6RouteRange
                while (routes6.hasNext()) routes6.next().let { builder.addRoute(it.address(), it.prefix()) }
            }
            val include = options.includePackage
            while (include.hasNext()) {
                val name = include.next()
                // An app removed since it was chosen shouldn't stop the VPN from starting.
                try {
                    builder.addAllowedApplication(name)
                } catch (e: NameNotFoundException) {
                    Log.w(TAG, "not installed: $name", e)
                }
            }
            val exclude = options.excludePackage
            while (exclude.hasNext()) {
                val name = exclude.next()
                try {
                    builder.addDisallowedApplication(name)
                } catch (e: NameNotFoundException) {
                    Log.w(TAG, "not installed: $name", e)
                }
            }
        }
        val descriptor = builder.establish() ?: error("android: the app is not prepared or was revoked")
        tun = descriptor
        // Android swapped the kill switch's empty tunnel for this one without a gap; its descriptor can go.
        closeBlock()
        return descriptor.fd
    }

    private fun RoutePrefix.toIpPrefix(): IpPrefix {
        // Hidden until Android 13, public from then; this code only runs there.
        return IpPrefix(InetAddress.getByName(address()), prefix())
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    /** Keeps sing-box's own connections to the VPN server out of the VPN. */
    override fun autoDetectInterfaceControl(fd: Int) {
        protect(fd)
    }

    override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): ConnectionOwner {
        val owner = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val uid = connectivity.getConnectionOwnerUid(ipProtocol, InetSocketAddress(sourceAddress, sourcePort), InetSocketAddress(destinationAddress, destinationPort))
            if (uid == Process.INVALID_UID) error("android: connection owner not found")
            ConnectionOwner().also { it.userId = uid }
        } else {
            Libbox.findConnectionOwner(ipProtocol, sourceAddress, sourcePort, destinationAddress, destinationPort)
        }
        val packages = packageManager.getPackagesForUid(owner.userId)
        owner.userName = packages?.firstOrNull() ?: ""
        owner.setAndroidPackageNames(StringList(packages?.toList() ?: emptyList()))
        return owner
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        monitor?.setListener(listener)
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        monitor?.setListener(null)
    }

    @Suppress("DEPRECATION")
    override fun getInterfaces(): NetworkInterfaceIterator {
        val system = NetworkInterface.getNetworkInterfaces().toList()
        val result = mutableListOf<BoxInterface>()
        for (network in connectivity.allNetworks) {
            val link = connectivity.getLinkProperties(network) ?: continue
            val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
            val found = system.find { it.name == link.interfaceName } ?: continue
            val item = BoxInterface()
            item.name = link.interfaceName
            item.dnsServer = StringList(link.dnsServers.mapNotNull { it.hostAddress })
            item.gateway = StringList(link.routes.filter { it.destination.prefixLength == 0 }.mapNotNull { it.gateway }.filterNot { it.isAnyLocalAddress }.mapNotNull { it.hostAddress })
            item.type = when {
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }
            item.index = found.index
            runCatching { item.mtu = found.mtu }
            item.addresses = StringList(found.interfaceAddresses.map { it.toPrefix() })
            var flags = 0
            if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
            if (found.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
            if (found.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
            if (found.supportsMulticast()) flags = flags or OsConstants.IFF_MULTICAST
            item.flags = flags
            item.metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            result.add(item)
        }
        val iterator = result.iterator()
        return object : NetworkInterfaceIterator {
            override fun hasNext() = iterator.hasNext()

            override fun next() = iterator.next()
        }
    }

    private fun InterfaceAddress.toPrefix(): String = if (address is Inet6Address) {
        "${Inet6Address.getByAddress(address.address).hostAddress}/$networkPrefixLength"
    } else {
        "${address.hostAddress}/$networkPrefixLength"
    }

    override fun localDNSTransport(): LocalDNSTransport = LocalResolver { monitor?.defaultNetwork }

    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun clearDNSCache() {}

    override fun readWIFIState(): WIFIState? = null

    override fun sendNotification(notification: BoxNotification) {}

    override fun cancelNotification(identifier: String, typeID: Int) {}

    override fun registerMyInterface(name: String?) {}

    // Features of sing-box that Bridge doesn't use.
    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}

    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}

    override fun usePlatformShell(): Boolean = false

    override fun checkPlatformShell() = error("not supported")

    override fun openShellSession(user: PlatformUser?, command: String?, environ: StringIterator?, term: String?, rows: Int, cols: Int): ShellSession = error("not supported")

    override fun lookupUser(username: String?): PlatformUser = error("not supported")

    override fun lookupSFTPServer(): String = error("not supported")

    override fun readSystemSSHHostKey(): String = error("not supported")

    override fun tailscaleHostname(): String = "${Build.MANUFACTURER} ${Build.MODEL}"

    override fun usePlatformBridge(): Boolean = false

    override fun createBridge(options: BridgeOptions?): BridgeSession = error("not supported")

    /** sing-box itself stopped the service (its core ended): said as such, not as the user's own disconnect. */
    override fun serviceStop() {
        if (stopping) return
        fail(getString(R.string.core_stopped))
    }

    override fun serviceReload() {}

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()

    override fun setSystemProxyEnabled(isEnabled: Boolean) {}

    override fun triggerNativeCrash() {}

    override fun writeDebugMessage(message: String?) {
        Log.d(TAG, message ?: "")
    }

    override fun connectSSHAgent(): Int = -1

    private class StringList(items: List<String>) : StringIterator {
        private val iterator = items.iterator()

        // sing-box doesn't call this.
        override fun len(): Int = 0

        override fun hasNext(): Boolean = iterator.hasNext()

        override fun next(): String = iterator.next()
    }

    companion object {
        const val ACTION_STOP = "io.github.m4hdisa.bridge.STOP"
        /** Connect again in place (another way or exit picked), keeping the kill switch's block meanwhile. */
        const val ACTION_RESTART = "io.github.m4hdisa.bridge.RESTART"
        /** The phone restarted (or Bulldozer was updated) with the kill switch on and a connection left on: block, then reconnect. */
        const val ACTION_BOOT = "io.github.m4hdisa.bridge.BOOT"
        const val LOG_FILE = "box.log"
        const val XRAY_LOG_FILE = "xray.log"
        /** libamnezia.so runs once per config: a few at most, the chosen one first. */
        private const val MAX_AMNEZIA = 4
        const val WARP_LOG_FILE = "warp.log"
        const val EXTRA_KEEP_LOGS = "keepLogs"
        private const val CACHE_PREFIX = "box-cache-"
        private const val FAKEIP_CACHE = "fakeip-cache.db"
        private const val RESOLVE_TIMEOUT_MS = 5_000L
        private const val CHECK_TIMEOUT_MS = 8_000
        private const val ASLEEP_TIMEOUT_MS = 5_000
        private val INTERNET_CHECKS = listOf(AppModel.TRACE_URL, "https://connectivitycheck.gstatic.com/generate_204")
        private const val TAG = "Bridge"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION_ID = 1
        private const val KILL_NOTIFICATION_ID = 3
        /** The kill switch's empty tunnel: addresses of its own, and a DNS server inside it that never answers. */
        private const val BLOCK_ADDRESS = "172.19.0.1"
        private const val BLOCK_ADDRESS6 = "fdfe:dcba:9876::1"
        private const val BLOCK_DNS = "172.19.0.2"
        private const val BLOCK_MTU = 1500
    }
}
