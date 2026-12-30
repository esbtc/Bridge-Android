package io.github.m4hdisa.bridge.ui

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Message
import android.os.SystemClock
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.HttpAuthHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebStorage
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.webkit.ProxyConfig
import androidx.webkit.ProxyController
import androidx.webkit.UserAgentMetadata
import androidx.webkit.WebSettingsCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import io.github.m4hdisa.bridge.ExitPool
import io.github.m4hdisa.bridge.IpChecking
import io.github.m4hdisa.bridge.R
import io.github.m4hdisa.bridge.VpnState
import kotlinx.coroutines.delay

/**
 * ipcheck.ing itself, in a WebView whose every request goes through the tunnel in use, so the site checks the
 * exit's address and never the phone's own.
 *
 * Bulldozer's own app is left out of the VPN (so the ways' programs reach their servers), so its WebView would go
 * straight out. Instead the WebView's proxy is set (androidx.webkit ProxyController) to the connection's own local
 * HTTP/SOCKS port in sing-box ("bridge-in", password-protected, always routed to the selected server or way), and
 * its password is given every time sing-box asks for it (407; Chromium asks once per new connection that has no
 * saved password yet, many at once when a page opens). The proxy has no direct fallback: when the tunnel is down
 * the page doesn't load at all. WebRTC, which ignores the proxy, is taken away before the page's scripts run, in
 * the sign-in window too. The override is for every WebView in the app, so it is cleared when the screen closes.
 *
 * Sign-in: ipcheck.ing signs in with Firebase Auth (Google or GitHub) in a popup (window.open from an async click
 * handler, result handed back to the opener's window), falling back to a redirect when the popup can't open. So
 * the WebView supports more windows: a popup opens as a second WebView over the page (same proxy, cookies and
 * storage, WebRTC off), and closes when the sign-in calls window.close(). Both WebViews read as Chrome on Android
 * (no "; wv" or "Version/4.0" in the user agent, no "Android WebView" brand, no X-Requested-With), since Google
 * refuses OAuth in WebViews it recognises. While the page is open, the public exit pool keeps its exit (no
 * automatic switch), so the whole sign-in is from one address.
 *
 * Cookies and the page's storage are kept, so the user signs in to ipcheck.ing once. Nothing is fetched from
 * ipcheck.ing unless the user opens this screen: each check is on their own free quota there. Its "IP Quality
 * N/100", once signed in, comes a few seconds after the page itself (it is worked out on ipcheck.ing's servers),
 * so the page's text is read every couple of seconds for as long as the screen is open, and each new score is
 * handed to Home for the exit address.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun IpCheckingScreen(exitIp: String?, onScore: (ip: String, score: Int) -> Unit, onClose: () -> Unit) {
    val context = LocalContext.current
    // The connection this page goes through; another one (a reconnect, a switch) has another port and password.
    val session = remember { VpnState.session?.takeIf { VpnState.status == VpnState.Status.Running } }
    val supported = remember {
        WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE) && WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT)
    }
    // Home's exit address now (it is read again as Home changes), and the latest score callback.
    val currentExit by rememberUpdatedState(exitIp)
    val currentOnScore by rememberUpdatedState(onScore)
    var web by remember { mutableStateOf<WebView?>(null) }
    // The sign-in window (window.open), over the page while it is open.
    var popup by remember { mutableStateOf<WebView?>(null) }
    var popupUrl by remember { mutableStateOf<String?>(null) }
    var lost by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var progress by remember { mutableIntStateOf(0) }
    var googleHint by remember { mutableStateOf(false) }
    var score by remember { mutableStateOf<Int?>(null) }
    var seesExit by remember { mutableStateOf(false) }
    // Sign-in requests (Firebase, Google, GitHub) that failed, the last few, for the screen.
    var failures by remember { mutableStateOf(listOf<String>()) }
    // A new page load: its score is reported again, once.
    var loads by remember { mutableIntStateOf(0) }
    // The exit address when the page last loaded: a score read off that page is that exit's.
    var exitAtLoad by remember { mutableStateOf<String?>(null) }
    var released by remember { mutableStateOf(false) }
    val proxied = session != null && supported
    val asks = remember { IpChecking.ProxyAsks() }
    val onPool = remember { ExitPool.active != null }

    DisposableEffect(proxied) {
        // The public exit pool keeps its exit while the page (and its sign-in) is open.
        val unhold: () -> Unit = if (proxied) ExitPool.hold() else ({})
        onDispose {
            released = true
            unhold()
            runCatching { CookieManager.getInstance().flush() }
            if (proxied) runCatching { ProxyController.getInstance().clearProxyOverride(ContextCompat.getMainExecutor(context)) {} }
        }
    }

    // The tunnel went or changed: the page stops (it couldn't reach anything through the old port anyway).
    LaunchedEffect(session) {
        if (session == null) return@LaunchedEffect
        while (true) {
            delay(1_000)
            if (VpnState.session !== session || VpnState.status != VpnState.Status.Running) {
                lost = true
                popup = null
                web?.stopLoading()
                web?.loadUrl("about:blank")
                break
            }
        }
    }

    // Reads the score off the page while it is open, also after a sign-in reloads it and the signed-in score comes
    // in seconds later; this only reads the page's text, it asks ipcheck.ing nothing.
    LaunchedEffect(web, loads) {
        val view = web ?: return@LaunchedEffect
        var reported: Pair<String, Int>? = null
        while (!lost && !released) {
            delay(2_000)
            if (lost || released) break
            view.evaluateJavascript(IpChecking.READ_TEXT_JS) { result ->
                if (released) return@evaluateJavascript
                val text = IpChecking.decodeJsString(result)
                if (text.isEmpty()) return@evaluateJavascript
                val ip = currentExit
                val sees = ip != null && IpChecking.shows(text, ip)
                seesExit = sees
                val found = IpChecking.parseScore(text, ip) ?: return@evaluateJavascript
                score = found
                // The exit's score when the page shows its address, or the page loaded through this same exit.
                val forIp = ip?.takeIf { sees || it == exitAtLoad || IpChecking.addresses(text).isEmpty() } ?: return@evaluateJavascript
                if (reported != (forIp to found)) {
                    reported = forIp to found
                    currentOnScore(forIp, found)
                }
            }
        }
    }

    fun noteFailure(line: String) {
        failures = (failures - line + line).takeLast(3)
    }

    // Sets up the page's WebView or the sign-in window's: same tunnel, cookies, storage, user agent, no WebRTC.
    fun setUp(view: WebView, signInWindow: Boolean) {
        val s = view.settings
        s.javaScriptEnabled = true
        s.domStorageEnabled = true
        s.databaseEnabled = true
        s.allowFileAccess = false
        s.allowContentAccess = false
        s.loadWithOverviewMode = true
        s.useWideViewPort = true
        // window.open: Firebase opens its sign-in popup after an await (no user gesture left), so automatically too.
        s.setSupportMultipleWindows(!signInWindow)
        s.javaScriptCanOpenWindowsAutomatically = true
        // Chrome on Android, not "an app's WebView": Google refuses OAuth in those ("disallowed_useragent").
        s.userAgentString = IpChecking.chromeUserAgent(s.userAgentString ?: WebSettings.getDefaultUserAgent(view.context))
        if (WebViewFeature.isFeatureSupported(WebViewFeature.USER_AGENT_METADATA)) {
            runCatching {
                val meta = WebSettingsCompat.getUserAgentMetadata(s)
                val brands = meta.brandVersionList.map { b -> UserAgentMetadata.BrandVersion.Builder(b).setBrand(IpChecking.chromeBrand(b.brand)).build() }
                WebSettingsCompat.setUserAgentMetadata(s, UserAgentMetadata.Builder(meta).setBrandVersionList(brands).build())
            }
        }
        if (WebViewFeature.isFeatureSupported(WebViewFeature.REQUESTED_WITH_HEADER_ALLOW_LIST)) {
            runCatching { WebSettingsCompat.setRequestedWithHeaderOriginAllowList(s, emptySet()) }
        }
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        // Sign-in and the site's check (Cloudflare) may set cookies from other sites.
        cookies.setAcceptThirdPartyCookies(view, true)
        // Before any page: WebRTC would leave outside the tunnel.
        WebViewCompat.addDocumentStartJavaScript(view, IpChecking.NO_WEBRTC_JS, setOf("*"))
        view.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView, newProgress: Int) {
                if (!signInWindow) progress = newProgress
            }

            override fun onCreateWindow(view: WebView, isDialog: Boolean, isUserGesture: Boolean, resultMsg: Message?): Boolean {
                if (signInWindow || released || lost) return false
                val transport = resultMsg?.obj as? WebView.WebViewTransport ?: return false
                val child = WebView(view.context)
                child.layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
                setUp(child, signInWindow = true)
                popupUrl = null
                popup = child
                // The page's window.open gets this WebView, with window.opener set, so the result comes back.
                transport.webView = child
                resultMsg.sendToTarget()
                return true
            }

            override fun onCloseWindow(window: WebView) {
                if (window === popup) popup = null
            }
        }
        view.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val url = request.url
                if (IpChecking.isGoogleSignIn(url.toString())) googleHint = true
                // Only web pages, in here: other links (apps, mail, intent://) would leave the tunnel.
                if (url.scheme != "https" && url.scheme != "http") return true
                // Only ipcheck.ing and its sign-in (IpChecking.isAllowedPage) in this signed-in, proxied WebView.
                if (request.isForMainFrame && !IpChecking.isAllowedPage(url.toString())) {
                    noteFailure(IpChecking.failureLine(url.toString(), "blocked"))
                    return true
                }
                return false
            }

            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? {
                // Nothing to this phone (Bulldozer's local ports) or a local network, from the page or the sign-in.
                if (!IpChecking.isBlockedTarget(request.url?.toString())) return null
                return WebResourceResponse("text/plain", "utf-8", 403, "Blocked", emptyMap(), java.io.ByteArrayInputStream(ByteArray(0)))
            }

            override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) {
                if (IpChecking.isGoogleSignIn(url)) googleHint = true
                if (signInWindow) {
                    popupUrl = url
                } else {
                    error = null
                }
            }

            override fun onPageFinished(view: WebView, url: String?) {
                runCatching { CookieManager.getInstance().flush() }
                if (signInWindow) {
                    popupUrl = url
                } else if (url != null && url != "about:blank") {
                    exitAtLoad = currentExit
                    loads++
                }
            }

            override fun onReceivedHttpAuthRequest(view: WebView, handler: HttpAuthHandler, host: String?, realm: String?) {
                // sing-box's local port asks for its password (407): only that port gets it, every time it asks,
                // unless it keeps refusing it (a wrong password would loop).
                val own = session != null && IpChecking.isOwnProxy(host, session.proxy.port)
                if (own && asks.allow(SystemClock.elapsedRealtime())) {
                    handler.proceed(session?.proxy?.user, session?.proxy?.secret)
                } else {
                    handler.cancel()
                    if (own) error = "proxy sign-in refused"
                }
            }

            override fun onReceivedError(view: WebView, request: WebResourceRequest, err: WebResourceError) {
                val url = request.url?.toString()
                val why = err.description?.toString()?.takeIf { it.isNotBlank() } ?: "error ${err.errorCode}"
                if (request.isForMainFrame && !signInWindow) error = why.take(120)
                if (IpChecking.isSignInHost(url) || (signInWindow && request.isForMainFrame)) noteFailure(IpChecking.failureLine(url, why))
            }

            override fun onReceivedHttpError(view: WebView, request: WebResourceRequest, response: WebResourceResponse) {
                val url = request.url?.toString()
                val code = response.statusCode
                if (IpChecking.isSignInHost(url) && (code == 403 || code == 407 || code == 429 || code >= 500)) noteFailure(IpChecking.failureLine(url, "HTTP $code"))
            }
        }
    }

    fun goBack() {
        val child = popup
        val view = web
        if (child != null) {
            if (child.canGoBack()) {
                child.goBack()
            } else {
                popup = null
            }
        } else if (view != null && view.canGoBack()) {
            view.goBack()
        } else {
            onClose()
        }
    }
    val back: () -> Unit = { goBack() }

    Dialog(onDismissRequest = back, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(Modifier.fillMaxSize().background(Bridge.card).systemBarsPadding().imePadding()) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                IconAction(Icons.ArrowLeft, stringResource(R.string.back), back)
                Column(Modifier.weight(1f).padding(horizontal = 4.dp)) {
                    Text("ipcheck.ing", style = MaterialTheme.typography.titleSmall, maxLines = 1)
                    Text(
                        if (exitIp != null) stringResource(R.string.ipchecking_through, "⁦$exitIp⁩") else stringResource(R.string.ipchecking_through_any),
                        style = MaterialTheme.typography.bodySmall,
                        color = Bridge.mutedForeground,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                IconAction(Icons.RefreshCw, stringResource(R.string.ipchecking_reload), { if (!lost) web?.reload() }, enabled = proxied && !lost)
                IconAction(Icons.X, stringResource(R.string.close), onClose)
            }
            Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(R.string.ipchecking_quota), style = MaterialTheme.typography.bodySmall, color = Bridge.mutedForeground)
                Text(stringResource(R.string.ipchecking_google), style = MaterialTheme.typography.bodySmall, color = if (googleHint) Bridge.warning else Bridge.mutedForeground)
                if (proxied && onPool) Text(stringResource(R.string.ipchecking_held), style = MaterialTheme.typography.bodySmall, color = Bridge.mutedForeground)
                if (seesExit && exitIp != null) Text(stringResource(R.string.ipchecking_sees, "⁦$exitIp⁩"), style = MaterialTheme.typography.bodySmall, color = Bridge.success)
                score?.let { Text(stringResource(R.string.ipchecking_read, it), style = MaterialTheme.typography.labelLarge, color = Bridge.foreground) }
                if (failures.isNotEmpty()) {
                    Text(
                        stringResource(R.string.ipchecking_signin_failed, failures.joinToString(" · ")),
                        style = MaterialTheme.typography.bodySmall,
                        color = Bridge.warning,
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                val problem = when {
                    session == null -> stringResource(R.string.ipchecking_not_connected)
                    !supported -> stringResource(R.string.ipchecking_webview_old)
                    lost -> stringResource(R.string.ipchecking_lost)
                    else -> error?.let { stringResource(R.string.ipchecking_error, it) }
                }
                problem?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = Bridge.warning) }
            }
            if (proxied && progress in 1..99) {
                LinearProgressIndicator(progress = { progress / 100f }, modifier = Modifier.fillMaxWidth(), color = Bridge.brand, trackColor = Bridge.border)
            } else {
                HorizontalDivider(color = Bridge.border)
            }
            if (proxied && session != null) {
                Box(Modifier.fillMaxWidth().weight(1f)) {
                    AndroidView(
                        factory = { ctx ->
                            WebView(ctx).apply {
                                layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
                                setUp(this, signInWindow = false)
                                web = this
                                // Loaded only once the override is in place, so nothing goes out straight.
                                ProxyController.getInstance().setProxyOverride(
                                    ProxyConfig.Builder()
                                        .addProxyRule("http://127.0.0.1:${session.proxy.port}")
                                        .build(),
                                    ContextCompat.getMainExecutor(ctx),
                                ) { if (!released && !lost) loadUrl(IpChecking.HOME) }
                            }
                        },
                        onRelease = { view ->
                            released = true
                            web = null
                            view.stopLoading()
                            view.destroy()
                        },
                        modifier = Modifier.fillMaxSize(),
                    )
                    popup?.let { child ->
                        Column(Modifier.fillMaxSize().background(Bridge.card)) {
                            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                                Column(Modifier.weight(1f)) {
                                    Text(stringResource(R.string.ipchecking_popup_title), style = MaterialTheme.typography.labelLarge, maxLines = 1)
                                    val host = popupUrl?.let { runCatching { Uri.parse(it).host }.getOrNull() }
                                    if (host != null) Text("⁦$host⁩", style = MaterialTheme.typography.bodySmall, color = Bridge.mutedForeground, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                                IconAction(Icons.X, stringResource(R.string.close), { popup = null })
                            }
                            HorizontalDivider(color = Bridge.border)
                            key(child) {
                                AndroidView(
                                    factory = { child },
                                    onRelease = { view ->
                                        view.stopLoading()
                                        view.destroy()
                                    },
                                    modifier = Modifier.fillMaxSize(),
                                )
                            }
                        }
                    }
                }
                // Last resort: the phone's own browser, which is inside the VPN; its score can't come back here.
                Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    OutlineButton(
                        stringResource(R.string.ipchecking_browser),
                        {
                            runCatching {
                                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(IpChecking.HOME)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                            }
                        },
                        Modifier.fillMaxWidth(),
                        icon = Icons.Globe,
                        height = 32.dp,
                    )
                    Text(stringResource(R.string.ipchecking_browser_note), style = MaterialTheme.typography.bodySmall, color = Bridge.mutedForeground)
                    // Signs out of ipcheck.ing (and Google/GitHub in here): every cookie, storage and cache of this WebView.
                    OutlineButton(
                        stringResource(R.string.ipchecking_signout),
                        {
                            popup = null
                            runCatching {
                                CookieManager.getInstance().removeAllCookies { CookieManager.getInstance().flush() }
                                WebStorage.getInstance().deleteAllData()
                                web?.clearCache(true)
                                web?.clearHistory()
                                web?.clearFormData()
                            }
                            score = null
                            failures = emptyList()
                            if (!lost && !released) web?.loadUrl(IpChecking.HOME)
                        },
                        Modifier.fillMaxWidth(),
                        icon = Icons.Trash2,
                        height = 32.dp,
                    )
                }
            } else {
                Column(Modifier.fillMaxWidth().weight(1f).padding(12.dp)) {
                    OutlineButton(stringResource(R.string.close), onClose, Modifier.fillMaxWidth())
                }
            }
        }
    }
}
