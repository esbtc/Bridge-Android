package io.github.m4hdisa.bridge.ui

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.webkit.CookieManager
import android.webkit.HttpAuthHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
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
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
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
 * its password is given when sing-box asks for it (407). The proxy has no direct fallback: when the tunnel is down
 * the page doesn't load at all. WebRTC, which ignores the proxy, is taken away before the page's scripts run. The
 * override is for every WebView in the app, so it is cleared when the screen closes.
 *
 * Cookies and the page's storage are kept, so the user signs in to ipcheck.ing once. Nothing is fetched from
 * ipcheck.ing unless the user opens this screen: each check is on their own free quota there.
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
    var web by remember { mutableStateOf<WebView?>(null) }
    var lost by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var progress by remember { mutableIntStateOf(0) }
    var googleHint by remember { mutableStateOf(false) }
    var score by remember { mutableStateOf<Int?>(null) }
    var seesExit by remember { mutableStateOf(false) }
    // A new page load: its score is reported again, once.
    var loads by remember { mutableIntStateOf(0) }
    var released by remember { mutableStateOf(false) }
    val proxied = session != null && supported

    DisposableEffect(proxied) {
        onDispose {
            released = true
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
                web?.stopLoading()
                web?.loadUrl("about:blank")
                break
            }
        }
    }

    // Reads the score off the page while it is open; this only reads the page's text, it asks ipcheck.ing nothing.
    LaunchedEffect(web, loads) {
        val view = web ?: return@LaunchedEffect
        var reported: Int? = null
        while (!lost && !released) {
            delay(2_500)
            if (lost || released) break
            view.evaluateJavascript(IpChecking.READ_TEXT_JS) { result ->
                val text = IpChecking.decodeJsString(result)
                if (text.isEmpty()) return@evaluateJavascript
                val sees = exitIp != null && IpChecking.shows(text, exitIp)
                seesExit = sees
                val found = IpChecking.parseScore(text, exitIp) ?: return@evaluateJavascript
                score = found
                // Kept for the exit's address when the page shows that address (or shows none at all).
                val forIp = exitIp?.takeIf { sees || IpChecking.addresses(text).isEmpty() } ?: return@evaluateJavascript
                if (found != reported) {
                    reported = found
                    onScore(forIp, found)
                }
            }
        }
    }

    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(Modifier.fillMaxSize().background(Bridge.card).systemBarsPadding().imePadding()) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                IconAction(Icons.ArrowLeft, stringResource(R.string.back), {
                    val view = web
                    if (view != null && view.canGoBack()) view.goBack() else onClose()
                })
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
                if (seesExit && exitIp != null) Text(stringResource(R.string.ipchecking_sees, "⁦$exitIp⁩"), style = MaterialTheme.typography.bodySmall, color = Bridge.success)
                score?.let { Text(stringResource(R.string.ipchecking_read, it), style = MaterialTheme.typography.labelLarge, color = Bridge.foreground) }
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
                AndroidView(
                    factory = { ctx ->
                        WebView(ctx).apply {
                            layoutParams = android.view.ViewGroup.LayoutParams(android.view.ViewGroup.LayoutParams.MATCH_PARENT, android.view.ViewGroup.LayoutParams.MATCH_PARENT)
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.databaseEnabled = true
                            settings.allowFileAccess = false
                            settings.allowContentAccess = false
                            settings.loadWithOverviewMode = true
                            settings.useWideViewPort = true
                            val cookies = CookieManager.getInstance()
                            cookies.setAcceptCookie(true)
                            // Sign-in and the site's check (Cloudflare) may set cookies from other sites.
                            cookies.setAcceptThirdPartyCookies(this, true)
                            // Before any page: WebRTC would leave outside the tunnel.
                            WebViewCompat.addDocumentStartJavaScript(this, IpChecking.NO_WEBRTC_JS, setOf("*"))
                            webChromeClient = object : WebChromeClient() {
                                override fun onProgressChanged(view: WebView, newProgress: Int) {
                                    progress = newProgress
                                }
                            }
                            var proxyAsks = 0
                            webViewClient = object : WebViewClient() {
                                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                                    val url = request.url
                                    if (IpChecking.isGoogleSignIn(url.toString())) googleHint = true
                                    // Only web pages, in here: other links (apps, mail) would leave the tunnel.
                                    return url.scheme != "https" && url.scheme != "http"
                                }

                                override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) {
                                    if (IpChecking.isGoogleSignIn(url)) googleHint = true
                                    error = null
                                }

                                override fun onPageFinished(view: WebView, url: String?) {
                                    runCatching { CookieManager.getInstance().flush() }
                                    if (url != null && url != "about:blank") loads++
                                }

                                override fun onReceivedHttpAuthRequest(view: WebView, handler: HttpAuthHandler, host: String?, realm: String?) {
                                    // sing-box's local port asks for its password (407): only that port gets it, and only a few times.
                                    if (IpChecking.isOwnProxy(host, realm) && proxyAsks++ < 3) {
                                        handler.proceed(session.proxy.user, session.proxy.secret)
                                    } else {
                                        handler.cancel()
                                        if (IpChecking.isOwnProxy(host, realm)) error = "proxy sign-in refused"
                                    }
                                }

                                override fun onReceivedError(view: WebView, request: WebResourceRequest, err: WebResourceError) {
                                    if (request.isForMainFrame) error = err.description?.toString()?.take(120) ?: "error ${err.errorCode}"
                                }
                            }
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
                    modifier = Modifier.fillMaxWidth().weight(1f),
                )
            } else {
                Column(Modifier.fillMaxWidth().weight(1f).padding(12.dp)) {
                    OutlineButton(stringResource(R.string.close), onClose, Modifier.fillMaxWidth())
                }
            }
        }
    }
}
