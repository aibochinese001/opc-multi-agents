package com.ldjx.accountmanager

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Bitmap
import android.net.http.SslError
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Message
import android.os.SystemClock
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.webkit.ClientCertRequest
import android.webkit.HttpAuthHandler
import android.webkit.RenderProcessGoneDetail
import android.webkit.SafeBrowsingResponse
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import java.lang.ref.WeakReference

/**
 * Renderer-death guard for the main (management) Tauri WebView.
 *
 * The account page, its auth popup and parked pages each install a
 * WebViewClient that overrides onRenderProcessGone and recovers in
 * place. The main WebView is created by wry (RustWebViewClient,
 * wry 0.57.2), which does not override it: the platform default
 * returns false and the system kills the whole app process with an
 * "app has stopped" dialog. While the user sits on an account page
 * the main WebView is the lowest-priority renderer in the process,
 * so memory pressure reclaims it first -- that is the cross-version
 * whole-app crash dialog.
 *
 * Timing (verified against wry 0.57.2 / tauri 2.12.6 sources):
 * wry's CreateWebView handler sets RustWebViewClient, the chrome
 * client and the IPC bridge, sets the content view, and only then
 * runs on_webview_created, which reaches Plugin.load(webView). So
 * at load() time webView.webViewClient is already wry's client and
 * can be wrapped in a delegating client. Every callback except
 * onRenderProcessGone is forwarded verbatim -- wry's IPC bridge
 * holds a direct reference to the original client and reads its
 * currentUrl, which only updates if onPageStarted is forwarded.
 *
 * Recovery is Activity.recreate(): tao/wry keep the Rust window and
 * WebView attributes alive across a configuration-change destroy
 * (isChangingConfigurations) and re-create the WebView for the new
 * activity instance, which is exactly the flow recreate() drives.
 * The management page then reloads from Rust state; the account
 * activity on top of the task is a separate activity and is not
 * touched. A fuse (3 recreates per minute) stops a crash loop:
 * past it we still return true (no system kill), destroy the dead
 * WebView per the platform contract, log, and ask for a manual
 * restart instead of recreating forever.
 */
internal object MainRendererRecovery {
    private const val WINDOW_MS = 60_000L
    private const val MAX_RECREATES = 3

    private val lock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())

    /** elapsedRealtime of recent recreates, guarded by [lock]. */
    private val recreateAt = ArrayDeque<Long>()

    /** View whose renderer death was already handled, guarded by [lock]. */
    private var handledViewRef: WeakReference<WebView>? = null

    @Volatile
    private var recreating = false

    @Volatile
    private var recreatingActivityRef: WeakReference<Activity>? = null

    @Volatile
    private var mainResumed = false

    @Volatile
    private var pendingFusedNotice = false

    fun isRecreating(): Boolean = recreating

    /**
     * Wrap wry's client on the main WebView. Idempotent: wrapping
     * our own wrapper, or a second load() for the same WebView, is
     * a no-op. Below API 26 there is no onRenderProcessGone (and no
     * getWebViewClient), so there is nothing to guard.
     */
    @SuppressLint("NewApi")
    fun install(activity: Activity, webView: WebView) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        runCatching {
            val current = webView.webViewClient
            if (current is DelegatingMainWebViewClient) return
            webView.webViewClient = DelegatingMainWebViewClient(current, activity)
            // A fresh WebView means any recreate we started has
            // produced its replacement; the next death is a new
            // event, not a re-entry of the previous one.
            synchronized(lock) {
                if (handledViewRef?.get() !== webView) {
                    recreating = false
                    recreatingActivityRef = null
                }
            }
            CrashLog.append(
                activity, "main_renderer_guard_installed",
                "delegate=${current.javaClass.simpleName}",
            )
        }.onFailure { error ->
            CrashLog.append(
                activity, "main_renderer_guard_failed",
                "error=${error.javaClass.simpleName}",
            )
        }
    }

    /** Fallback install path if load() did not re-run after a recreate. */
    fun installFromDecor(activity: Activity) {
        val webView = findWebView(activity.window?.decorView) ?: return
        install(activity, webView)
    }

    private fun findWebView(view: View?): WebView? {
        if (view == null) return null
        if (view is WebView) return view
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                findWebView(view.getChildAt(i))?.let { return it }
            }
        }
        return null
    }

    fun onMainResumed(activity: Activity) {
        mainResumed = true
        if (recreatingActivityRef?.get() !== activity) {
            recreating = false
            recreatingActivityRef = null
        }
        if (pendingFusedNotice) {
            pendingFusedNotice = false
            showFusedNotice(activity)
        }
    }

    fun onMainPaused() {
        mainResumed = false
    }

    private fun showFusedNotice(activity: Activity) {
        runCatching {
            Toast.makeText(
                activity,
                AccountSessionLanguage.text(
                    "管理页多次异常，请重启应用",
                    "Main page failed repeatedly; please restart the app",
                ),
                Toast.LENGTH_LONG,
            ).show()
        }
    }

    /**
     * Handle main-renderer death. Always returns true so the system
     * does not kill the whole process; recovery (or the fused
     * terminal state) is posted to the main looper so this callback
     * returns before the activity is torn down.
     */
    fun onRenderProcessGone(
        activity: Activity,
        view: WebView,
        detail: RenderProcessGoneDetail,
    ): Boolean {
        CrashLog.renderProcessGone(activity, "main_activity", null, null, detail)
        var attempt = 0
        var fusedAttempts = 0
        synchronized(lock) {
            if (handledViewRef?.get() === view) {
                CrashLog.append(
                    activity, "main_renderer_gone_duplicate",
                    "resumed=$mainResumed",
                )
                return true
            }
            handledViewRef = WeakReference(view)
            if (recreating) {
                CrashLog.append(
                    activity, "main_renderer_recreate_blocked",
                    "reason=reentry resumed=$mainResumed",
                )
                return true
            }
            val now = SystemClock.elapsedRealtime()
            while (recreateAt.isNotEmpty() && now - recreateAt.first() > WINDOW_MS) {
                recreateAt.removeFirst()
            }
            if (recreateAt.size >= MAX_RECREATES) {
                fusedAttempts = recreateAt.size
            } else {
                recreateAt.addLast(now)
                attempt = recreateAt.size
                recreating = true
                recreatingActivityRef = WeakReference(activity)
            }
        }
        if (fusedAttempts > 0) {
            CrashLog.append(
                activity, "renderer_recovery_exhausted",
                "where=main_activity attempts=$fusedAttempts windowMs=$WINDOW_MS " +
                    "resumed=$mainResumed",
            )
            mainHandler.post {
                // Platform contract: a WebView whose renderer is
                // gone is unusable and must be destroyed. No
                // recreate is coming, so detach and destroy it
                // rather than leaving a dead surface that later
                // eval/touch paths could trip over.
                runCatching {
                    (view.parent as? ViewGroup)?.removeView(view)
                }
                runCatching { view.destroy() }
                if (mainResumed && !activity.isFinishing && !activity.isDestroyed) {
                    showFusedNotice(activity)
                } else {
                    pendingFusedNotice = true
                }
            }
            return true
        }
        CrashLog.append(
            activity, "renderer_recovery_scheduled",
            "where=main_activity attempt=$attempt resumed=$mainResumed",
        )
        mainHandler.post {
            if (activity.isFinishing || activity.isDestroyed) {
                recreating = false
                recreatingActivityRef = null
                CrashLog.append(
                    activity, "main_renderer_recreate_skipped",
                    "reason=finishing_or_destroyed attempt=$attempt",
                )
                return@post
            }
            runCatching { activity.recreate() }.onFailure { error ->
                recreating = false
                recreatingActivityRef = null
                CrashLog.append(
                    activity, "main_renderer_recreate_failed",
                    "attempt=$attempt error=${error.javaClass.simpleName}",
                )
                if (mainResumed) {
                    showFusedNotice(activity)
                } else {
                    pendingFusedNotice = true
                }
            }
        }
        return true
    }
}

/**
 * Forwards every WebViewClient callback to wry's original client
 * except onRenderProcessGone, which wry does not override (the
 * platform default would kill the process).
 */
private class DelegatingMainWebViewClient(
    private val delegate: WebViewClient,
    private val activity: Activity,
) : WebViewClient() {

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun shouldOverrideUrlLoading(view: WebView, url: String?): Boolean =
        delegate.shouldOverrideUrlLoading(view, url)

    override fun shouldOverrideUrlLoading(
        view: WebView,
        request: WebResourceRequest,
    ): Boolean = delegate.shouldOverrideUrlLoading(view, request)

    override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) =
        delegate.onPageStarted(view, url, favicon)

    override fun onPageFinished(view: WebView, url: String?) =
        delegate.onPageFinished(view, url)

    override fun onLoadResource(view: WebView, url: String?) =
        delegate.onLoadResource(view, url)

    override fun onPageCommitVisible(view: WebView, url: String) =
        delegate.onPageCommitVisible(view, url)

    override fun doUpdateVisitedHistory(view: WebView, url: String?, isReload: Boolean) =
        delegate.doUpdateVisitedHistory(view, url, isReload)

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onReceivedError(
        view: WebView,
        errorCode: Int,
        description: String?,
        failingUrl: String?,
    ) = delegate.onReceivedError(view, errorCode, description, failingUrl)

    override fun onReceivedError(
        view: WebView,
        request: WebResourceRequest,
        error: WebResourceError,
    ) = delegate.onReceivedError(view, request, error)

    override fun onReceivedHttpError(
        view: WebView,
        request: WebResourceRequest,
        errorResponse: WebResourceResponse,
    ) = delegate.onReceivedHttpError(view, request, errorResponse)

    override fun onFormResubmission(view: WebView, dontResend: Message?, resend: Message?) =
        delegate.onFormResubmission(view, dontResend, resend)

    override fun onReceivedHttpAuthRequest(
        view: WebView,
        handler: HttpAuthHandler?,
        host: String?,
        realm: String?,
    ) = delegate.onReceivedHttpAuthRequest(view, handler, host, realm)

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun shouldInterceptRequest(view: WebView, url: String?): WebResourceResponse? =
        delegate.shouldInterceptRequest(view, url)

    override fun shouldInterceptRequest(
        view: WebView,
        request: WebResourceRequest,
    ): WebResourceResponse? = delegate.shouldInterceptRequest(view, request)

    override fun onUnhandledKeyEvent(view: WebView, event: KeyEvent?) =
        delegate.onUnhandledKeyEvent(view, event)

    override fun shouldOverrideKeyEvent(view: WebView, event: KeyEvent?): Boolean =
        delegate.shouldOverrideKeyEvent(view, event)

    override fun onScaleChanged(view: WebView, oldScale: Float, newScale: Float) =
        delegate.onScaleChanged(view, oldScale, newScale)

    override fun onReceivedLoginRequest(
        view: WebView,
        realm: String?,
        account: String?,
        args: String?,
    ) = delegate.onReceivedLoginRequest(view, realm, account, args)

    override fun onReceivedSslError(
        view: WebView,
        handler: SslErrorHandler?,
        error: SslError?,
    ) = delegate.onReceivedSslError(view, handler, error)

    override fun onReceivedClientCertRequest(view: WebView, request: ClientCertRequest?) =
        delegate.onReceivedClientCertRequest(view, request)

    override fun onSafeBrowsingHit(
        view: WebView,
        request: WebResourceRequest,
        threatType: Int,
        callback: SafeBrowsingResponse?,
    ) = delegate.onSafeBrowsingHit(view, request, threatType, callback)

    @Suppress("DEPRECATION", "OVERRIDE_DEPRECATION")
    override fun onTooManyRedirects(view: WebView, cancelMsg: Message?, continueMsg: Message?) =
        delegate.onTooManyRedirects(view, cancelMsg, continueMsg)

    override fun onRenderProcessGone(
        view: WebView,
        detail: RenderProcessGoneDetail,
    ): Boolean = MainRendererRecovery.onRenderProcessGone(activity, view, detail)
}
