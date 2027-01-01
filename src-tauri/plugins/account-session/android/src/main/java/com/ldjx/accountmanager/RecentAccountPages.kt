package com.ldjx.accountmanager

import android.app.ActivityManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.MutableContextWrapper
import android.content.res.Configuration
import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewCompat

/**
 * Persist the account profile's cookies to disk so a fresh login survives
 * the process being killed. Flushes the WebView's own MULTI_PROFILE
 * CookieManager; falls back to the global CookieManager when the profile
 * cannot be resolved. Never throws into the calling lifecycle path.
 */
internal fun flushWebViewProfileCookies(view: WebView?) {
    val flushed = view?.let {
        runCatching { WebViewCompat.getProfile(it).cookieManager.flush() }.isSuccess
    } ?: false
    if (!flushed) {
        runCatching { CookieManager.getInstance().flush() }
    }
}

internal object RecentAccountPages : ComponentCallbacks2 {
    // One parked page, not two: parked renderers are the memory
    // headroom the visible page needs, and their reclaim is the
    // head trigger for sessions bouncing to the account list.
    private const val MAX_ACCOUNT_PAGES = 1
    private const val IDLE_TIMEOUT_MS = 120_000L
    private data class Entry(val view: WebView, val expiresAt: Long)

    private val pages = linkedMapOf<Pair<String, String>, Entry>()
    private val handler = Handler(Looper.getMainLooper())
    private val expire = Runnable { trim(MAX_ACCOUNT_PAGES) }
    private var memoryManager: ActivityManager? = null

    private val parkedClient = object : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) =
            request.isForMainFrame

        override fun onPageStarted(view: WebView, url: String?, favicon: Bitmap?) = discardView(view)

        override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
            val key = pages.entries.firstOrNull { it.value.view === view }?.key
            CrashLog.renderProcessGone(view.context, "parked", key?.first, key?.second, detail)
            discardView(view)
            return true
        }
    }

    private fun memoryInfo(context: Context): ActivityManager.MemoryInfo? {
        val app = context.applicationContext
        val manager = memoryManager ?: app.getSystemService(ActivityManager::class.java)?.also {
            memoryManager = it
            app.registerComponentCallbacks(this)
        } ?: return null
        if (manager.isLowRamDevice) return null
        return ActivityManager.MemoryInfo().also(manager::getMemoryInfo)
    }

    private fun canRetain(context: Context): Boolean {
        val info = memoryInfo(context) ?: return false
        // lowMemory alone fires too late: by then opening a new
        // account page (renderer + page load) is already the peak
        // that gets the process killed. Treat available memory near
        // the low-memory threshold as tight and drop parked pages.
        val tightBytes = maxOf(info.threshold * 3 / 2, 256L * 1024 * 1024)
        return !info.lowMemory && info.availMem > tightBytes
    }

    private fun isReusable(view: WebView, spec: AndroidAccountSessionSpec): Boolean {
        val uri = view.url?.let(Uri::parse) ?: return false
        val entryUri = Uri.parse(spec.entryUrl)
        val entryHost = entryUri.host ?: return false
        // Gemini slot guard: a parked page on /u/N must never bypass a
        // fresh entry for a different bound slot (sync may have moved
        // the account while the page was parked).
        if (entryHost.equals("gemini.google.com", ignoreCase = true)) {
            fun slotOf(u: Uri): Int =
                Regex("^/u/(\\d+)(?:/|$)").find(u.path ?: "")?.groupValues?.get(1)?.toIntOrNull() ?: 0
            if (slotOf(uri) != slotOf(entryUri)) return false
        }
        return AccountSessionCoordinator.hostMatchesAllowed(uri, listOf(entryHost)) &&
            AccountSessionCoordinator.hostMatchesAllowed(uri, spec.allowedHosts) &&
            runCatching { WebViewCompat.getProfile(view).name == spec.uuid }.getOrDefault(false)
    }

    fun take(context: Context, spec: AndroidAccountSessionSpec): WebView? {
        if (!canRetain(context)) {
            trim(0)
            return null
        }
        trim(MAX_ACCOUNT_PAGES)
        val view = pages.remove(spec.providerId to spec.uuid)?.view
        trim(MAX_ACCOUNT_PAGES - 1)
        if (view == null || spec.isColdStart || !isReusable(view, spec)) {
            if (view != null) {
                flushWebViewProfileCookies(view)
                view.destroy()
            }
            // Fresh page about to load: if memory is merely
            // moderate, parked pages are the first thing to give
            // back so the opening peak has headroom.
            val avail = memoryInfo(context)?.availMem ?: 0L
            if (avail < 512L * 1024 * 1024) trim(0)
            return null
        }
        return view
    }

    fun park(view: WebView, spec: AndroidAccountSessionSpec) {
        if (!canRetain(view.context)) {
            trim(0)
            flushWebViewProfileCookies(view)
            view.destroy()
            return
        }
        if (!isReusable(view, spec)) {
            flushWebViewProfileCookies(view)
            view.destroy()
            return
        }
        flushWebViewProfileCookies(view)
        view.webViewClient = parkedClient
        view.onPause()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            view.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_WAIVED, true)
        }
        val context = view.context as MutableContextWrapper
        context.baseContext = context.applicationContext
        val key = spec.providerId to spec.uuid
        pages.remove(key)?.view?.let {
            flushWebViewProfileCookies(it)
            it.destroy()
        }
        pages[key] = Entry(view, SystemClock.elapsedRealtime() + IDLE_TIMEOUT_MS)
        trim(MAX_ACCOUNT_PAGES)
    }

    fun discardProfile(uuid: String) {
        pages.keys.filter { it.second == uuid }.forEach {
            pages.remove(it)?.view?.let { view ->
                flushWebViewProfileCookies(view)
                view.destroy()
            }
        }
    }

    fun discardAll() = trim(0)

    private fun discardView(view: WebView) {
        val key = pages.entries.firstOrNull { it.value.view === view }?.key ?: return
        pages.remove(key)
        flushWebViewProfileCookies(view)
        view.destroy()
    }

    private fun trim(limit: Int) {
        handler.removeCallbacks(expire)
        while (pages.isNotEmpty()) {
            val first = pages.entries.first()
            val remaining = first.value.expiresAt - SystemClock.elapsedRealtime()
            if (pages.size <= limit && remaining > 0) {
                handler.postDelayed(expire, remaining)
                return
            }
            pages.remove(first.key)
            flushWebViewProfileCookies(first.value.view)
            first.value.view.destroy()
        }
    }

    override fun onTrimMemory(level: Int) {
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW) trim(0)
    }

    override fun onLowMemory() = trim(0)
    override fun onConfigurationChanged(newConfig: Configuration) = trim(0)
}
