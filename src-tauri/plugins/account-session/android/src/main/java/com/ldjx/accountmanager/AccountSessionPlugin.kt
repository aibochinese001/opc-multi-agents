package com.ldjx.accountmanager

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.webkit.WebView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.webkit.ProfileStore
import androidx.webkit.WebViewFeature
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.lang.ref.WeakReference
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

internal object AccountSessionLanguage {
    private const val PREFS_NAME = "maam_ui_prefs"
    private const val PREF_ENGLISH_KEY = "ui_english"

    @Volatile
    var english = Locale.getDefault().language != "zh"

    fun init(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        english = if (prefs.contains(PREF_ENGLISH_KEY)) {
            prefs.getBoolean(PREF_ENGLISH_KEY, english)
        } else {
            Locale.getDefault().language != "zh"
        }
    }

    fun setEnglish(context: Context, value: Boolean) {
        english = value
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_ENGLISH_KEY, value)
            .apply()
    }

    fun text(chinese: String, english: String): String = if (this.english) english else chinese

    fun localizeTitle(raw: String): String {
        if (!this.english) return raw
        return raw
            .replace("小豆 · 豆包", "Xiaodou · Doubao")
            .replace("小豆", "Xiaodou")
            .replace("已登录账号", "Signed-in account")
    }
}

@InvokeArg
class UiLanguageArgs {
    var english: Boolean = false
}

@InvokeArg
class SubscribeEventsArgs {
    lateinit var channel: Channel
}

@InvokeArg
class OpenSessionArgs {
    var providerId: String = ""
    var providerName: String = ""
    var uuid: String = ""
    var alias: String = ""
    var autoAlias: Boolean = false
    var entryUrl: String = ""
    var allowedHosts: Array<String> = emptyArray()
    var proxyUrl: String? = null
    var timezone: String? = null
    var timezoneInitScript: String? = null
    var switchSeq: Long = 0L
    var viewInstanceId: Long = 0L
    var isColdStart: Boolean = false
    var desktopBridgeScript: String? = null
}

@InvokeArg
class EvalJsArgs {
    var switchSeq: Long = 0L
    var script: String = ""
}

@InvokeArg
class UpdateTitleArgs {
    var switchSeq: Long = 0L
    var title: String = ""
}

@InvokeArg
class CloseSessionArgs {
    var switchSeq: Long = 0L
}

@InvokeArg
class SaveDownloadArgs {
    var source: String = ""
    var filename: String = ""
    var mimeType: String = ""
}

@InvokeArg
class DeleteProfileArgs {
    var uuid: String = ""
}

@InvokeArg
class CopyProfileCookieArgs {
    var uuid: String = ""
    var url: String = ""
    var text: String? = null
}

@InvokeArg
class MobileCookieSpecArg {
    var name: String = ""
    var value: String = ""
    var domain: String = ""
    var path: String = "/"
    var secure: Boolean = true
    var httpOnly: Boolean = false
    var sameSite: String? = null
    var maxAgeSecs: Long? = null
}

@InvokeArg
class ImportProfileCookiesArgs {
    var uuid: String = ""
    var url: String = ""
    var cookies: Array<String> = emptyArray()
    var cookieSpecs: Array<MobileCookieSpecArg> = emptyArray()
    var clearHosts: Array<String> = emptyArray()
}

@InvokeArg
class ExportProfileCookiesArgs {
    var uuid: String = ""
    var allowedHosts: Array<String> = emptyArray()
    var urls: Array<String> = emptyArray()
}

@InvokeArg
class OpenExternalUrlArgs {
    var url: String = ""
}

@InvokeArg
class FetchTextArgs {
    var url: String = ""
    var userAgent: String = ""
    var accept: String? = null
}

@InvokeArg
class HttpRequestArgs {
    var method: String = "GET"
    var url: String = ""
    var headers: Map<String, String>? = null
    var body: String? = null
    // Large bodies arrive chunked (<8 MiB each) because Jackson's
    // default single-string limit (20M chars) rejects a whole
    // >20 MB snapshot body inside parseArgs. Concatenated below.
    var bodyChunks: Array<String>? = null
}

@InvokeArg
class KeepaliveServiceArgs {
    var enabled: Boolean = true
}

@InvokeArg
class DownloadApkArgs {
    var url: String = ""
    var sha256: String? = null
    var filename: String = ""
    var userAgent: String = ""
}

@InvokeArg
class AppLockStateArgs {
    var enabled: Boolean = false
    var locked: Boolean = false
}

@InvokeArg
class PickComposerMediaArgs {
    var source: String = ""
    var maxCount: Int = 6
}

@TauriPlugin
class AccountSessionPlugin(@Volatile private var activity: Activity) : Plugin(activity) {
    init {
        AccountSessionLanguage.init(activity)
        // Cold start with the lock enabled: FLAG_SECURE must hold on
        // the main activity before any content can be captured.
        AppLockGate.applySecureFlag(activity)
    }

    @Volatile
    private var lastDownloadedUrl: String? = null

    @Volatile
    private var lastDownloadedPath: String? = null

    @Volatile
    private var lastBackPressMs: Long = 0L

    @Volatile
    private var backCallback: OnBackPressedCallback? = null

    @Volatile
    private var backCallbackWebViewRef: WeakReference<WebView>? = null

    private val localNetPermSeq = AtomicInteger(0)

    override fun load(webView: WebView) {
        // The plugin instance outlives the main activity: after an
        // activity recreate (renderer-death recovery or a config
        // change) load() runs again for the new WebView, whose
        // context is the new activity. Rebind so plugin commands,
        // AppLockGate registration and the back callback target the
        // live activity instead of the destroyed one.
        (webView.context as? Activity)?.let { host ->
            if (host !== activity) {
                activity = host
                CrashLog.append(host, "main_activity_rebound", "via=load")
            }
        }
        // Crash forensics at app startup: previous-process exit
        // reason (API 30+) plus the uncaught-exception handler.
        CrashLog.installUncaughtHandler(activity)
        CrashLog.logHistoricalExitReasons(activity)
        AppLockGate.register(activity)
        // Guard the management WebView against renderer death
        // killing the whole process (see MainRendererRecovery).
        MainRendererRecovery.install(activity, webView)
        val compActivity = activity as? ComponentActivity ?: return
        activity.runOnUiThread {
            if (backCallbackWebViewRef?.get() === webView && backCallback != null) {
                return@runOnUiThread
            }
            backCallback?.remove()
            val callback = object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    webView.evaluateJavascript(
                        "(function(){ try { return typeof window.__maamHandleAndroidBack === 'function' ? Boolean(window.__maamHandleAndroidBack()) : false; } catch (_) { return false; } })()"
                    ) { result ->
                        if (result != "true") {
                            val now = SystemClock.elapsedRealtime()
                            if (lastBackPressMs > 0L && now - lastBackPressMs <= 2000L) {
                                lastBackPressMs = 0L
                                activity.moveTaskToBack(true)
                            } else {
                                lastBackPressMs = now
                                Toast.makeText(
                                    activity,
                                    AccountSessionLanguage.text("再按一次返回退出应用", "Press back again to exit"),
                                    Toast.LENGTH_SHORT
                                ).show()
                            }
                        }
                    }
                }
            }
            backCallback = callback
            backCallbackWebViewRef = WeakReference(webView)
            compActivity.onBackPressedDispatcher.addCallback(compActivity, callback)
        }
    }

    override fun onResume(activity: AppCompatActivity) {
        super.onResume(activity)
        // PluginManager passes the live main activity; after a
        // recreate this is the new instance even if load() has not
        // re-run yet. Rebind and re-apply the app-lock secure flag
        // to the new window, and make sure the renderer guard is
        // installed on its WebView as a fallback.
        if (activity !== this.activity) {
            this.activity = activity
            CrashLog.append(activity, "main_activity_rebound", "via=on_resume")
            AppLockGate.register(activity)
            MainRendererRecovery.installFromDecor(activity)
        }
        MainRendererRecovery.onMainResumed(activity)
    }

    override fun onPause(activity: AppCompatActivity) {
        super.onPause(activity)
        if (activity === this.activity) {
            MainRendererRecovery.onMainPaused()
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        super.onDestroy(activity)
        // PluginManager only calls load() for a new WebView when
        // the plugin is not marked loaded, and the plugin instance
        // survives an activity recreate. Without clearing the flag
        // here, the recreated management WebView would get no
        // renderer guard, no back callback and no AppLockGate
        // registration. A finishing destroy keeps the flag: the
        // process is going away with the activity.
        if (activity.isChangingConfigurations || MainRendererRecovery.isRecreating()) {
            handle?.loaded = false
            CrashLog.append(
                activity, "main_activity_recreating",
                "changingConfigurations=${activity.isChangingConfigurations}",
            )
        }
        if (activity === this.activity) {
            MainRendererRecovery.onMainPaused()
        }
    }

    @Command
    fun setAppLockState(invoke: Invoke) {
        val args = invoke.parseArgs(AppLockStateArgs::class.java)
        AppLockGate.setState(activity, args.enabled, args.locked)
        invoke.resolve(JSObject())
    }

    @Command
    fun setUiLanguage(invoke: Invoke) {
        AccountSessionLanguage.setEnglish(activity, invoke.parseArgs(UiLanguageArgs::class.java).english)
        invoke.resolve(JSObject())
    }

    @Command
    fun subscribeEvents(invoke: Invoke) {
        val args = invoke.parseArgs(SubscribeEventsArgs::class.java)
        AccountSessionCoordinator.setEventChannel(activity.applicationContext, args.channel)
        invoke.resolve(JSObject())
    }

    @Command
    fun checkCapabilities(invoke: Invoke) {
        activity.runOnUiThread {
            try {
                val supported = WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)
                val profiles = JSArray()
                if (supported) {
                    for (name in ProfileStore.getInstance().allProfileNames) {
                        profiles.put(name)
                    }
                }
                val ret = JSObject().apply {
                    put("multiProfileSupported", supported)
                    put("profileNames", profiles)
                }
                invoke.resolve(ret)
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("检测 Android WebView 能力异常", "Failed to check Android WebView capabilities"))
            }
        }
    }

    @Command
    fun openAccountSession(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(OpenSessionArgs::class.java)
            activity.runOnUiThread {
                try {
                    if (AppLockGate.isLocked(activity)) {
                        invoke.reject(AccountSessionLanguage.text("应用已锁定，请先解锁", "App is locked; unlock first"))
                        return@runOnUiThread
                    }
                    if (!WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                        invoke.reject(AccountSessionLanguage.text("系统 WebView 不支持 MULTI_PROFILE", "System WebView does not support MULTI_PROFILE"))
                        return@runOnUiThread
                    }
                    if (args.isColdStart) {
                        val allNames = ProfileStore.getInstance().allProfileNames
                        if (!allNames.contains(args.uuid)) {
                            invoke.reject(AccountSessionLanguage.text("已提交账号的 Profile 不存在", "Account profile does not exist"))
                            return@runOnUiThread
                        }
                    }

                    val spec = AndroidAccountSessionSpec(
                        providerId = args.providerId,
                        providerName = args.providerName,
                        uuid = args.uuid,
                        alias = args.alias,
                        autoAlias = args.autoAlias,
                        entryUrl = args.entryUrl,
                        allowedHosts = args.allowedHosts.toList(),
                        timezone = args.timezone,
                        timezoneInitScript = args.timezoneInitScript,
                        proxyUrl = args.proxyUrl,
                        switchSeq = args.switchSeq,
                        viewInstanceId = args.viewInstanceId,
                        isColdStart = args.isColdStart,
                        desktopBridgeScript = args.desktopBridgeScript,
                    )

                    val existing = AccountSessionCoordinator.beginSession(spec)
                    if (!AccountSessionCoordinator.isCurrent(spec.switchSeq, spec.viewInstanceId)) {
                        invoke.reject(AccountSessionLanguage.text("切换请求已过期", "Switch request expired"))
                        return@runOnUiThread
                    }
                    if (existing != null && !existing.isFinishing && !existing.isDestroyed) {
                        existing.bindSessionSpec(spec)
                    } else {
                        val intent = Intent(activity, AccountWebActivity::class.java).apply {
                            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                        }
                        activity.startActivity(intent)
                    }
                    invoke.resolve(JSObject())
                } catch (t: Throwable) {
                    val detail = t.message ?: t.javaClass.simpleName
                    invoke.reject(AccountSessionLanguage.text("打开账号会话失败: $detail", "Failed to open account session: $detail"))
                }
            }
        } catch (t: Throwable) {
            val detail = t.message ?: t.javaClass.simpleName
            invoke.reject(AccountSessionLanguage.text("打开账号会话失败: $detail", "Failed to open account session: $detail"))
        }
    }

    @Command
    fun updateAccountTitle(invoke: Invoke) {
        val args = invoke.parseArgs(UpdateTitleArgs::class.java)
        activity.runOnUiThread {
            AccountSessionCoordinator.markCommittedAndReveal(args.switchSeq, args.title)
            invoke.resolve(JSObject())
        }
    }

    @Command
    fun evalActiveWebviewJs(invoke: Invoke) {
        val args = invoke.parseArgs(EvalJsArgs::class.java)
        activity.runOnUiThread {
            AccountSessionCoordinator.currentActivityIfMatching(args.switchSeq)
                ?.evaluateMainWebViewJs(args.script)
            invoke.resolve(JSObject())
        }
    }

    @Command
    fun closeActiveSession(invoke: Invoke) {
        val args = invoke.parseArgs(CloseSessionArgs::class.java)
        activity.runOnUiThread {
            val previous = AccountSessionCoordinator.currentActiveSpec()
            val act = AccountSessionCoordinator.invalidateAndClose(args.switchSeq)
            act?.closeAndFinishFromManager(keepPage = previous != null && args.switchSeq > previous.switchSeq)
            invoke.resolve(JSObject())
        }
    }

    @Command
    fun deleteProfile(invoke: Invoke) {
        val args = invoke.parseArgs(DeleteProfileArgs::class.java)
        activity.runOnUiThread {
            try {
                if (!WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                    invoke.resolve(JSObject())
                    return@runOnUiThread
                }
                if (AccountSessionCoordinator.isUuidActive(args.uuid)) {
                    invoke.reject(AccountSessionLanguage.text("目标 Profile 视图尚未销毁", "Target profile view is still active"))
                    return@runOnUiThread
                }
                RecentAccountPages.discardProfile(args.uuid)
                val store = ProfileStore.getInstance()
                if (store.allProfileNames.contains(args.uuid)) {
                    val deleted = store.deleteProfile(args.uuid)
                    if (!deleted) {
                        invoke.reject(AccountSessionLanguage.text("系统 Profile 正在被占用，待下次启动重试", "System profile is busy; retry after restart"))
                        return@runOnUiThread
                    }
                }
                invoke.resolve(JSObject())
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("删除 Android Profile 失败", "Failed to delete Android profile"))
            }
        }
    }

    @Command
    fun copyProfileCookie(invoke: Invoke) {
        val args = invoke.parseArgs(CopyProfileCookieArgs::class.java)
        activity.runOnUiThread {
            try {
                val cookies = if (!args.text.isNullOrEmpty()) {
                    args.text!!
                } else {
                    if (!WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                        invoke.reject(AccountSessionLanguage.text("系统 WebView 不支持 MULTI_PROFILE", "System WebView does not support MULTI_PROFILE"))
                        return@runOnUiThread
                    }
                    ProfileStore.getInstance().getProfile(args.uuid)
                        ?.cookieManager?.getCookie(args.url)
                }
                if (cookies.isNullOrEmpty()) {
                    invoke.reject(AccountSessionLanguage.text("该账号暂无可复制的 Cookie，请先登录", "No cookies to copy yet. Please sign in first."))
                    return@runOnUiThread
                }
                val clipboard = activity.getSystemService(ClipboardManager::class.java)
                if (clipboard == null) {
                    invoke.reject(AccountSessionLanguage.text("无法写入系统剪贴板，请重试", "Failed to write to clipboard. Please retry."))
                    return@runOnUiThread
                }
                val clip = ClipData.newPlainText("Cookie", cookies)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                }
                clipboard.setPrimaryClip(clip)
                invoke.resolve(JSObject())
            } catch (error: Exception) {
                invoke.reject(AccountSessionLanguage.text("复制 Cookie 失败，请稍后重试", "Failed to copy cookies. Please retry later."))
            }
        }
    }

    @Command
    fun importProfileCookies(invoke: Invoke) {
        val args = invoke.parseArgs(ImportProfileCookiesArgs::class.java)
        activity.runOnUiThread {
            try {
                if (!WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                    invoke.reject(AccountSessionLanguage.text("系统 WebView 不支持 MULTI_PROFILE", "System WebView does not support MULTI_PROFILE"))
                    return@runOnUiThread
                }
                val cookieManager = ProfileStore.getInstance().getOrCreateProfile(args.uuid).cookieManager
                cookieManager.setAcceptCookie(true)
                val pairs = ArrayList<Pair<String, String>>()
                if (args.cookieSpecs.isNotEmpty()) {
                    for (spec in args.cookieSpecs) {
                        val name = spec.name.trim()
                        if (name.isEmpty()) continue
                        val rawDom = spec.domain.trim().lowercase()
                        val bareHost = rawDom.trimStart('.')
                        val targetUrl = if (bareHost.isNotEmpty() && !bareHost.contains('/') && !bareHost.contains(' ')) {
                            "https://$bareHost/"
                        } else {
                            args.url
                        }
                        val path = spec.path.ifBlank { "/" }
                        // Unknown expiry (Android export cannot read real attributes):
                        // retain locally for 90 days instead of 7 so synced login
                        // state does not die within a week. Max-Age<=0 is a server
                        // deletion directive and must pass through as expired.
                        val maxAge = (spec.maxAgeSecs ?: 7776000L).coerceIn(0L, 365L * 86400L)
                        val sb = StringBuilder()
                        sb.append(name).append('=').append(spec.value)
                        if (!name.startsWith("__Host-") && rawDom.startsWith(".")) {
                            sb.append("; Domain=").append(rawDom)
                        }
                        sb.append("; Path=").append(path)
                        sb.append("; Max-Age=").append(maxAge)
                        if (spec.secure) sb.append("; Secure")
                        if (spec.httpOnly) sb.append("; HttpOnly")
                        when (spec.sameSite?.trim()?.lowercase()) {
                            "lax" -> sb.append("; SameSite=Lax")
                            "strict" -> sb.append("; SameSite=Strict")
                            "none", "no_restriction" -> sb.append("; SameSite=None")
                        }
                        pairs.add(Pair(targetUrl, sb.toString()))
                    }
                } else {
                    for (header in args.cookies) {
                        if (header.isNotBlank()) {
                            val targetUrl = resolveCookieTargetUrl(header, args.url)
                            pairs.add(Pair(targetUrl, header))
                        }
                    }
                }
                if (pairs.isEmpty()) {
                    invoke.reject(AccountSessionLanguage.text("未生成可写入 Android 容器的 Cookie，请检查格式", "No valid cookies found for Android profile. Check format."))
                    return@runOnUiThread
                }
                RecentAccountPages.discardProfile(args.uuid)
                val clearOps = ArrayList<Pair<String, String>>()
                // Gemini import (clearHosts carries both
                // gemini.google.com and google.com): the new
                // import must overwrite same-name old copies in
                // every scope, including copies not visible at a
                // clear-host URL (other paths/scopes). Expire
                // every imported name at every clear host, host
                // and domain variants, before writing the new set.
                val requestedClearHosts = args.clearHosts.map { it.trim().trimStart('.').lowercase() }.toSet()
                val isGeminiImport = requestedClearHosts.contains("gemini.google.com") &&
                    requestedClearHosts.contains("google.com")
                val clearHostSet = requestedClearHosts +
                    listOf("google.com", "gemini.google.com", "accounts.google.com", "www.google.com")
                if (isGeminiImport) {
                    // Clear ALL Gemini auth names, not just imported
                    // ones: a new export missing OSID/LSID must not
                    // leave the previous login's copy behind.
                    val geminiAuthNames = setOf(
                        "__Secure-1PSID", "__Secure-1PSIDTS", "__Secure-1PSIDCC",
                        "__Secure-3PSID", "__Secure-3PSIDTS", "__Secure-3PSIDCC",
                        "__Secure-1PAPISID", "__Secure-3PAPISID", "__Secure-ENID",
                        "SID", "HSID", "SSID", "APISID", "SAPISID", "SIDCC",
                        "NID", "AEC", "OTZ", "LSID", "OSID", "__Secure-OSID",
                        "__Host-GAPS", "__Host-1PLSID", "__Host-3PLSID",
                        "CONSENT", "SOCS",
                    )
                    val importedNames = args.cookieSpecs.map { it.name.trim() }.filter { it.isNotEmpty() }.toSet() + geminiAuthNames
                    val importedPaths = args.cookieSpecs.map { it.path.ifBlank { "/" } }.toSet() + setOf("/", "/app", "/accounts")
                    for (host in clearHostSet) {
                        if (host.isEmpty() || host.contains('/') || host.contains(' ')) continue
                        val hostUrl = "https://$host/"
                        for (cname in importedNames) {
                            val secureAttr = if (cname.startsWith("__Secure-") || cname.startsWith("__Host-")) "; Secure" else ""
                            // __Host- cookies are host-only with
                            // Path=/ by definition; expire only
                            // that exact scope.
                            val paths = if (cname.startsWith("__Host-")) setOf("/") else importedPaths
                            for (cpath in paths) {
                                clearOps.add(Pair(hostUrl, "$cname=; Path=$cpath; Max-Age=0$secureAttr"))
                                if (!cname.startsWith("__Host-")) {
                                    clearOps.add(Pair(hostUrl, "$cname=; Domain=.$host; Path=$cpath; Max-Age=0$secureAttr"))
                                }
                            }
                        }
                    }
                }
                for (rawHost in args.clearHosts) {
                    val host = rawHost.trim().trimStart('.').lowercase()
                    if (host.isEmpty() || host.contains('/') || host.contains(' ')) continue
                    val hostUrl = "https://$host/"
                    val existing = cookieManager.getCookie(hostUrl)
                    if (!existing.isNullOrBlank()) {
                        for (part in existing.split(';')) {
                            val eq = part.indexOf('=')
                            if (eq <= 0) continue
                            val cname = part.substring(0, eq).trim()
                            if (cname.isEmpty()) continue
                            clearOps.add(Pair(hostUrl, "$cname=; Path=/; Max-Age=0"))
                            if (!cname.startsWith("__Host-")) {
                                clearOps.add(Pair(hostUrl, "$cname=; Domain=.$host; Path=/; Max-Age=0"))
                            }
                        }
                    }
                }
                val writeNewPairs = {
                    val remaining = AtomicInteger(pairs.size)
                    for ((targetUrl, header) in pairs) {
                        cookieManager.setCookie(targetUrl, header) {
                            if (remaining.decrementAndGet() == 0) {
                                cookieManager.flush()
                                invoke.resolve(JSObject())
                            }
                        }
                    }
                }
                if (clearOps.isEmpty()) {
                    writeNewPairs()
                } else {
                    val clearRemaining = AtomicInteger(clearOps.size)
                    for ((clearUrl, clearHeader) in clearOps) {
                        cookieManager.setCookie(clearUrl, clearHeader) {
                            if (clearRemaining.decrementAndGet() == 0) {
                                writeNewPairs()
                            }
                        }
                    }
                }
            } catch (error: Exception) {
                invoke.reject(AccountSessionLanguage.text("导入 Cookie 失败，请检查格式后重试", "Failed to import cookies. Check format and retry."))
            }
        }
    }

    private fun resolveCookieTargetUrl(header: String, fallbackUrl: String): String {
        val parts = header.split(';')
        for (i in 1 until parts.size) {
            val kv = parts[i].trim()
            if (kv.startsWith("domain=", ignoreCase = true)) {
                val rawDomain = kv.substring(7).trim().trim('.', ' ', '"')
                if (rawDomain.isNotEmpty() && !rawDomain.contains('/') && !rawDomain.contains(' ')) {
                    return "https://$rawDomain/"
                }
            }
        }
        return fallbackUrl
    }

    @Command
    fun exportProfileCookies(invoke: Invoke) {
        val args = invoke.parseArgs(ExportProfileCookiesArgs::class.java)
        activity.runOnUiThread {
            try {
                if (!WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
                    invoke.reject(AccountSessionLanguage.text("系统 WebView 不支持 MULTI_PROFILE", "System WebView does not support MULTI_PROFILE"))
                    return@runOnUiThread
                }
                val profileStore = ProfileStore.getInstance()
                val cookieManager = profileStore.getProfile(args.uuid)?.cookieManager
                    ?: if (profileStore.allProfileNames.contains(args.uuid)) {
                        profileStore.getOrCreateProfile(args.uuid).cookieManager
                    } else {
                        null
                    }
                val arr = JSArray()
                val allowedSet = args.allowedHosts
                    .map { it.trim().trimStart('.').lowercase() }
                    .filter { it.isNotEmpty() }
                    .toSet()
                if (cookieManager != null) {
                    // Dedup by host|name. Google auth keeps the
                    // first (google.com-canonical) copy; every
                    // other duplicate is newest-wins: a later
                    // occurrence replaces the earlier one and moves
                    // to the end, so export order never replays a
                    // stale same-host copy (e.g. Hark session).
                    val exportedByKey = LinkedHashMap<String, JSObject>()
                    // Mirror of Rust GEMINI_AUTH_COOKIE_NAMES.
                    val geminiAuthNames = setOf(
                        "__Secure-1PSID", "__Secure-1PSIDTS", "__Secure-1PSIDCC",
                        "__Secure-3PSID", "__Secure-3PSIDTS", "__Secure-3PSIDCC",
                        "__Secure-1PAPISID", "__Secure-3PAPISID", "__Secure-ENID",
                        "SID", "HSID", "SSID", "APISID", "SAPISID", "SIDCC",
                        "NID", "AEC", "OTZ", "LSID", "OSID", "__Secure-OSID",
                        "__Host-GAPS", "__Host-1PLSID", "__Host-3PLSID",
                        "CONSENT", "SOCS",
                    )
                    val hostScopedNames = setOf("OSID", "__Secure-OSID", "LSID")
                    // google.com first: a .google.com auth cookie is
                    // visible there and exports once as .google.com;
                    // an accounts host-only OSID/LSID is invisible
                    // there and exports later as accounts-scoped.
                    // Without this, visibility at gemini/accounts/
                    // google rebuilds one cookie as three scopes.
                    val sortedUrls = args.urls.sortedBy { raw ->
                        when (try { Uri.parse(raw.trim()).host?.lowercase()?.trimStart('.') } catch (_: Exception) { null }) {
                            "google.com" -> 0
                            "gemini.google.com" -> 1
                            "accounts.google.com" -> 2
                            else -> 3
                        }
                    }
                    for (rawUrl in sortedUrls) {
                        val u = rawUrl.trim()
                        if (u.isEmpty()) continue
                        val host = try {
                            Uri.parse(u).host?.lowercase()?.trimStart('.') ?: ""
                        } catch (_: Exception) {
                            ""
                        }
                        if (host.isEmpty()) continue
                        val rawCookie = cookieManager.getCookie(u) ?: continue
                        for (pair in rawCookie.split(';')) {
                            val trimmed = pair.trim()
                            val eqIdx = trimmed.indexOf('=')
                            if (eqIdx <= 0) continue
                            val name = trimmed.substring(0, eqIdx).trim()
                            val value = trimmed.substring(eqIdx + 1).trim()
                            if (name.isEmpty()) continue
                            val isGoogleAuth = (host == "google.com" || host.endsWith(".google.com")) &&
                                geminiAuthNames.contains(name) && !name.startsWith("__Host-")
                            val dedupKey = if (isGoogleAuth) "google.com|$name" else "$host|$name"
                            if (isGoogleAuth && exportedByKey.containsKey(dedupKey)) continue
                            val exportedDomain = when {
                                name.startsWith("__Host-") -> host
                                isGoogleAuth && hostScopedNames.contains(name) &&
                                    host == "accounts.google.com" -> "accounts.google.com"
                                isGoogleAuth -> ".google.com"
                                allowedSet.contains(host) -> ".$host"
                                else -> host
                            }
                            val item = JSObject().apply {
                                put("name", name)
                                put("value", value)
                                put("domain", exportedDomain)
                                put("path", "/")
                                put("secure", u.startsWith("https://", ignoreCase = true))
                                put("httpOnly", false)
                                // CookieManager.getCookie exposes no expiry; report the 90-day
                                // local-retention fallback (see import side). Server-side
                                // revocation is still caught by auth probes.
                                put("maxAgeSecs", 7776000L)
                            }
                            exportedByKey.remove(dedupKey)
                            exportedByKey[dedupKey] = item
                        }
                    }
                    for (item in exportedByKey.values) arr.put(item)
                }
                val ret = JSObject().apply {
                    put("cookies", arr)
                }
                invoke.resolve(ret)
            } catch (error: Exception) {
                invoke.reject(AccountSessionLanguage.text("导出 Cookie 失败，请稍后重试", "Failed to export cookies. Please retry later."))
            }
        }
    }

    @Command
    fun openExternalUrl(invoke: Invoke) {
        val args = invoke.parseArgs(OpenExternalUrlArgs::class.java)
        activity.runOnUiThread {
            try {
                val uri = Uri.parse(args.url)
                val scheme = uri.scheme?.lowercase() ?: ""
                if (scheme != "http" && scheme != "https") {
                    invoke.reject(AccountSessionLanguage.text("仅允许打开 http/https 外部链接", "Only http/https external URLs are allowed"))
                    return@runOnUiThread
                }
                val intent = Intent(Intent.ACTION_VIEW, uri).apply {
                    addCategory(Intent.CATEGORY_BROWSABLE)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                activity.startActivity(intent)
                invoke.resolve(JSObject())
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("无法调用系统浏览器打开链接", "Failed to open URL in system browser"))
            }
        }
    }

    @Command
    fun openAuthTab(invoke: Invoke) {
        val args = invoke.parseArgs(OpenExternalUrlArgs::class.java)
        activity.runOnUiThread {
            try {
                val uri = Uri.parse(args.url)
                val scheme = uri.scheme?.lowercase() ?: ""
                if (scheme != "http" && scheme != "https") {
                    invoke.reject(AccountSessionLanguage.text("仅允许打开 http/https 授权链接", "Only http/https authorization URLs are allowed"))
                    return@runOnUiThread
                }
                val customTabPkg = runCatching {
                    CustomTabsClient.getPackageName(activity, null)
                }.getOrNull()
                val customTabsIntent = CustomTabsIntent.Builder()
                    .setShowTitle(true)
                    .setShareState(CustomTabsIntent.SHARE_STATE_OFF)
                    .setInstantAppsEnabled(false)
                    .build()
                if (!customTabPkg.isNullOrBlank()) {
                    customTabsIntent.intent.`package` = customTabPkg
                }
                try {
                    customTabsIntent.launchUrl(activity, uri)
                } catch (_: Throwable) {
                    val fallback = Intent(Intent.ACTION_VIEW, uri).apply {
                        addCategory(Intent.CATEGORY_BROWSABLE)
                    }
                    activity.startActivity(fallback)
                }
                invoke.resolve(JSObject())
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("无法打开授权弹窗", "Unable to open auth tab"))
            }
        }
    }

    @Command
    fun fetchText(invoke: Invoke) {
        val args = invoke.parseArgs(FetchTextArgs::class.java)
        thread(name = "maam-update-fetch") {
            var conn: HttpURLConnection? = null
            try {
                conn = openHttpConnection(args.url, args.userAgent, args.accept, 20_000)
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val body = if (stream != null) {
                    stream.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var totalRead = 0
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            totalRead += n
                            if (totalRead > 2 * 1024 * 1024) {
                                throw IllegalStateException(AccountSessionLanguage.text("响应内容过大", "Response body too large"))
                            }
                            out.write(buf, 0, n)
                        }
                        out.toString(Charsets.UTF_8.name())
                    }
                } else {
                    ""
                }
                val ret = JSObject().apply {
                    put("status", status)
                    put("body", body)
                }
                invoke.resolve(ret)
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("网络请求失败", "Network request failed"))
            } finally {
                conn?.disconnect()
            }
        }
    }

    @Command
    fun httpRequest(invoke: Invoke) {
        val args = invoke.parseArgs(HttpRequestArgs::class.java)
        thread(name = "maam-relay-http") {
            var conn: HttpURLConnection? = null
            try {
                val method = args.method.uppercase()
                if (method !in setOf("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")) {
                    throw IllegalArgumentException(AccountSessionLanguage.text("不支持的 HTTP 方法", "Unsupported HTTP method"))
                }
                val parsed = URL(args.url)
                val allowLocalHttp =
                    parsed.protocol.equals("http", ignoreCase = true) && isPrivateOrLocalHost(parsed.host ?: "")
                if (!parsed.protocol.equals("https", ignoreCase = true) && !allowLocalHttp) {
                    throw IllegalArgumentException(AccountSessionLanguage.text("仅允许 HTTPS 或局域网内网 WebDAV 地址", "Only HTTPS or private LAN HTTP URLs are allowed"))
                }
                conn = (parsed.openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    connectTimeout = 15_000
                    readTimeout = 180_000
                    requestMethod = method
                    useCaches = false
                    args.headers?.forEach { (k, v) ->
                        setRequestProperty(k, v)
                    }
                    val effectiveBody = args.body ?: args.bodyChunks?.joinToString("")
                    if (effectiveBody != null && (method == "POST" || method == "PUT" || method == "PATCH")) {
                        doOutput = true
                        val bytes = effectiveBody.toByteArray(Charsets.UTF_8)
                        setFixedLengthStreamingMode(bytes.size)
                        outputStream.use { it.write(bytes) }
                    }
                }
                val status = conn.responseCode
                val stream = if (status in 200..299) conn.inputStream else conn.errorStream
                val body = if (stream != null) {
                    stream.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var totalRead = 0
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            totalRead += n
                            if (totalRead > 40 * 1024 * 1024) {
                                throw IllegalStateException(AccountSessionLanguage.text("响应内容过大", "Response body too large"))
                            }
                            out.write(buf, 0, n)
                        }
                        out.toString(Charsets.UTF_8.name())
                    }
                } else {
                    ""
                }
                val ret = JSObject().apply {
                    put("status", status)
                    put("body", body)
                }
                invoke.resolve(ret)
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("网络请求失败", "Network request failed"))
            } finally {
                conn?.disconnect()
            }
        }
    }

    private fun isPrivateOrLocalHost(host: String): Boolean {
        val lower = host.trim().lowercase()
        if (lower == "localhost" || lower.endsWith(".local") || lower == "127.0.0.1" || lower == "::1" || lower == "[::1]") {
            return true
        }
        val parts = lower.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4 || parts.any { it !in 0..255 }) {
            return false
        }
        if (parts[0] == 10 || parts[0] == 127) return true
        if (parts[0] == 192 && parts[1] == 168) return true
        if (parts[0] == 172 && parts[1] in 16..31) return true
        if (parts[0] == 169 && parts[1] == 254) return true
        return false
    }

    @Command
    fun downloadAndInstallApk(invoke: Invoke) {
        val args = invoke.parseArgs(DownloadApkArgs::class.java)
        thread(name = "maam-update-apk") {
            var conn: HttpURLConnection? = null
            val rawName = args.filename.substringAfterLast('/').substringAfterLast('\\').trim()
            val safeName = rawName
                .replace(Regex("""[^A-Za-z0-9._-]"""), "_")
                .trimStart('.')
                .ifEmpty { "update.apk" }
                .let { if (it.endsWith(".apk", ignoreCase = true)) it else "$it.apk" }
            val updatesDir = File(activity.cacheDir, "updates").apply { mkdirs() }
            val targetFile = File(updatesDir, safeName)
            val partFile = File(updatesDir, "$safeName.part")
            val expectedSha = args.sha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }

            try {
                val canReuse = targetFile.exists() && targetFile.length() > 0L && (
                    (expectedSha != null && computeSha256Hex(targetFile) == expectedSha) ||
                        (expectedSha == null && lastDownloadedUrl == args.url && lastDownloadedPath == targetFile.absolutePath)
                )

                if (!canReuse) {
                    AccountSessionCoordinator.emitUpdateProgress(
                        stage = "downloading",
                        downloaded = 0L,
                        total = null,
                        percent = 0,
                        message = AccountSessionLanguage.text("正在连接下载服务器...", "Connecting to download server…"),
                    )
                    conn = openHttpConnection(args.url, args.userAgent, null, 60_000)
                    val status = conn.responseCode
                    if (status !in 200..299) {
                        throw IllegalStateException(AccountSessionLanguage.text("下载更新包失败（HTTP $status）", "Failed to download update (HTTP $status)"))
                    }
                    val totalBytes = conn.contentLengthLong.takeIf { it > 0L }
                    val digest = MessageDigest.getInstance("SHA-256")
                    var downloaded = 0L
                    var lastEmitTime = 0L
                    var lastEmitPercent = -1

                    if (partFile.exists()) {
                        partFile.delete()
                    }
                    conn.inputStream.use { input ->
                        FileOutputStream(partFile).use { output ->
                            val buf = ByteArray(16 * 1024)
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                output.write(buf, 0, n)
                                digest.update(buf, 0, n)
                                downloaded += n
                                val pct = totalBytes?.let { ((downloaded * 100L) / it).toInt().coerceIn(0, 100) }
                                val now = System.currentTimeMillis()
                                if (now - lastEmitTime >= 150L || (pct != null && pct != lastEmitPercent)) {
                                    lastEmitTime = now
                                    if (pct != null) lastEmitPercent = pct
                                    AccountSessionCoordinator.emitUpdateProgress(
                                        stage = "downloading",
                                        downloaded = downloaded,
                                        total = totalBytes,
                                        percent = pct,
                                        message = AccountSessionLanguage.text("正在下载安装包...", "Downloading installer…"),
                                    )
                                }
                            }
                            output.fd.sync()
                        }
                    }

                    AccountSessionCoordinator.emitUpdateProgress(
                        stage = "verifying",
                        downloaded = downloaded,
                        total = totalBytes,
                        percent = 100,
                        message = AccountSessionLanguage.text("正在校验安装包完整性...", "Verifying installer integrity…"),
                    )
                    val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                    if (expectedSha != null && actualSha != expectedSha) {
                        partFile.delete()
                        throw IllegalStateException(AccountSessionLanguage.text("安装包 SHA-256 校验失败，请重试", "Installer SHA-256 verification failed. Please retry."))
                    }

                    if (targetFile.exists()) {
                        targetFile.delete()
                    }
                    if (!partFile.renameTo(targetFile)) {
                        FileInputStream(partFile).use { input ->
                            FileOutputStream(targetFile).use { output ->
                                input.copyTo(output)
                                output.fd.sync()
                            }
                        }
                        partFile.delete()
                    }

                    updatesDir.listFiles()?.forEach { f ->
                        if (f.name != targetFile.name) {
                            f.delete()
                        }
                    }
                    lastDownloadedUrl = args.url
                    lastDownloadedPath = targetFile.absolutePath
                }

                activity.runOnUiThread {
                    try {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !activity.packageManager.canRequestPackageInstalls()) {
                            val permIntent = Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:${activity.packageName}"),
                            ).apply {
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            activity.startActivity(permIntent)
                            val msg = AccountSessionLanguage.text(
                                "请先开启“允许安装未知来源应用”，开启后返回再次点击安装",
                                "Enable \"Install unknown apps\" in settings, then return and tap Install again.",
                            )
                            AccountSessionCoordinator.emitUpdateProgress(
                                stage = "needs_permission",
                                downloaded = targetFile.length(),
                                total = targetFile.length(),
                                percent = 100,
                                message = msg,
                            )
                            val ret = JSObject().apply {
                                put("status", "needs_permission")
                                put("message", msg)
                            }
                            invoke.resolve(ret)
                            return@runOnUiThread
                        }

                        val apkUri = FileProvider.getUriForFile(
                            activity,
                            "${activity.packageName}.fileprovider",
                            targetFile,
                        )
                        val installIntent = Intent(Intent.ACTION_VIEW).apply {
                            setDataAndType(apkUri, "application/vnd.android.package-archive")
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        activity.startActivity(installIntent)
                        val msg = AccountSessionLanguage.text(
                            "已调起系统安装器，请按提示完成覆盖更新",
                            "System installer opened. Follow prompts to update.",
                        )
                        AccountSessionCoordinator.emitUpdateProgress(
                            stage = "ready",
                            downloaded = targetFile.length(),
                            total = targetFile.length(),
                            percent = 100,
                            message = msg,
                        )
                        val ret = JSObject().apply {
                            put("status", "installer_launched")
                            put("message", msg)
                        }
                        invoke.resolve(ret)
                    } catch (t: Throwable) {
                        val err = t.message ?: AccountSessionLanguage.text("调起系统安装器失败", "Failed to open system installer")
                        AccountSessionCoordinator.emitUpdateProgress("error", 0L, null, null, err)
                        invoke.reject(err)
                    }
                }
            } catch (t: Throwable) {
                if (partFile.exists()) {
                    partFile.delete()
                }
                val err = t.message ?: AccountSessionLanguage.text("下载更新包失败", "Failed to download update")
                AccountSessionCoordinator.emitUpdateProgress("error", 0L, null, null, err)
                invoke.reject(err)
            } finally {
                conn?.disconnect()
            }
        }
    }

    private fun openHttpConnection(
        rawUrl: String,
        userAgent: String,
        accept: String?,
        readTimeoutMs: Int,
    ): HttpURLConnection {
        var currentUrl = URL(rawUrl)
        if (!currentUrl.protocol.equals("https", ignoreCase = true)) {
            throw IllegalArgumentException(AccountSessionLanguage.text("仅允许 HTTPS 更新地址", "Only HTTPS update URLs are allowed"))
        }
        for (hop in 0 until 10) {
            val conn = (currentUrl.openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                if (userAgent.isNotEmpty()) {
                    setRequestProperty("User-Agent", userAgent)
                }
                if (!accept.isNullOrEmpty()) {
                    setRequestProperty("Accept", accept)
                }
            }
            val code = conn.responseCode
            if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                code == HttpURLConnection.HTTP_MOVED_TEMP ||
                code == HttpURLConnection.HTTP_SEE_OTHER ||
                code == 307 ||
                code == 308
            ) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (location.isNullOrEmpty()) {
                    throw IllegalStateException(AccountSessionLanguage.text("重定向缺少 Location 头", "Redirect missing Location header"))
                }
                val nextUrl = URL(currentUrl, location)
                if (!nextUrl.protocol.equals("https", ignoreCase = true)) {
                    throw IllegalStateException(AccountSessionLanguage.text("重定向到非 HTTPS 地址已被拒绝", "Redirect to non-HTTPS URL rejected"))
                }
                currentUrl = nextUrl
                continue
            }
            return conn
        }
        throw IllegalStateException(AccountSessionLanguage.text("网络重定向次数过多", "Too many network redirects"))
    }

    @Command
    fun saveDownload(invoke: Invoke) {
        val args = invoke.parseArgs(SaveDownloadArgs::class.java)
        val context = activity.applicationContext
        thread {
            try {
                val mediaCache = File(context.applicationInfo.dataDir, "media_cache").canonicalFile
                val staging = File(context.cacheDir, "download_staging").canonicalFile
                val source = File(args.source).canonicalFile
                require((source.parentFile == mediaCache || source.parentFile == staging) && source.isFile) {
                    AccountSessionLanguage.text("缓存文件不存在", "Cached file not found")
                }
                val saved = AndroidDownloads.save(context, args.filename, args.mimeType) { out ->
                    source.inputStream().use { input -> input.copyTo(out) }
                }
                val location = if (saved.publicDownloads) {
                    "Download/${saved.filename}"
                } else {
                    saved.directory?.resolve(saved.filename)?.absolutePath ?: saved.filename
                }
                invoke.resolve(JSObject().apply { put("location", location) })
            } catch (error: Exception) {
                invoke.reject(error.message ?: AccountSessionLanguage.text("保存文件失败", "Could not save file"))
            }
        }
    }

    @Command
    fun getDeviceIdentity(invoke: Invoke) {
        val context = activity.applicationContext
        val rawId = try {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)?.trim().orEmpty()
        } catch (_: Throwable) {
            ""
        }
        val deviceId = if (rawId.isNotEmpty() && !rawId.equals("9774d56d682e549c", ignoreCase = true)) {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest("diehao-dev-v1:android:$rawId".toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            "dev_and_${digest.take(24)}"
        } else {
            ""
        }
        val manufacturer = (Build.MANUFACTURER ?: "").trim()
        val model = (Build.MODEL ?: "").trim()
        val rawName = when {
            manufacturer.isEmpty() -> model
            model.isEmpty() -> manufacturer
            model.startsWith(manufacturer, ignoreCase = true) -> model
            else -> "$manufacturer $model"
        }.trim()
        val deviceName = if (rawName.isNotEmpty()) {
            rawName.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() }
        } else {
            "Android"
        }
        val ret = JSObject().apply {
            put("deviceId", deviceId)
            put("deviceName", deviceName)
        }
        invoke.resolve(ret)
    }

    @Command
    fun ensureLocalNetworkPermission(invoke: Invoke) {
        if (Build.VERSION.SDK_INT < 37) {
            invoke.resolve(JSObject().apply { put("granted", true) })
            return
        }
        val permission = "android.permission.ACCESS_LOCAL_NETWORK"
        if (ContextCompat.checkSelfPermission(activity, permission) == PackageManager.PERMISSION_GRANTED) {
            invoke.resolve(JSObject().apply { put("granted", true) })
            return
        }
        val compActivity = activity as? ComponentActivity
        if (compActivity == null) {
            invoke.resolve(JSObject().apply { put("granted", false) })
            return
        }
        activity.runOnUiThread {
            try {
                val key = "maam_lan_perm_${localNetPermSeq.incrementAndGet()}"
                var launcher: ActivityResultLauncher<String>? = null
                launcher = compActivity.activityResultRegistry.register(
                    key,
                    ActivityResultContracts.RequestPermission(),
                ) { granted ->
                    launcher?.unregister()
                    invoke.resolve(JSObject().apply { put("granted", granted) })
                }
                launcher.launch(permission)
            } catch (t: Throwable) {
                invoke.reject(
                    t.message ?: AccountSessionLanguage.text(
                        "请求本地网络权限失败",
                        "Failed to request local network permission",
                    ),
                )
            }
        }
    }

    /**
     * Start/stop the keepalive foreground service. Never rejects:
     * keepalive must not block the main flow. On Android 13+ the
     * notification permission is requested best-effort; without it
     * the service still runs, only the notification is degraded
     * (system may show it in the task manager instead).
     */
    @Command
    fun setKeepaliveService(invoke: Invoke) {
        val enabled = runCatching {
            invoke.parseArgs(KeepaliveServiceArgs::class.java).enabled
        }.getOrDefault(true)
        runCatching { KeepaliveServiceControl.setEnabled(activity, enabled) }
        if (enabled) {
            requestNotificationPermissionBestEffort()
        }
        invoke.resolve(JSObject().apply { put("enabled", enabled) })
    }

    @Command
    fun openBatteryOptimizationSettings(invoke: Invoke) {
        runCatching { KeepaliveServiceControl.openBatteryOptimizationSettings(activity) }
        invoke.resolve(JSObject())
    }

    private fun requestNotificationPermissionBestEffort() {
        runCatching {
            if (Build.VERSION.SDK_INT < 33) return
            val permission = "android.permission.POST_NOTIFICATIONS"
            if (ContextCompat.checkSelfPermission(activity, permission) ==
                PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            val compActivity = activity as? ComponentActivity ?: return
            activity.runOnUiThread {
                runCatching {
                    val key = "maam_notif_perm_${localNetPermSeq.incrementAndGet()}"
                    var launcher: ActivityResultLauncher<String>? = null
                    launcher = compActivity.activityResultRegistry.register(
                        key,
                        ActivityResultContracts.RequestPermission(),
                    ) { launcher?.unregister() }
                    launcher.launch(permission)
                }
            }
        }
    }

    @Command
    fun scanQrCode(invoke: Invoke) {
        activity.runOnUiThread {
            try {
                QrScannerBridge.setCallback { content, cancelled, error ->
                    if (error != null) {
                        invoke.reject(error)
                    } else {
                        val ret = JSObject().apply {
                            put("content", content ?: "")
                            put("cancelled", cancelled)
                        }
                        invoke.resolve(ret)
                    }
                }
                val intent = Intent(activity, QrScannerActivity::class.java)
                activity.startActivity(intent)
            } catch (t: Throwable) {
                invoke.reject(t.message ?: AccountSessionLanguage.text("无法打开扫码界面", "Could not open the QR scanner"))
            }
        }
    }

    /**
     * Composer "+" menu media picker. source=camera opens the system
     * camera (single photo, no runtime camera permission); source=album
     * opens the system photo picker. Resolves {items, errors}; user
     * cancellation resolves empty items with no errors.
     */
    @Command
    fun pickComposerMedia(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(PickComposerMediaArgs::class.java)
        } catch (t: Throwable) {
            invoke.reject(
                t.message ?: AccountSessionLanguage.text("参数无效", "Invalid arguments")
            )
            return
        }
        val source = args.source.trim().lowercase(Locale.ROOT)
        if (source != "camera" && source != "album") {
            invoke.reject(
                AccountSessionLanguage.text("不支持的媒体来源", "Unsupported media source")
            )
            return
        }
        val maxCount = args.maxCount.coerceIn(1, 6)
        activity.runOnUiThread {
            var generation = 0L
            try {
                generation = ComposerMediaBridge.setCallback { result, error ->
                    if (error != null) {
                        invoke.reject(error)
                    } else {
                        invoke.resolve(result ?: ComposerMediaProcessor.emptyResult())
                    }
                }
                val intent = Intent(activity, ComposerMediaActivity::class.java).apply {
                    putExtra(ComposerMediaActivity.EXTRA_SOURCE, source)
                    putExtra(ComposerMediaActivity.EXTRA_MAX_COUNT, maxCount)
                    putExtra(ComposerMediaActivity.EXTRA_GENERATION, generation)
                }
                activity.startActivity(intent)
            } catch (t: Throwable) {
                val message = t.message ?: AccountSessionLanguage.text(
                    "无法打开相机或相册",
                    "Could not open the camera or photo picker",
                )
                if (generation != 0L) {
                    ComposerMediaBridge.complete(generation, null, message)
                } else {
                    invoke.reject(message)
                }
            }
        }
    }

    /**
     * Recover a camera photo whose process was reclaimed behind the
     * system camera. Resolves {items, errors} with 0 or 1 items; the
     * pending record is cleared once consumed. While a pick is in
     * flight in this process this is a no-op empty result.
     */
    @Command
    fun consumePendingComposerCapture(invoke: Invoke) {
        if (ComposerMediaBridge.isActive) {
            invoke.resolve(ComposerMediaProcessor.emptyResult())
            return
        }
        val context = activity.applicationContext
        thread {
            try {
                // Re-check inside the thread: a pick may have started
                // after the entry check above, and its pending record
                // must not be consumed or cleared here.
                if (ComposerMediaBridge.isActive) {
                    invoke.resolve(ComposerMediaProcessor.emptyResult())
                    return@thread
                }
                val file = ComposerMediaStore.pendingCaptureFile(context)
                if (file == null) {
                    invoke.resolve(ComposerMediaProcessor.emptyResult())
                    return@thread
                }
                if (!file.isFile || file.length() <= 0L) {
                    ComposerMediaStore.clearPendingCaptureIfMatches(context, file)
                    runCatching { file.delete() }
                    invoke.resolve(ComposerMediaProcessor.emptyResult())
                    return@thread
                }
                val result = try {
                    ComposerMediaProcessor.resultOf(
                        listOf(ComposerMediaProcessor.processFile(file, 0)),
                        emptyList(),
                    )
                } catch (t: Throwable) {
                    ComposerMediaProcessor.resultOf(
                        emptyList(),
                        listOf(
                            t.message ?: AccountSessionLanguage.text(
                                "处理照片失败",
                                "Failed to process the photo",
                            )
                        ),
                    )
                }
                // Only clear if the record still points at the file we
                // consumed; a pick started meanwhile owns the new record.
                ComposerMediaStore.clearPendingCaptureIfMatches(context, file)
                runCatching { file.delete() }
                invoke.resolve(result)
            } catch (t: Throwable) {
                invoke.reject(
                    t.message ?: AccountSessionLanguage.text(
                        "恢复拍照照片失败",
                        "Failed to recover the captured photo",
                    )
                )
            }
        }
    }

    private fun computeSha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
