package com.ldjx.accountmanager

import android.content.Context
import android.net.Uri
import app.tauri.plugin.Channel
import app.tauri.plugin.JSObject
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicLong

data class AndroidAccountSessionSpec(
    val providerId: String,
    val providerName: String,
    val uuid: String,
    val alias: String,
    val autoAlias: Boolean,
    val entryUrl: String,
    val allowedHosts: List<String>,
    val timezone: String? = null,
    val timezoneInitScript: String? = null,
    val proxyUrl: String? = null,
    val switchSeq: Long,
    val viewInstanceId: Long,
    val isColdStart: Boolean,
    val desktopBridgeScript: String? = null,
)

object AccountSessionCoordinator {
    private val lock = Any()
    private val localViewBump = AtomicLong(1_000_000L)

    private const val OAUTH_PREFS_NAME = "maam_oauth_prefs"
    private const val OAUTH_PENDING_URL_KEY = "pending_oauth_callback_url"
    private const val OAUTH_PENDING_TS_KEY = "pending_oauth_callback_ts"
    private const val OAUTH_TTL_MS = 10 * 60 * 1000L

    @Volatile
    private var pluginInitialized: Boolean = false
    private var eventChannel: Channel? = null
    private var pendingOAuthCallbackUrl: String? = null
    private var latestSwitchSeq: Long = 0L
    private var activeSpec: AndroidAccountSessionSpec? = null
    private var committedSpec: AndroidAccountSessionSpec? = null
    private var activityRef: WeakReference<AccountWebActivity>? = null

    private fun savePendingOAuthPrefs(context: Context, url: String?) {
        val prefs = context.applicationContext.getSharedPreferences(OAUTH_PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().apply {
            if (url.isNullOrEmpty()) {
                remove(OAUTH_PENDING_URL_KEY)
                remove(OAUTH_PENDING_TS_KEY)
            } else {
                putString(OAUTH_PENDING_URL_KEY, url)
                putLong(OAUTH_PENDING_TS_KEY, System.currentTimeMillis())
            }
        }.apply()
    }

    private fun loadPendingOAuthPrefs(context: Context): String? {
        val prefs = context.applicationContext.getSharedPreferences(OAUTH_PREFS_NAME, Context.MODE_PRIVATE)
        val url = prefs.getString(OAUTH_PENDING_URL_KEY, null)?.trim()
        val ts = prefs.getLong(OAUTH_PENDING_TS_KEY, 0L)
        if (url.isNullOrEmpty() || (ts > 0L && System.currentTimeMillis() - ts > OAUTH_TTL_MS)) {
            savePendingOAuthPrefs(context, null)
            return null
        }
        return url
    }

    fun setEventChannel(context: Context, channel: Channel) {
        // App lock: a queued OAuth callback must not complete a login
        // before unlock; it stays pending until AppLockGate reports
        // unlocked (flushPendingOAuthCallback).
        if (AppLockGate.isLocked(context)) {
            synchronized(lock) {
                pluginInitialized = true
                eventChannel = channel
            }
            return
        }
        val queuedUrl: String?
        synchronized(lock) {
            pluginInitialized = true
            eventChannel = channel
            val memUrl = pendingOAuthCallbackUrl
            pendingOAuthCallbackUrl = null
            queuedUrl = if (!memUrl.isNullOrEmpty()) memUrl else loadPendingOAuthPrefs(context)
        }
        if (!queuedUrl.isNullOrEmpty()) {
            val sent = runCatching {
                channel.send(
                    JSObject().apply {
                        put("kind", "oauthCallback")
                        put("url", queuedUrl)
                    },
                )
            }.isSuccess
            if (sent) {
                savePendingOAuthPrefs(context, null)
            } else {
                synchronized(lock) {
                    if (pendingOAuthCallbackUrl.isNullOrEmpty()) {
                        pendingOAuthCallbackUrl = queuedUrl
                    }
                }
            }
        }
    }

    fun attachActivity(activity: AccountWebActivity) {
        synchronized(lock) {
            activityRef = WeakReference(activity)
        }
    }

    fun detachActivity(activity: AccountWebActivity) {
        synchronized(lock) {
            if (activityRef?.get() === activity) {
                activityRef = null
            }
        }
    }

    fun beginSession(spec: AndroidAccountSessionSpec): AccountWebActivity? {
        synchronized(lock) {
            if (spec.switchSeq < latestSwitchSeq) return null
            latestSwitchSeq = spec.switchSeq
            activeSpec = spec
            return activityRef?.get()
        }
    }

    fun currentActiveSpec(): AndroidAccountSessionSpec? {
        synchronized(lock) {
            return activeSpec
        }
    }

    fun currentActivityIfMatching(switchSeq: Long): AccountWebActivity? {
        synchronized(lock) {
            val cur = activeSpec
            if (cur == null || latestSwitchSeq != switchSeq || cur.switchSeq != switchSeq) {
                return null
            }
            return activityRef?.get()
        }
    }

    fun recoverSpecOnActivityRecreate(
        context: Context,
        savedProviderId: String?,
        savedUuid: String?,
    ): AndroidAccountSessionSpec? {
        synchronized(lock) {
            if (committedSpec == null && activeSpec != null) {
                // Bind was in flight when the activity was recreated;
                // keep the live spec (same viewInstanceId, so the
                // Rust commit handshake still matches) rather than
                // the persisted one.
                return activeSpec
            }
            if (!pluginInitialized || committedSpec == null) {
                // Whole process was killed while the account page was
                // open: the in-memory singleton is empty and Rust has
                // not re-bound yet (the manager activity is recreated
                // only after the user goes back). Rebuild the minimal
                // persisted spec so the page reopens in place on its
                // saved conversation URL instead of bouncing to the
                // account list. Proxy accounts are never persisted
                // (see SessionRestoreStore.saveSpec).
                if (savedProviderId.isNullOrBlank() || savedUuid.isNullOrBlank()) {
                    return null
                }
                val persisted = SessionRestoreStore.loadSpec(context, savedProviderId, savedUuid)
                    ?: return null
                val restored = persisted.copy(viewInstanceId = localViewBump.incrementAndGet())
                latestSwitchSeq = restored.switchSeq
                activeSpec = restored
                committedSpec = restored
                return restored
            }
            val base = committedSpec ?: return null
            if (latestSwitchSeq != base.switchSeq) {
                emitRecreateRequestedLocked(latestSwitchSeq)
                return null
            }
            val refreshed = base.copy(viewInstanceId = localViewBump.incrementAndGet())
            activeSpec = refreshed
            committedSpec = refreshed
            return refreshed
        }
    }

    fun isCurrent(switchSeq: Long, viewInstanceId: Long): Boolean {
        synchronized(lock) {
            val cur = activeSpec ?: return false
            return latestSwitchSeq == switchSeq &&
                cur.switchSeq == switchSeq &&
                cur.viewInstanceId == viewInstanceId
        }
    }

    fun markCommittedAndReveal(switchSeq: Long, title: String) {
        val targetActivity: AccountWebActivity?
        val specSnapshot: AndroidAccountSessionSpec?
        synchronized(lock) {
            val cur = activeSpec
            if (cur == null || latestSwitchSeq != switchSeq || cur.switchSeq != switchSeq) {
                return
            }
            committedSpec = cur
            specSnapshot = cur
            targetActivity = activityRef?.get()
        }
        if (specSnapshot != null) {
            targetActivity?.revealCommittedSession(
                specSnapshot.switchSeq,
                specSnapshot.viewInstanceId,
                title,
            )
        }
    }

    fun invalidateAndClose(nextSeq: Long): AccountWebActivity? {
        synchronized(lock) {
            if (nextSeq < latestSwitchSeq) return null
            latestSwitchSeq = nextSeq
            activeSpec = null
            return activityRef?.get()
        }
    }

    fun isUuidActive(uuid: String): Boolean {
        synchronized(lock) {
            return activeSpec?.uuid == uuid
        }
    }

    fun hostMatchesAllowed(uri: Uri?, allowedHosts: List<String>): Boolean {
        if (uri == null || !uri.scheme.equals("https", ignoreCase = true)) {
            return false
        }
        val host = uri.host?.lowercase() ?: return false
        if (allowedHosts.any { it == "*" }) {
            return true
        }
        return allowedHosts.any { allowed ->
            val clean = allowed.lowercase()
            host == clean || host.endsWith(".$clean")
        }
    }

    fun isGoogleOAuthHost(uri: Uri?): Boolean {
        if (uri == null) return false
        val host = uri.host?.lowercase() ?: return false
        return host == "accounts.google.com" || host.endsWith(".accounts.google.com")
    }

    fun emitPageCommitVisible(spec: AndroidAccountSessionSpec, url: String) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "pageCommitVisible")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
            put("url", url)
        }
        ch.send(obj)
    }

    fun emitIdentityDetected(
        spec: AndroidAccountSessionSpec,
        identity: String,
        avatarUrl: String?,
        quotaText: String?,
        quotaPercent: Int?,
        quotaDetailJson: String?,
        authUser: Int? = null,
    ) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            if (identity.isNotEmpty() && activeSpec?.autoAlias == true) {
                activeSpec = activeSpec?.copy(autoAlias = false, alias = identity)
                committedSpec = committedSpec?.copy(autoAlias = false, alias = identity)
            }
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "identityDetected")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
            put("identity", identity)
            if (authUser != null) put("authUser", authUser)
            if (!avatarUrl.isNullOrEmpty()) put("avatarUrl", avatarUrl)
            if (!quotaText.isNullOrEmpty()) put("quotaText", quotaText)
            if (quotaPercent != null) put("quotaPercent", quotaPercent)
            if (!quotaDetailJson.isNullOrEmpty()) put("quotaDetailJson", quotaDetailJson)
        }
        ch.send(obj)
    }

    fun emitSessionFailed(switchSeq: Long, viewInstanceId: Long, reason: String) {
        val ch = synchronized(lock) {
            if (activeSpec?.switchSeq == switchSeq && activeSpec?.viewInstanceId == viewInstanceId) {
                activeSpec = null
            }
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "sessionFailed")
            put("switchSeq", switchSeq)
            put("viewInstanceId", viewInstanceId)
            put("reason", reason)
        }
        ch.send(obj)
    }

    fun emitActivityClosed(switchSeq: Long, viewInstanceId: Long) {
        val ch = synchronized(lock) {
            if (activeSpec?.switchSeq == switchSeq && activeSpec?.viewInstanceId == viewInstanceId) {
                activeSpec = null
            }
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "activityClosed")
            put("switchSeq", switchSeq)
            put("viewInstanceId", viewInstanceId)
        }
        ch.send(obj)
    }

    fun emitExternalAuthUnavailable(switchSeq: Long, viewInstanceId: Long, reason: String, url: String? = null) {
        val ch = synchronized(lock) {
            if (!isCurrent(switchSeq, viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "externalAuthUnavailable")
            put("switchSeq", switchSeq)
            put("viewInstanceId", viewInstanceId)
            put("reason", reason)
            if (!url.isNullOrEmpty()) put("url", url)
        }
        ch.send(obj)
    }

    fun emitCookieOnlyBlocked(spec: AndroidAccountSessionSpec) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return
        val obj = JSObject().apply {
            put("kind", "cookieOnlyBlocked")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
        }
        ch.send(obj)
    }

    fun emitOAuthCallback(context: Context, url: String) {
        if (url.isBlank()) return
        if (AppLockGate.isLocked(context)) {
            // Deep link while locked: hold the callback (persisted,
            // existing 10-minute TTL) until unlock; the activity only
            // surfaces the main lock screen.
            synchronized(lock) {
                pendingOAuthCallbackUrl = url
            }
            savePendingOAuthPrefs(context, url)
            return
        }
        val ch = synchronized(lock) {
            val existing = eventChannel
            if (existing == null) {
                pendingOAuthCallbackUrl = url
                savePendingOAuthPrefs(context, url)
            }
            existing
        } ?: return
        val sent = runCatching {
            ch.send(
                JSObject().apply {
                    put("kind", "oauthCallback")
                    put("url", url)
                },
            )
        }.isSuccess
        if (!sent) {
            synchronized(lock) {
                pendingOAuthCallbackUrl = url
            }
            savePendingOAuthPrefs(context, url)
        }
    }

    /** Deliver a callback held while locked; called on unlock. */
    fun flushPendingOAuthCallback(context: Context) {
        if (AppLockGate.isLocked(context)) return
        val url: String?
        synchronized(lock) {
            url = pendingOAuthCallbackUrl ?: loadPendingOAuthPrefs(context)
            if (!url.isNullOrEmpty()) {
                pendingOAuthCallbackUrl = null
            }
        }
        if (url.isNullOrEmpty()) return
        savePendingOAuthPrefs(context, null)
        emitOAuthCallback(context, url)
    }

    private fun emitRecreateRequestedLocked(previousSwitchSeq: Long) {
        val ch = eventChannel ?: return
        val obj = JSObject().apply {
            put("kind", "recreateRequested")
            put("previousSwitchSeq", previousSwitchSeq)
        }
        ch.send(obj)
    }

    fun emitUpdateProgress(
        stage: String,
        downloaded: Long,
        total: Long?,
        percent: Int?,
        message: String,
    ) {
        val ch = synchronized(lock) { eventChannel } ?: return
        val obj = JSObject().apply {
            put("kind", "updateProgress")
            put("stage", stage)
            put("downloaded", downloaded)
            if (total != null) put("total", total)
            if (percent != null) put("percent", percent)
            put("message", message)
        }
        ch.send(obj)
    }

    fun emitSessionLoggedOut(spec: AndroidAccountSessionSpec) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "sessionLoggedOut")
            put("providerId", spec.providerId)
            put("uuid", spec.uuid)
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
        }
        ch.send(obj)
    }

    /**
     * Keepalive alarm wake from the foreground service. If Rust has
     * not subscribed yet (cold start via boot/alarm), the event is
     * dropped on purpose: the startup probe tick covers that window,
     * and the next alarm fires 30 minutes later.
     */
    fun emitKeepaliveWake() {
        val ch = synchronized(lock) { eventChannel } ?: return
        runCatching {
            ch.send(JSObject().apply { put("kind", "keepaliveWake") })
        }
    }

    fun emitDesktopActionRequested(
        spec: AndroidAccountSessionSpec,
        requestId: String,
        rawJson: String,
        approvedByUser: Boolean,
    ) {
        val ch = synchronized(lock) {
            if (!isCurrent(spec.switchSeq, spec.viewInstanceId)) return
            eventChannel
        } ?: return

        val obj = JSObject().apply {
            put("kind", "desktopActionRequested")
            put("switchSeq", spec.switchSeq)
            put("viewInstanceId", spec.viewInstanceId)
            put("requestId", requestId)
            put("rawJson", rawJson)
            put("approvedByUser", approvedByUser)
        }
        ch.send(obj)
    }
}
