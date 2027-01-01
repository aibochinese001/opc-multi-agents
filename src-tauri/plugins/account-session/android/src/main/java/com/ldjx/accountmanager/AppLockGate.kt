package com.ldjx.accountmanager

import android.app.Activity
import android.content.Context
import android.view.WindowManager
import java.lang.ref.WeakReference

/**
 * Android side of the PIN app lock.
 *
 * The Rust backend is authoritative for PIN verification and lock
 * transitions; it pushes every transition through the plugin command
 * `setAppLockState`. This object mirrors that state natively so that:
 *  - FLAG_SECURE (no screenshots / screen recording / recents
 *    thumbnails) is applied to every registered activity while the
 *    lock is *enabled*, and cleared when it is disabled;
 *  - the account page can refuse to surface content while *locked*.
 *
 * `enabled` is persisted: on a cold start (including process death
 * while backgrounded) the flag and the locked state must already hold
 * before Rust/frontend have pushed anything, so a fresh process with
 * the lock enabled starts out locked until Rust reports otherwise.
 */
object AppLockGate {
    private const val PREFS_NAME = "maam_app_lock_prefs"
    private const val KEY_ENABLED = "app_lock_enabled"

    /** Null until Rust pushes a state in this process. */
    @Volatile
    private var lockedInProcess: Boolean? = null

    private val registryLock = Any()
    private val activities =
        mutableListOf<Pair<WeakReference<Activity>, (() -> Unit)?>>()

    fun isEnabled(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_ENABLED, false)

    fun isLocked(context: Context): Boolean =
        isEnabled(context) && (lockedInProcess ?: true)

    fun setState(context: Context, enabled: Boolean, locked: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ENABLED, enabled)
            .apply()
        lockedInProcess = enabled && locked
        refreshAll()
        if (!isLocked(context)) {
            AccountSessionCoordinator.flushPendingOAuthCallback(context)
        }
    }

    /**
     * Track an activity for FLAG_SECURE and lock-overlay refreshes.
     * Applies the flag immediately; [onRefresh] runs on the UI thread
     * after every later state change.
     */
    fun register(activity: Activity, onRefresh: (() -> Unit)? = null) {
        synchronized(registryLock) {
            activities.removeAll { it.first.get() == null || it.first.get() === activity }
            activities.add(WeakReference(activity) to onRefresh)
        }
        applySecureFlag(activity)
    }

    fun unregister(activity: Activity) {
        synchronized(registryLock) {
            activities.removeAll { it.first.get() == null || it.first.get() === activity }
        }
    }

    fun applySecureFlag(activity: Activity) {
        if (isEnabled(activity)) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun refreshAll() {
        val snapshot = synchronized(registryLock) {
            activities.removeAll { it.first.get() == null }
            activities.toList()
        }
        for ((ref, onRefresh) in snapshot) {
            val activity = ref.get() ?: continue
            activity.runOnUiThread {
                applySecureFlag(activity)
                onRefresh?.invoke()
            }
        }
    }
}
