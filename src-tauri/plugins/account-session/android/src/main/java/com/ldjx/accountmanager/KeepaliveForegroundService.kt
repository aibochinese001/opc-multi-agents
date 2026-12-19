package com.ldjx.accountmanager

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

/**
 * Android keepalive foreground service.
 *
 * Design (confirmed with the product owner): Android runs this app
 * stably, so unlike the old desktop warm-WebView pool (full pages kept
 * resident, which made Windows laggy) this service only keeps the
 * process alive and wakes it every 30 minutes. The actual keepalive
 * work is protocol-level probing in Rust (keepalive.rs); no WebView
 * is kept resident here.
 *
 * Every entry point is runCatching-wrapped: a keepalive failure must
 * never break login, group chat, or app startup.
 */
object KeepaliveServiceControl {
    private const val PREFS_NAME = "maam_keepalive_prefs"
    private const val PREF_ENABLED_KEY = "android_keepalive_service_enabled"
    const val ACTION_WAKE = "com.ldjx.accountmanager.KEEPALIVE_WAKE"
    private const val ALARM_REQUEST_CODE = 0x4d41414d
    private const val WAKE_INTERVAL_MS = 30L * 60L * 1000L

    fun isEnabled(context: Context): Boolean = runCatching {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(PREF_ENABLED_KEY, true)
    }.getOrDefault(true)

    fun setEnabled(context: Context, enabled: Boolean) {
        runCatching {
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(PREF_ENABLED_KEY, enabled)
                .apply()
        }
        if (enabled) start(context) else stop(context)
    }

    fun start(context: Context) {
        runCatching {
            val appContext = context.applicationContext
            val intent = Intent(appContext, KeepaliveForegroundService::class.java)
            // startForegroundService is required on API 26+ when the app
            // may be in the background (boot receiver, alarm). The
            // service calls startForeground immediately in onCreate.
            ContextCompat.startForegroundService(appContext, intent)
        }
        // Even if the service start was rejected (background-start
        // restrictions on some ROMs), keep the alarm chain alive so a
        // later wake can retry.
        scheduleNextAlarm(context)
    }

    fun stop(context: Context) {
        cancelAlarm(context)
        runCatching {
            context.applicationContext.stopService(
                Intent(context.applicationContext, KeepaliveForegroundService::class.java),
            )
        }
    }

    private fun alarmPendingIntent(context: Context): PendingIntent {
        val intent = Intent(context.applicationContext, KeepaliveForegroundService::class.java)
            .setAction(ACTION_WAKE)
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            flags = flags or PendingIntent.FLAG_IMMUTABLE
        }
        return PendingIntent.getService(
            context.applicationContext,
            ALARM_REQUEST_CODE,
            intent,
            flags,
        )
    }

    fun scheduleNextAlarm(context: Context) {
        runCatching {
            val alarmManager = context.applicationContext
                .getSystemService(Context.ALARM_SERVICE) as? AlarmManager
                ?: return
            val triggerAt = System.currentTimeMillis() + WAKE_INTERVAL_MS
            val pending = alarmPendingIntent(context)
            // Inexact allow-while-idle: no SCHEDULE_EXACT_ALARM needed,
            // and Doze may batch it a bit, which is fine for a
            // 30-minute keepalive cadence.
            try {
                alarmManager.setAndAllowWhileIdle(
                    AlarmManager.RTC_WAKEUP,
                    triggerAt,
                    pending,
                )
            } catch (t: Throwable) {
                alarmManager.set(AlarmManager.RTC_WAKEUP, triggerAt, pending)
            }
        }
    }

    private fun cancelAlarm(context: Context) {
        runCatching {
            val alarmManager = context.applicationContext
                .getSystemService(Context.ALARM_SERVICE) as? AlarmManager
                ?: return
            alarmManager.cancel(alarmPendingIntent(context))
        }
    }

    /** Jump to the system battery-optimization settings for this app. */
    fun openBatteryOptimizationSettings(context: Context) {
        val appContext = context.applicationContext
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${appContext.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val opened = runCatching { appContext.startActivity(direct) }.isSuccess
        if (!opened) {
            runCatching {
                appContext.startActivity(
                    Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            }
        }
    }
}

class KeepaliveForegroundService : Service() {
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        runCatching { AccountSessionLanguage.init(this) }
        runCatching { startForegroundCompat(buildNotification()) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        runCatching {
            // Re-assert foreground state: after a system restart the
            // notification must be (re)posted promptly.
            startForegroundCompat(buildNotification())
            if (!KeepaliveServiceControl.isEnabled(this)) {
                stopSelf()
                return START_NOT_STICKY
            }
            KeepaliveServiceControl.scheduleNextAlarm(this)
            if (intent?.action == KeepaliveServiceControl.ACTION_WAKE) {
                onWakeTick()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        runCatching {
            wakeLock?.let { if (it.isHeld) it.release() }
        }
        wakeLock = null
        super.onDestroy()
    }

    /**
     * Alarm wake: hold a short partial wake lock so the CPU stays up
     * while Rust runs one protocol probe tick, then notify Rust via
     * the existing plugin event channel. The lock auto-releases after
     * 60s; the foreground service itself keeps the process resident
     * for anything that takes longer.
     */
    private fun onWakeTick() {
        runCatching {
            val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
            val lock = wakeLock ?: powerManager?.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "maam:keepalive-wake",
            )?.apply { setReferenceCounted(false) }
            wakeLock = lock
            lock?.acquire(60_000L)
        }
        runCatching { AccountSessionCoordinator.emitKeepaliveWake() }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(): Notification {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && manager != null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                AccountSessionLanguage.text("后台保活", "Background keepalive"),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = AccountSessionLanguage.text(
                    "保持智能体登录状态，定期做轻量会话维护",
                    "Keeps agent sessions signed in with periodic lightweight checks",
                )
                setShowBadge(false)
            }
            runCatching { manager.createNotificationChannel(channel) }
        }
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
            ?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        var pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            pendingFlags = pendingFlags or PendingIntent.FLAG_IMMUTABLE
        }
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(this, 0, it, pendingFlags)
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(
                AccountSessionLanguage.text("智能组织引擎", "Smart Organization Engine"),
            )
            .setContentText(
                AccountSessionLanguage.text(
                    "智能组织引擎保活运行中",
                    "Keepalive is running",
                ),
            )
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setOngoing(true)
            .setShowWhen(false)
            .apply { if (contentIntent != null) setContentIntent(contentIntent) }
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "maam_keepalive"
        private const val NOTIFICATION_ID = 0x4d41
    }
}

class KeepaliveBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        runCatching {
            val action = intent?.action ?: return
            if (action != Intent.ACTION_BOOT_COMPLETED &&
                action != "android.intent.action.QUICKBOOT_POWERON"
            ) {
                return
            }
            if (KeepaliveServiceControl.isEnabled(context)) {
                KeepaliveServiceControl.start(context)
            }
        }
    }
}
