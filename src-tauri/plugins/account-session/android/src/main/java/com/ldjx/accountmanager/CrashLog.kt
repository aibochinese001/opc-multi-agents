package com.ldjx.accountmanager

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.webkit.RenderProcessGoneDetail
import java.io.File
import java.io.FileOutputStream

/**
 * Crash forensics shared with the Rust side: appends to
 * dataDir/logs/crash.log, the same file the Rust panic hook writes
 * (Tauri's app_data_dir on Android is the app dataDir). One line per
 * event: `ts_ms kind detail`. Details are sanitized (no URLs, no
 * credential-looking values) and the file rotates at 1MB, matching
 * the Rust log files. Every entry point is best-effort and must
 * never throw into a lifecycle/crash path.
 */
internal object CrashLog {
    private const val MAX_BYTES = 1024L * 1024L
    private val lock = Any()

    @Volatile
    private var uncaughtHandlerInstalled = false

    private fun sanitize(detail: String): String {
        val secretKeys = listOf(
            "cookie", "token", "password", "secret", "authorization",
            "api_key", "apikey", "session", "auth", "credential",
        )
        return detail
            .map { if (it.isISOControl()) ' ' else it }
            .joinToString("")
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }
            .joinToString(" ") { token ->
                val lower = token.lowercase()
                val sep = token.indexOfFirst { it == '=' || it == ':' }
                when {
                    token.contains("://") -> "<url>"
                    sep > 0 && secretKeys.any { lower.substring(0, sep).contains(it) } ->
                        token.substring(0, sep) + "=<redacted>"
                    token.length >= 32 &&
                        token.all { it.isLetterOrDigit() || it in "-_.+=" } &&
                        token.any { it.isDigit() } -> "<redacted>"
                    else -> token
                }
            }
            .take(500)
    }

    fun append(context: Context, kind: String, detail: String) {
        runCatching {
            synchronized(lock) {
                val logDir = File(
                    context.applicationContext.applicationInfo.dataDir,
                    "logs",
                )
                logDir.mkdirs()
                val logFile = File(logDir, "crash.log")
                if (logFile.exists() && logFile.length() > MAX_BYTES) {
                    val rotated = File(logDir, "crash.log.1")
                    rotated.delete()
                    logFile.renameTo(rotated)
                }
                val cleanKind = kind.map {
                    if (it.isISOControl() || it == ' ') '_' else it
                }.joinToString("").take(64)
                FileOutputStream(logFile, true).use { out ->
                    out.write(
                        "${System.currentTimeMillis()} $cleanKind ${sanitize(detail)}\n"
                            .toByteArray(Charsets.UTF_8),
                    )
                    out.flush()
                }
            }
        }
    }

    fun renderProcessGone(
        context: Context,
        where: String,
        providerId: String?,
        uuid: String?,
        detail: RenderProcessGoneDetail,
    ) {
        val didCrash: String
        val priority: String
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            didCrash = runCatching { detail.didCrash().toString() }.getOrDefault("unknown")
            priority = runCatching {
                detail.rendererPriorityAtExit().toString()
            }.getOrDefault("unknown")
        } else {
            didCrash = "unknown"
            priority = "unknown"
        }
        append(
            context,
            "render_process_gone",
            "where=$where provider=${providerId ?: "-"} uuid=${uuid ?: "-"} " +
                "didCrash=$didCrash rendererPriorityAtExit=$priority",
        )
    }

    @Volatile
    private var exitReasonsChecked = false

    private fun exitReasonName(reason: Int): String = when (reason) {
        0 -> "UNKNOWN"
        1 -> "EXIT_SELF"
        2 -> "SIGNALED"
        3 -> "LOW_MEMORY"
        4 -> "CRASH"
        5 -> "CRASH_NATIVE"
        6 -> "ANR"
        7 -> "INITIALIZATION_FAILURE"
        8 -> "PERMISSION_CHANGE"
        9 -> "EXCESSIVE_RESOURCE_USAGE"
        10 -> "USER_REQUESTED"
        11 -> "USER_STOPPED"
        12 -> "DEPENDENCY_DIED"
        13 -> "OTHER"
        14 -> "FREEZER"
        else -> "REASON_$reason"
    }

    /**
     * ApplicationExitInfo (API 30+): at startup, record why the
     * previous process exited (LOW_MEMORY / CRASH / ANR / ...) to
     * the same crash.log. This is the only on-device evidence that
     * distinguishes an LMK kill from a crash after the fact.
     * Deduped by exit timestamp in SharedPreferences so each exit
     * is logged once; description goes through the same sanitizer
     * as every other detail. No-op below API 30.
     */
    fun logHistoricalExitReasons(context: Context) {
        if (exitReasonsChecked) return
        exitReasonsChecked = true
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        runCatching {
            val app = context.applicationContext
            val manager = app.getSystemService(ActivityManager::class.java) ?: return
            val exits = manager.getHistoricalProcessExitReasons(app.packageName, 0, 5)
            if (exits.isEmpty()) return
            val prefs = app.getSharedPreferences("maam_crash_log", Context.MODE_PRIVATE)
            val lastLoggedTs = prefs.getLong("last_exit_ts", 0L)
            val fresh = exits.filter { it.timestamp > lastLoggedTs }
            if (fresh.isEmpty()) return
            // API returns most recent first; log chronologically.
            for (exit in fresh.reversed()) {
                append(
                    app,
                    "process_exit",
                    "reason=${exitReasonName(exit.reason)} status=${exit.status} " +
                        "importance=${exit.importance} pssKb=${exit.pss} rssKb=${exit.rss} " +
                        "exitTs=${exit.timestamp} process=${exit.processName ?: "-"} " +
                        "desc=${exit.description ?: "-"}",
                )
            }
            prefs.edit()
                .putLong("last_exit_ts", fresh.maxOf { it.timestamp })
                .apply()
        }
    }

    /**
     * Record uncaught Java/Kotlin exceptions before delegating to
     * the previous handler (which still kills the process as
     * before). Installed once, from the account activity.
     */
    fun installUncaughtHandler(context: Context) {
        if (uncaughtHandlerInstalled) return
        synchronized(lock) {
            if (uncaughtHandlerInstalled) return
            uncaughtHandlerInstalled = true
            val appContext = context.applicationContext
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, error ->
                append(
                    appContext,
                    "uncaught_exception",
                    "thread=${thread.name} ${error.javaClass.name}: ${error.message ?: ""}",
                )
                previous?.uncaughtException(thread, error)
            }
        }
    }
}
