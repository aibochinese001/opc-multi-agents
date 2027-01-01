package com.ldjx.accountmanager

import android.content.Context
import android.net.Uri
import org.json.JSONArray

/**
 * Durable per-account session restore state (SharedPreferences):
 * the last committed conversation URL, the unsent composer draft and
 * the scroll position, keyed by provider + uuid, plus the minimal
 * session spec needed to reopen the account page after the whole
 * process was killed (the in-memory coordinator singleton is gone
 * then, which used to bounce the user back to the account list).
 *
 * Only URLs are stored, never page content beyond the user's own
 * draft text. A URL is accepted only when its host passes the
 * account's allowedHosts check; when allowedHosts is a wildcard the
 * host must still be the entry host or a subdomain of it, so an
 * external page the user wandered to is never restored. Draft and
 * scroll are bound to the exact URL they were captured on and are
 * never replayed into a different conversation.
 */
internal object SessionRestoreStore {
    private const val PREFS_NAME = "maam_session_restore"
    private const val MAX_DRAFT_CHARS = 20_000
    private const val DRAFT_TTL_MS = 7L * 24 * 60 * 60 * 1000
    private const val URL_TTL_MS = 30L * 24 * 60 * 60 * 1000

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun key(spec: AndroidAccountSessionSpec, field: String) =
        "${spec.providerId}|${spec.uuid}|$field"

    private fun key(providerId: String, uuid: String, field: String) =
        "$providerId|$uuid|$field"

    /** Host gate shared by save and load; see class doc. */
    fun isRestorableUrl(spec: AndroidAccountSessionSpec, url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val uri = runCatching { Uri.parse(url) }.getOrNull() ?: return false
        if (!AccountSessionCoordinator.hostMatchesAllowed(uri, spec.allowedHosts)) return false
        if (spec.allowedHosts.any { it == "*" }) {
            val entryHost = runCatching { Uri.parse(spec.entryUrl).host?.lowercase() }
                .getOrNull() ?: return false
            val host = uri.host?.lowercase() ?: return false
            if (host != entryHost && !host.endsWith(".$entryHost")) return false
        }
        return true
    }

    fun saveUrl(context: Context, spec: AndroidAccountSessionSpec, url: String?) {
        if (!isRestorableUrl(spec, url)) return
        val clean = url!!.substringBefore('#')
        prefs(context).edit()
            .putString(key(spec, "url"), clean)
            .putLong(key(spec, "url_ts"), System.currentTimeMillis())
            .apply()
    }

    fun loadUrl(context: Context, spec: AndroidAccountSessionSpec): String? {
        val p = prefs(context)
        val ts = p.getLong(key(spec, "url_ts"), 0L)
        if (ts > 0L && System.currentTimeMillis() - ts > URL_TTL_MS) return null
        val url = p.getString(key(spec, "url"), null)
        return if (isRestorableUrl(spec, url)) url else null
    }

    fun saveDraft(
        context: Context,
        spec: AndroidAccountSessionSpec,
        pageUrl: String,
        draft: String,
    ) {
        val editor = prefs(context).edit()
        if (draft.isEmpty()) {
            // Composer found empty (sent or manually cleared): the
            // saved draft must not resurrect.
            editor.remove(key(spec, "draft"))
                .remove(key(spec, "draft_url"))
                .remove(key(spec, "draft_ts"))
        } else {
            editor.putString(key(spec, "draft"), draft.take(MAX_DRAFT_CHARS))
                .putString(key(spec, "draft_url"), pageUrl.substringBefore('#'))
                .putLong(key(spec, "draft_ts"), System.currentTimeMillis())
        }
        editor.apply()
    }

    fun saveScroll(
        context: Context,
        spec: AndroidAccountSessionSpec,
        pageUrl: String,
        scrollY: Int,
    ) {
        if (scrollY <= 0) return
        prefs(context).edit()
            .putInt(key(spec, "scroll"), scrollY)
            .putString(key(spec, "scroll_url"), pageUrl.substringBefore('#'))
            .putLong(key(spec, "scroll_ts"), System.currentTimeMillis())
            .apply()
    }

    /** Draft for exactly this page URL, or null. Never auto-sent. */
    fun loadDraft(context: Context, spec: AndroidAccountSessionSpec, pageUrl: String): String? {
        val p = prefs(context)
        if (p.getString(key(spec, "draft_url"), null) != pageUrl.substringBefore('#')) return null
        val ts = p.getLong(key(spec, "draft_ts"), 0L)
        if (ts <= 0L || System.currentTimeMillis() - ts > DRAFT_TTL_MS) return null
        return p.getString(key(spec, "draft"), null)?.takeIf { it.isNotEmpty() }
    }

    fun loadScroll(context: Context, spec: AndroidAccountSessionSpec, pageUrl: String): Int {
        val p = prefs(context)
        if (p.getString(key(spec, "scroll_url"), null) != pageUrl.substringBefore('#')) return 0
        val ts = p.getLong(key(spec, "scroll_ts"), 0L)
        if (ts > 0L && System.currentTimeMillis() - ts > DRAFT_TTL_MS) return 0
        return p.getInt(key(spec, "scroll"), 0).coerceAtLeast(0)
    }

    /**
     * Persist the minimal spec for process-death recovery. Accounts
     * behind a proxy are never persisted: reopening them without the
     * proxy would leak the direct egress, so those keep the old
     * bounce-to-list behaviour. Scripts (timezone / desktop bridge)
     * are not persisted either; the recovered page loads without
     * them, which is a degradation, not a session loss.
     */
    fun saveSpec(context: Context, spec: AndroidAccountSessionSpec) {
        val editor = prefs(context).edit()
        if (!spec.proxyUrl.isNullOrBlank()) {
            editor.remove(key(spec, "spec")).apply()
            return
        }
        val hosts = JSONArray()
        spec.allowedHosts.forEach { hosts.put(it) }
        val json = org.json.JSONObject().apply {
            put("providerName", spec.providerName)
            put("alias", spec.alias)
            put("entryUrl", spec.entryUrl)
            put("allowedHosts", hosts)
        }
        editor.putString(key(spec, "spec"), json.toString()).apply()
    }

    fun loadSpec(context: Context, providerId: String, uuid: String): AndroidAccountSessionSpec? {
        val raw = prefs(context).getString(key(providerId, uuid, "spec"), null) ?: return null
        return runCatching {
            val json = org.json.JSONObject(raw)
            val hostsJson = json.optJSONArray("allowedHosts") ?: JSONArray()
            val hosts = (0 until hostsJson.length()).mapNotNull { hostsJson.optString(it) }
                .filter { it.isNotBlank() }
            val entryUrl = json.optString("entryUrl")
            if (entryUrl.isBlank() || hosts.isEmpty()) return null
            AndroidAccountSessionSpec(
                providerId = providerId,
                providerName = json.optString("providerName", providerId),
                uuid = uuid,
                alias = json.optString("alias", ""),
                autoAlias = false,
                entryUrl = entryUrl,
                allowedHosts = hosts,
                // Rust switchSeq restarts from 1 in a fresh process;
                // a restored spec must not claim a higher sequence or
                // the next real open would be rejected as stale.
                switchSeq = 0L,
                viewInstanceId = 0L,
                isColdStart = true,
            )
        }.getOrNull()
    }
}
