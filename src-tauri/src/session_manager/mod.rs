use crate::group_transport;
use crate::group_transport::ResolvedMemberTransport;
use crate::note_agent;
use crate::platform::{self, current_platform_name, ProxyTestResult};
use crate::providers::{
  all_provider_infos, classify_top_level_url, google_login_is_internal,
  is_cookie_only_blocked_url, is_login_related_url,
  resolve_provider,
  NavigationDecision, ProviderId, ProviderInfo, ProviderSpec,
};
#[cfg(desktop)]
use crate::site_adapters::SiteAdapterConfig;
use crate::site_adapters::{self, SiteAdaptersSnapshot};
use crate::storage::GroupChatMessage;
use crate::storage::GroupThreadBinding;
#[cfg(desktop)]
use crate::storage::DirectApprovalOption;
use crate::storage::{
  base_account_key, cue_role_uid_from_key, detect_conflicts, format_cue_role_uuid,
  load_or_migrate_store, normalize_idle_reclaim_mins, normalize_max_warm_desktop_views,
  normalize_reply_sound_preset, normalize_ui_zoom_percent, normalize_uuid, now_ms,
  validate_custom_avatar_url,
  parse_cue_role_uuid, AccountKey, AccountRecord, AccountStorage, AccountsStoreFile,
  AiNoteActionKind, AiNoteActionRecord, AiNoteActionStatus, AppSettings, AuthState,
  CloudSyncProvider, ConflictItem, CueDirectChatRecord, CustomProviderRecord,
  DirectApprovalRequest, DirectChatTopic, ExternalAgentKind, ExternalAgentRecord, GroupAttachment,
  GroupChatRecord, GroupMediaAttachment, GroupMemberRole, GroupRelayTemplate,
  GroupRelayTemplateStep, GroupReplyStatus, GroupReplyTask, GroupSharedSkill, GroupTaskCard,
  GroupTaskCardStatus, GroupTaskKind, GroupWorkflowMode, MAX_GROUP_RELAY_HOPS, MessageWrites,
  NoteRecord, PromptTemplate, ProxyPool, QuotaDetail, SubscriptionNode, TaskDeliverable,
};
#[cfg_attr(not(desktop), allow(unused_imports))]
use serde::{Deserialize, Serialize};
#[cfg(desktop)]
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

pub const APP_TITLE: &str = "智能组织引擎";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthRecheck {
  ConclusiveExpired,
  VerifiedOk,
  Blocked,
}
const MAX_GROUP_MEMBERS: usize = 30;
const BROWSER_LOGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
const REVIEW_INLINE_CHAR_LIMIT: usize = 1200;
const REVIEW_FALLBACK_CHAR_LIMIT: usize = 4500;
#[cfg_attr(not(desktop), allow(dead_code))]
const AUTO_ROUTE_STICKY_MAX_USED_PCT: u8 = 85;
#[cfg_attr(not(desktop), allow(dead_code))]
const AUTO_ROUTE_COOLDOWN_MS: u64 = 120_000;
const LEFT_PANE_WIDTH: f64 = 340.0;
/// Muse/Hark protocol auth verdicts (401 / ok=false) are not a
/// one-vote logout: a single verdict only downgrades the account
/// to Unknown (pending confirmation, lightweight stage kept), and
/// LoggedOut requires a second verdict at least this far after
/// the first, so a burst of background triggers (sync pull +
/// keepalive + reload) sharing one stale/rotating cookie cannot
/// confirm itself.
const MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS: u64 = 90_000;
/// A session verified this recently is stronger evidence than a
/// protocol verdict: confirming its logout needs verdicts spread
/// over the longer separation below (cookie-rotation races and
/// sync propagation settle well inside it). The account sits in
/// Unknown (grey, not green) meanwhile, so this never shows a
/// long false green.
const MUSE_HARK_AUTH_RECENT_VERIFIED_MS: u64 = 30 * 60_000;
const MUSE_HARK_AUTH_RECENT_SEPARATION_MS: u64 = 10 * 60_000;
/// Delayed confirmation re-probe after a pending verdict, and
/// the cap on chained re-probes (generation deferral / recent
/// verification). After the cap, the next background trigger
/// (keepalive, silent sync, opening the account, post-reply
/// quota refresh) resumes confirmation.
const MUSE_HARK_AUTH_REPROBE_DELAY_MS: u64 = 120_000;
const MUSE_HARK_AUTH_REPROBE_MAX: u8 = 20;

/// Consecutive conclusive protocol logged-out verdicts for one
/// Muse/Hark account awaiting confirmation. In-memory only: the
/// persisted Unknown state survives a restart and keepalive /
/// silent-sync / account-open probes restart confirmation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MuseHarkAuthStreak {
  pub(crate) count: u8,
  pub(crate) first_ms: u64,
  pub(crate) reprobes_scheduled: u8,
  /// Dedupes chained confirmation re-probes from burst triggers.
  pub(crate) reprobe_not_before_ms: u64,
}

/// Outcome of the Muse/Hark logged-out verdict gate: fall
/// through to the LoggedOut flip, or the verdict was handled as
/// pending confirmation (snapshot to emit, if state changed).
pub(crate) enum MuseHarkVerdict {
  FlipAllowed,
  Handled(Option<ManagerSnapshot>),
}
#[cfg_attr(not(desktop), allow(dead_code))]
const DESKTOP_WEBVIEW_TOP_OFFSET: f64 = 52.0;
#[cfg(desktop)]
const DESKTOP_RIGHT_DRAWER_WIDTH: f64 = 258.0;
#[cfg(desktop)]
// Slim desktop build: at most 3 group members drive a WebView at once
// (was 6). Extra WebView members queue on this semaphore instead of
// spawning more WebView2 process groups. This is the inner gate; the
// total turn gate below additionally caps protocol/external turns.
const GROUP_MAX_CONCURRENT_WORKERS: usize = 3;
/// Desktop group-chat total turn gate: protocol + WebView + external member
/// turns share this budget so a large group cannot saturate the PC with
/// parallel streaming/polling/state updates. Mobile is ungated.
///
/// 6 (was 3): protocol/external turns are plain HTTP streaming / API calls
/// with no WebView process group, and mobile already runs them ungated, so
/// capping them at the WebView budget only serialized cheap members behind
/// slow ones. The expensive resource stays capped separately by
/// GROUP_MAX_CONCURRENT_WORKERS (3 WebViews, unchanged), so at most 3 of
/// these 6 turns can drive a WebView at once. Per-provider burst risk is
/// bounded elsewhere (e.g. the Muse VM-lease gate of 3, per-account member
/// locks); distinct members are distinct accounts/providers.
#[cfg(desktop)]
const GROUP_DESKTOP_MAX_CONCURRENT_TURNS: usize = 6;
/// Per-member dispatch stagger. Desktop was 800ms x order index, so the
/// 10th member of a group started 7.2s late even when a turn slot was
/// free. 150ms still spreads the simultaneous send/layout burst (and the
/// turn gate queues anything beyond the concurrency cap anyway); capping
/// the steps keeps late members from accumulating pure delay after early
/// members finish fast. Mobile keeps its existing 40ms.
const GROUP_DISPATCH_STAGGER_MS: u64 = if cfg!(desktop) { 150 } else { 40 };
const GROUP_DISPATCH_STAGGER_MAX_STEPS: usize = 5;

fn group_dispatch_stagger_ms(order_idx: usize) -> u64 {
  (order_idx.min(GROUP_DISPATCH_STAGGER_MAX_STEPS) as u64) * GROUP_DISPATCH_STAGGER_MS
}

mod webview_scripts;
use webview_scripts::*;

mod accounts_proxy;
mod auth_providers;
mod bridges_im;
mod cloud_sync;
mod direct_chat;
#[cfg(has_local_extensions)]
pub(crate) use direct_chat::ResolvedBrainTarget;
mod group_chat;
mod keepalive;
mod group_execution;
mod media_cache;
mod notes_desktop_tools;
mod webview_lifecycle;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountPageError {
  pub provider_id: ProviderId,
  pub uuid: String,
  pub message: String,
}

#[cfg(desktop)]
#[cfg_attr(not(has_local_extensions), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopWebviewRectSpec {
  pub provider_id: String,
  pub uuid: String,
  pub x: f64,
  pub y: f64,
  pub width: f64,
  pub height: f64,
  #[serde(default)]
  pub zoom_percent: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagerSnapshot {
  pub platform: &'static str,
  pub providers: Vec<ProviderInfo>,
  pub accounts: Vec<AccountRecord>,
  pub selected_provider_id: ProviderId,
  pub active_account: Option<AccountKey>,
  pub switching_account: Option<AccountKey>,
  pub warm_accounts: Vec<AccountKey>,
  pub last_committed: Option<AccountKey>,
  pub pending_cleanup: Vec<AccountKey>,
  pub conflicts: Vec<ConflictItem>,
  pub notice: Option<String>,
  pub modal_active: bool,
  pub settings: AppSettings,
  pub global_shortcut_active: bool,
  pub global_shortcut_error: Option<String>,
  pub group_chats: Vec<GroupChatRecord>,
  pub history_starts: HashMap<String, usize>,
  pub active_group_id: Option<String>,
  pub external_agents: Vec<ExternalAgentRecord>,
  pub cue_direct_chats: Vec<CueDirectChatRecord>,
  pub proxy_pools: Vec<ProxyPool>,
  pub account_errors: Vec<AccountPageError>,
  pub cue_browser_waiting_uuid: Option<String>,
  pub hark_browser_waiting_uuid: Option<String>,
  #[serde(default)]
  pub dot_browser_waiting_uuid: Option<String>,
  #[serde(default)]
  pub dot_oauth_authorize_url: Option<String>,
  pub official_relay_url: Option<String>,
  pub official_server_url: Option<String>,
  #[serde(default)]
  pub protocol_capture_enabled: bool,
  #[serde(default)]
  pub custom_providers: Vec<CustomProviderRecord>,
  #[serde(default)]
  pub prompt_templates: Vec<PromptTemplate>,
  #[serde(default)]
  pub notes: Vec<NoteRecord>,
  #[serde(default)]
  pub self_hosted_sync_status: crate::self_hosted_sync::SelfHostedSyncStatus,
  #[serde(default)]
  pub local_device_id: String,
  #[serde(default)]
  pub local_device_name: String,
  #[serde(default)]
  pub remote_hosts: Vec<crate::storage::RemoteHostPresence>,
  #[serde(default)]
  pub remote_control_sync_allowed: bool,
  #[serde(default)]
  pub cloud_account: crate::storage::CloudAccountSnapshot,
  #[serde(default)]
  pub app_lock: crate::app_lock::AppLockStatus,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPoolNodeTestResult {
  #[serde(skip_serializing_if = "Option::is_none")]
  pub node_id: Option<String>,
  pub proxy: String,
  pub ok: bool,
  pub latency_ms: u64,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProxyHealthResult {
  pub provider_id: ProviderId,
  pub uuid: String,
  pub configured: bool,
  pub ok: bool,
  pub latency_ms: Option<u64>,
  pub message: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub route_label: Option<String>,
}

#[cfg(desktop)]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadNoticeEvent {
  pub id: u64,
  pub filename: String,
  pub status: &'static str,
  pub error: Option<String>,
}

#[cfg(desktop)]
struct WarmDesktopEntry {
  account_key: AccountKey,
  view_instance_id: u64,
  webview_label: String,
  popup_label: Option<String>,
  paint_ready: bool,
  readiness: tokio::sync::watch::Sender<Result<bool, String>>,
  staged_painted: bool,
  navigation_reached: bool,
  load_gen: Arc<AtomicU64>,
  last_url: Option<Url>,
  captured_identity_hint: Option<String>,
  watcher_running: bool,
  probe_notify: Arc<tokio::sync::Notify>,
  last_used_ms: u64,
  alive_flag: Arc<AtomicBool>,
  suspended: Arc<AtomicBool>,
}

struct ActiveSessionSlot {
  account_key: AccountKey,
  view_instance_id: u64,
  #[cfg_attr(desktop, allow(dead_code))]
  switch_seq: u64,
  committed: bool,
}

/// Sync-merged mode/auth for the account currently on stage.
/// The live session keeps presenting the pinned (pre-sync)
/// lightweight/auth values; this stash takes effect when the
/// user leaves the account or a deferred sync reload fires.
#[derive(Debug, Clone)]
pub(super) struct PendingSyncSessionState {
  pub(super) lightweight_chat: bool,
  pub(super) mode_updated_at_ms: u64,
  pub(super) auth_state: AuthState,
}

/// One coalesced sync-triggered desktop reload. Repeated syncs
/// for the same account merge into a single entry instead of
/// tearing the WebView down per bundle.
#[derive(Debug, Clone)]
pub(super) struct PendingSyncReload {
  pub(super) first_queued_ms: u64,
  pub(super) last_queued_ms: u64,
  pub(super) attempts: u8,
}

#[cfg_attr(not(desktop), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AccountQuotaEval {
  depleted: bool,
  sticky_ok: bool,
  tier: u8,
  effective_used_pct: u8,
}

#[cfg_attr(not(desktop), allow(dead_code))]
fn is_quota_value_depleted(val: &str) -> bool {
  val.contains("用尽")
    || val.contains("耗尽")
    || val.contains("DEPLETED")
    || val.contains("剩余 0")
    || val.contains("剩余0")
}

#[cfg_attr(not(desktop), allow(dead_code))]
fn is_quota_value_low(val: &str) -> bool {
  val.contains("偏低") || val.contains("LOW")
}

#[cfg_attr(not(desktop), allow(dead_code))]
fn evaluate_account_quota(acc: &AccountRecord) -> AccountQuotaEval {
  if let Some(d) = &acc.quota_detail {
    let plan_used = d.plan_used_percent.map(|p| p.min(100));
    let plan_val = d.plan_value.as_str();
    let plan_depleted = plan_used.is_some_and(|p| p >= 100) || is_quota_value_depleted(plan_val);
    let plan_low = !plan_depleted
      && (plan_used.is_some_and(|p| p >= AUTO_ROUTE_STICKY_MAX_USED_PCT)
        || is_quota_value_low(plan_val));

    let has_extra = d.extra_label.is_some()
      || d.extra_value.is_some()
      || d.extra_used_percent.is_some();
    let extra_used = d.extra_used_percent.map(|p| p.min(100));
    let extra_val = d.extra_value.as_deref().unwrap_or("");
    let extra_depleted = has_extra
      && (extra_used.is_some_and(|p| p >= 100) || is_quota_value_depleted(extra_val));
    let extra_low = has_extra
      && !extra_depleted
      && (extra_used.is_some_and(|p| p >= AUTO_ROUTE_STICKY_MAX_USED_PCT)
        || is_quota_value_low(extra_val));
    let extra_is_cap = d.extra_label.as_deref().is_some_and(|lbl| {
      let lower = lbl.to_ascii_lowercase();
      lbl.contains('月')
        || lbl.contains('周')
        || lower.contains("monthly")
        || lower.contains("weekly")
    });

    if extra_is_cap {
      if plan_depleted || extra_depleted {
        return AccountQuotaEval {
          depleted: true,
          sticky_ok: false,
          tier: 4,
          effective_used_pct: 100,
        };
      }
      let effective_used_pct = plan_used.unwrap_or(0).max(extra_used.unwrap_or(0));
      let low = plan_low || extra_low;
      return AccountQuotaEval {
        depleted: false,
        sticky_ok: !low,
        tier: if low { 1 } else { 0 },
        effective_used_pct,
      };
    }

    if plan_depleted {
      if !has_extra || extra_depleted {
        return AccountQuotaEval {
          depleted: true,
          sticky_ok: false,
          tier: 4,
          effective_used_pct: 100,
        };
      }
      return AccountQuotaEval {
        depleted: false,
        sticky_ok: !extra_low,
        tier: if extra_low { 2 } else { 1 },
        effective_used_pct: extra_used.unwrap_or(if extra_low { 90 } else { 50 }),
      };
    }

    let sticky_ok = !plan_low;
    let effective_used_pct = plan_used.unwrap_or(if plan_low { 90 } else { 50 });
    return AccountQuotaEval {
      depleted: false,
      sticky_ok,
      tier: if plan_low { 1 } else { 0 },
      effective_used_pct,
    };
  }

  if let Some(rem) = acc.quota_percent {
    let used = 100u8.saturating_sub(rem.min(100));
    if used >= 100 || acc.quota_text.as_deref().is_some_and(is_quota_value_depleted) {
      return AccountQuotaEval {
        depleted: true,
        sticky_ok: false,
        tier: 4,
        effective_used_pct: 100,
      };
    }
    let low = used >= AUTO_ROUTE_STICKY_MAX_USED_PCT
      || acc.quota_text.as_deref().is_some_and(is_quota_value_low);
    return AccountQuotaEval {
      depleted: false,
      sticky_ok: !low,
      tier: if low { 1 } else { 0 },
      effective_used_pct: used,
    };
  }

  if let Some(txt) = acc.quota_text.as_deref() {
    if is_quota_value_depleted(txt) {
      return AccountQuotaEval {
        depleted: true,
        sticky_ok: false,
        tier: 4,
        effective_used_pct: 100,
      };
    }
    if is_quota_value_low(txt) {
      return AccountQuotaEval {
        depleted: false,
        sticky_ok: false,
        tier: 1,
        effective_used_pct: 90,
      };
    }
  }

  AccountQuotaEval {
    depleted: false,
    sticky_ok: true,
    tier: 3,
    effective_used_pct: 50,
  }
}

/// Human notice for a non-critical `last_committed` write failure: the
/// account still opens, the in-memory value is kept, and the pending
/// persist retry rewrites it in the background. The raw storage error
/// goes to logs/persist-errors.log (sanitized), never to the toast,
/// where it was truncated and gone in seconds.
pub(crate) const LAST_COMMITTED_PERSIST_NOTICE: &str =
  "账号已打开，但本地记录保存失败，正在重试；若持续出现请检查磁盘空间";
const PERSIST_RETRY_NOTICE: &str = "本地记录保存失败，正在重试；若持续出现请检查磁盘空间";

fn is_persist_failure_notice(notice: &str) -> bool {
  notice == LAST_COMMITTED_PERSIST_NOTICE || notice == PERSIST_RETRY_NOTICE
}

/// Coarse category for the persist error log, so failures can be told
/// apart (disk full vs locked vs constraint) at a glance.
fn persist_error_category(error: &str) -> &'static str {
  let lower = error.to_ascii_lowercase();
  if lower.contains("disk is full") || lower.contains("no space") || error.contains("空间不足") {
    "disk_full"
  } else if lower.contains("locked") || lower.contains("busy") {
    "locked"
  } else if lower.contains("readonly")
    || lower.contains("read-only")
    || lower.contains("permission")
    || lower.contains("access is denied")
  {
    "readonly_or_permission"
  } else if lower.contains("constraint") {
    "constraint"
  } else if lower.contains("malformed")
    || lower.contains("corrupt")
    || lower.contains("not a database")
  {
    "corrupt"
  } else if lower.contains("disk i/o") || lower.contains("i/o error") {
    "io"
  } else if error.contains("序列化") {
    "serialization"
  } else if error.contains("本地存储不可用")
    || error.contains("数据库状态异常")
    || error.contains("无法加载本地账号数据")
  {
    "storage_unavailable"
  } else {
    "other"
  }
}

/// Sanitize a storage error for the local persist log: keep the error
/// wording and table/column names (e.g. `UNIQUE constraint failed:
/// accounts.uuid`), but never cookie/token/secret values, URLs, or
/// full filesystem paths (only a known data-file basename survives).
fn sanitize_persist_error(error: &str) -> String {
  fn redact_path(token: &str) -> String {
    let base = token.rsplit(['/', '\\']).next().unwrap_or("");
    let base = base.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
    if matches!(base, "accounts.db" | "accounts.json" | "accounts.json.bak")
      || base.ends_with(".db")
      || base.ends_with(".json")
    {
      format!("<path>/{base}")
    } else {
      "<path>".to_string()
    }
  }

  let cleaned: String = error
    .chars()
    .map(|c| if c.is_control() { ' ' } else { c })
    .collect();
  let mut out: Vec<String> = Vec::new();
  // Value following a bare `cookie:` / `authorization:` / `Bearer`
  // marker is a credential even when it is short.
  let mut redact_next = false;
  for token in cleaned.split_whitespace() {
    if redact_next {
      redact_next = false;
      out.push("<redacted>".to_string());
      continue;
    }
    let lower = token.to_ascii_lowercase();
    let bare_key = lower.trim_end_matches([':', '=']);
    if matches!(
      bare_key,
      "cookie" | "token" | "password" | "secret" | "authorization" | "bearer" | "session" | "auth"
    ) {
      redact_next = true;
      out.push(token.to_string());
      continue;
    }
    if let Some(sep) = token.find(['=', ':']) {
      let key = lower[..sep].trim_matches(|c| matches!(c, '"' | '\''));
      // Substring match: cookie names are arbitrary (sessionid,
      // auth_token, ...), and over-redacting a log word is harmless.
      if [
        "cookie",
        "token",
        "password",
        "secret",
        "authorization",
        "api_key",
        "apikey",
        "session",
        "auth",
        "credential",
      ]
      .iter()
      .any(|needle| key.contains(needle))
      {
        out.push(format!("{}=<redacted>", &token[..sep]));
        continue;
      }
      let value = &token[sep + 1..];
      if value.starts_with("//") {
        out.push(format!("{}=<url>", &token[..sep]));
        continue;
      }
      if value.len() > 4 && (value.contains('/') || value.contains('\\')) {
        out.push(format!("{}={}", &token[..sep], redact_path(value)));
        continue;
      }
    }
    if token.contains("://") {
      out.push("<url>".to_string());
      continue;
    }
    if token.len() > 4 && (token.contains('/') || token.contains('\\')) {
      out.push(redact_path(token));
      continue;
    }
    let core = token.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']'));
    if core.len() >= 32
      && core
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '='))
      && core.chars().any(|c| c.is_ascii_digit())
    {
      out.push("<redacted>".to_string());
      continue;
    }
    out.push(token.to_string());
  }
  out.join(" ").chars().take(2000).collect()
}

/// Append one sanitized persist failure to logs/persist-errors.log
/// (same rotation shape as auth-events.log). Best-effort: when the
/// disk itself is full this write fails too and is silently dropped;
/// the human notice still tells the user what to check.
fn append_persist_error_log(
  app_data_dir: &Path,
  context: &str,
  key: Option<&AccountKey>,
  error: &str,
) {
  use std::io::Write as _;
  const PERSIST_LOG_MAX_BYTES: u64 = 1024 * 1024;
  let log_dir = app_data_dir.join("logs");
  if std::fs::create_dir_all(&log_dir).is_err() {
    return;
  }
  let log_path = log_dir.join("persist-errors.log");
  if let Ok(meta) = std::fs::metadata(&log_path) {
    if meta.len() > PERSIST_LOG_MAX_BYTES {
      let rotated = log_dir.join("persist-errors.log.1");
      let _ = std::fs::remove_file(&rotated);
      let _ = std::fs::rename(&log_path, &rotated);
    }
  }
  if let Ok(mut file) = std::fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(&log_path)
  {
    let (provider, uuid) = match key {
      Some(key) => (key.provider_id.as_str(), key.uuid.as_str()),
      None => ("-", "-"),
    };
    let _ = writeln!(
      file,
      "{} {} {} {} {} {}",
      now_ms(),
      context,
      provider,
      uuid,
      persist_error_category(error),
      sanitize_persist_error(error)
    );
  }
}

impl InnerState {
  #[cfg(desktop)]
  fn should_apply_webview_bounds(&self, label: &str, rect: (i32, i32, u32, u32)) -> bool {
    let mut cache = self.desktop_layout_cache.lock().unwrap_or_else(|e| e.into_inner());
    let next = Some(rect);
    if cache.get(label) == Some(&next) {
      false
    } else {
      cache.insert(label.to_string(), next);
      true
    }
  }

  #[cfg(desktop)]
  fn should_hide_webview(&self, label: &str) -> bool {
    let mut cache = self.desktop_layout_cache.lock().unwrap_or_else(|e| e.into_inner());
    if cache.get(label) == Some(&None) {
      false
    } else {
      cache.insert(label.to_string(), None);
      true
    }
  }

  #[cfg(desktop)]
  pub(crate) fn invalidate_webview_layout_cache(&self, label: &str) {
    let mut cache = self.desktop_layout_cache.lock().unwrap_or_else(|e| e.into_inner());
    cache.remove(label);
    let mut zcache = self.desktop_extra_zoom_cache.lock().unwrap_or_else(|e| e.into_inner());
    zcache.remove(label);
  }

  #[cfg(desktop)]
  fn should_apply_extra_zoom(&self, label: &str, target_zoom: f64, base_zoom: f64) -> bool {
    let mut cache = self.desktop_extra_zoom_cache.lock().unwrap_or_else(|e| e.into_inner());
    let prev = cache.get(label).copied().unwrap_or(base_zoom);
    if (prev - target_zoom).abs() <= 0.001 {
      false
    } else {
      if (target_zoom - base_zoom).abs() <= 0.001 {
        cache.remove(label);
      } else {
        cache.insert(label.to_string(), target_zoom);
      }
      true
    }
  }

  #[cfg(desktop)]
  fn take_reset_extra_zoom(&self, label: &str, base_zoom: f64) -> bool {
    let mut cache = self.desktop_extra_zoom_cache.lock().unwrap_or_else(|e| e.into_inner());
    cache
      .remove(label)
      .is_some_and(|prev| (prev - base_zoom).abs() > 0.001)
  }

  #[cfg(desktop)]
  pub(crate) fn record_extra_zoom_cache(&self, label: &str, applied_zoom: f64, base_zoom: f64) {
    let mut cache = self.desktop_extra_zoom_cache.lock().unwrap_or_else(|e| e.into_inner());
    if (applied_zoom - base_zoom).abs() <= 0.001 {
      cache.remove(label);
    } else {
      cache.insert(label.to_string(), applied_zoom);
    }
  }

  #[cfg(desktop)]
  pub(crate) fn clear_extra_zoom_cache(&self) {
    let mut cache = self.desktop_extra_zoom_cache.lock().unwrap_or_else(|e| e.into_inner());
    cache.clear();
  }

  pub(crate) fn persist(&mut self) -> Result<(), String> {
    let result = self.storage.save(&mut self.store, MessageWrites::All);
    if result.is_ok() {
      // A full immediate save also covers any pending save.
      self.pending_persist = false;
      self.pending_persist_all = false;
      self.last_persist_ms = now_ms();
      if self.notice.as_deref().is_some_and(is_persist_failure_notice) {
        self.notice = None;
      }
    }
    result
  }

  pub(crate) fn persist_metadata(&mut self) -> Result<(), String> {
    let result = self.storage.save(&mut self.store, MessageWrites::Unchanged);
    if result.is_ok() {
      self.last_persist_ms = now_ms();
    }
    result
  }

  /// Record `last_committed` for an account that is opening. This is a
  /// non-critical convenience field (which account to restore next
  /// launch), so a write failure must never block or roll back opening
  /// the account: keep the in-memory value, mark the save pending for
  /// the background retry (the same pending/flush mechanism as
  /// persist_or_notify), log the sanitized error locally, and surface
  /// a human notice instead of the raw storage error. Callers proceed
  /// with the open exactly as on success.
  pub(crate) fn commit_last_committed(&mut self, key: &AccountKey) {
    self.store.last_committed = Some(key.clone());
    if let Err(error) = self.persist_metadata() {
      self.note_last_committed_persist_failure(key, &error);
    }
  }

  fn note_last_committed_persist_failure(&mut self, key: &AccountKey, error: &str) {
    append_persist_error_log(&self.app_data_dir, "last_committed", Some(key), error);
    // Metadata-only pending: the flush retry saves MessageWrites::
    // Unchanged, which covers last_committed. A pending full save
    // already queued (pending_persist_all) is left untouched.
    self.pending_persist = true;
    self.last_persist_ms = now_ms();
    self.notice = Some(LAST_COMMITTED_PERSIST_NOTICE.to_string());
  }

  fn persist_message(&mut self, id: &str) -> Result<(), String> {
    let result = self.storage.save(&mut self.store, MessageWrites::Only(id));
    if result.is_ok() {
      self.last_persist_ms = now_ms();
    }
    result
  }

  fn persist_or_notify(&mut self, changes: MessageWrites<'_>) {
    #[cfg(desktop)]
    {
      // Coalesce bursts (group-chat member state transitions, quota
      // probes): at most one save per 400ms from this path; the deferred
      // save is flushed by the background task in run_startup_tasks and on
      // app exit. Crash window is therefore <400ms of metadata/message
      // state, the same order as the previous synchronous path losing an
      // in-flight turn.
      let now = now_ms();
      if self.last_persist_ms != 0 && now.saturating_sub(self.last_persist_ms) < 400 {
        self.pending_persist = true;
        if matches!(changes, MessageWrites::All | MessageWrites::Only(_)) {
          self.pending_persist_all = true;
        }
        return;
      }
      self.last_persist_ms = now;
      self.pending_persist = false;
      self.pending_persist_all = false;
    }
    if let Err(error) = self.storage.save(&mut self.store, changes) {
      append_persist_error_log(&self.app_data_dir, "persist_or_notify", None, &error);
      self.notice = Some(error);
      // Keep the change pending so the background flush retries it
      // instead of silently dropping it (exit would lose it for good).
      // All platforms: mobile has the same background flush now.
      self.pending_persist = true;
      self.last_persist_ms = now_ms();
      if matches!(changes, MessageWrites::All | MessageWrites::Only(_)) {
        self.pending_persist_all = true;
      }
    }
  }

  pub(crate) fn flush_pending_persist(&mut self) {
    if !self.pending_persist {
      return;
    }
    self.pending_persist = false;
    let all = std::mem::take(&mut self.pending_persist_all);
    self.last_persist_ms = now_ms();
    let changes = if all { MessageWrites::All } else { MessageWrites::Unchanged };
    match self.storage.save(&mut self.store, changes) {
      Ok(()) => {
        // Recovered: drop our own failure notice so it does not linger
        // as if saving were still broken. Other notices stay untouched.
        if self.notice.as_deref().is_some_and(is_persist_failure_notice) {
          self.notice = None;
        }
      }
      Err(error) => {
        append_persist_error_log(&self.app_data_dir, "pending_retry", None, &error);
        // Keep an existing human persist notice stable instead of
        // replacing it with the raw error on every retry; the
        // sanitized error is in logs/persist-errors.log.
        if !self.notice.as_deref().is_some_and(is_persist_failure_notice) {
          self.notice = Some(PERSIST_RETRY_NOTICE.to_string());
        }
        // Stay pending: the background flush retries until the save
        // succeeds (last_persist_ms above paces retries).
        self.pending_persist = true;
        self.pending_persist_all = all;
      }
    }
  }
}

pub(crate) struct InnerState {
  storage: AccountStorage,
  pub(crate) app_data_dir: PathBuf,
  pub(crate) store: AccountsStoreFile,
  conflicts: Vec<ConflictItem>,
  selected_provider_id: ProviderId,
  active_slot: Option<ActiveSessionSlot>,
  last_active_per_provider: HashMap<ProviderId, AccountKey>,
  #[cfg(desktop)]
  warm_pool: HashMap<AccountKey, WarmDesktopEntry>,
  #[cfg(desktop)]
  prewarm_failed: HashSet<AccountKey>,
  #[cfg(desktop)]
  cookie_checked_at: HashMap<AccountKey, u64>,
  #[cfg(desktop)]
  in_flight_group_members: HashMap<AccountKey, usize>,
  in_flight_protocol_muse: HashMap<AccountKey, usize>,
  recent_muse_activity_ms: HashMap<AccountKey, u64>,
  group_context_synced: HashMap<(String, AccountKey), (u64, u64)>,
  group_member_context_ids: HashMap<(String, AccountKey), HashSet<String>>,
  group_member_locks: HashMap<AccountKey, Arc<tokio::sync::Mutex<()>>>,
  group_commander_locks: HashMap<(String, String), std::sync::Weak<tokio::sync::Mutex<()>>>,
  #[cfg_attr(not(desktop), allow(dead_code))]
  group_channel_last_account: HashMap<(String, ProviderId), AccountKey>,
  #[cfg_attr(not(desktop), allow(dead_code))]
  account_last_assigned_ms: HashMap<AccountKey, u64>,
  #[cfg_attr(not(desktop), allow(dead_code))]
  account_cooldown_until_ms: HashMap<AccountKey, u64>,
  account_page_errors: HashMap<AccountKey, String>,
  /// (eligible, recorded_at_ms) from the desktop probe watcher.
  manual_confirm_eligible: HashMap<AccountKey, (bool, u64)>,
  keepalive_last_probe_ms: HashMap<AccountKey, u64>,
  cookie_identity_hints: HashMap<AccountKey, String>,
  recent_synced_cookie_keys: HashMap<AccountKey, u64>,
  /// Deferred sync mode/auth for the on-stage account (see
  /// PendingSyncSessionState); applied on leave / deferred reload.
  sync_pending_session: HashMap<AccountKey, PendingSyncSessionState>,
  /// Coalesced sync-triggered reloads awaiting an idle moment.
  #[cfg_attr(not(desktop), allow(dead_code))]
  sync_reload_pending: HashMap<AccountKey, PendingSyncReload>,
  /// Warm entries closed by sync; next open rebuilds fresh
  /// instead of reusing a page built on the old login state.
  #[cfg(desktop)]
  sync_stale_warm: HashSet<AccountKey>,
  /// Consecutive conclusive logged-out verdicts for Gemini from
  /// bypass paths (protocol/group/silent sync); two required.
  gemini_logged_out_streak: HashMap<AccountKey, u8>,
  /// Muse/Hark protocol logged-out verdicts awaiting a separated
  /// confirmation verdict before flipping to LoggedOut.
  muse_hark_logged_out_streak: HashMap<AccountKey, MuseHarkAuthStreak>,
  /// view_instance_ids whose Gemini accounts.google.com navigation
  /// was already blocked once (one-shot latch per WebView instance
  /// so nav + page-load + popup callbacks cannot re-fire the
  /// logged-out marking / Cookie-card signal repeatedly).
  cookie_only_blocked_vids: HashSet<u64>,
  cue_browser_waiting_uuid: Option<String>,
  hark_browser_waiting_uuid: Option<String>,
  dot_browser_waiting_uuid: Option<String>,
  dot_oauth_authorize_url: Option<String>,
  xiaodou_pending_clear: HashSet<AccountKey>,
  xiaodou_sms_pre_cookies: HashMap<String, Vec<platform::ImportedCookieSpec>>,
  pub(crate) notice: Option<String>,
  modal_active: bool,
  /// App PIN lock state mirrored from `AppLock` (authoritative there);
  /// drives stage hiding in `apply_desktop_layout_locked` and snapshot
  /// redaction in `snapshot_from_locked`. Never reuse `modal_active`.
  app_locked: bool,
  app_lock_status: crate::app_lock::AppLockStatus,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_drawer_open: bool,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_left_pane_width: f64,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_top_offset: f64,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_right_inset: f64,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_bottom_inset: f64,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_css_zoom_x: f64,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_css_zoom_y: f64,
  #[cfg(desktop)]
  #[cfg_attr(not(has_local_extensions), allow(dead_code))]
  desktop_extra_webviews: Vec<(AccountKey, f64, f64, f64, f64, Option<f64>)>,
  #[cfg(desktop)]
  #[cfg_attr(not(has_local_extensions), allow(dead_code))]
  desktop_extra_blocked: bool,
  #[cfg(desktop)]
  desktop_layout_cache: std::sync::Mutex<HashMap<String, Option<(i32, i32, u32, u32)>>>,
  #[cfg(desktop)]
  desktop_extra_zoom_cache: std::sync::Mutex<HashMap<String, f64>>,
  global_shortcut_active: bool,
  global_shortcut_error: Option<String>,
  active_group_id: Option<String>,
  lan_sync_cancel: Option<tokio::sync::oneshot::Sender<()>>,
  active_relay_drop: Option<crate::sync_bundle::ActiveRelayDrop>,
  pending_open_urls: HashMap<AccountKey, String>,
  protocol_capture_enabled: bool,
  self_hosted_sync_status: crate::self_hosted_sync::SelfHostedSyncStatus,
  pub(crate) remote_hosts: HashMap<String, crate::storage::RemoteHostPresence>,
  last_direct_stream_push_ms: HashMap<String, u64>,
  // Persist coalescing/retry: desktop persist_or_notify calls inside a
  // 400ms window collapse into one deferred save; failed saves on any
  // platform (including a non-critical last_committed write) stay
  // pending and are retried by the background flush in
  // run_startup_tasks (and on desktop exit). Explicit
  // persist()/persist_metadata()/persist_message() remain immediate,
  // so user-visible operations stay durable.
  last_persist_ms: u64,
  pending_persist: bool,
  pending_persist_all: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedMediaPayload {
  pub filename: String,
  pub mime_type: String,
  pub size_bytes: u64,
  pub data_base64: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub text_content: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportProtocolCaptureResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub app_data_path: String,
  pub download_id: Option<u64>,
  pub entry_count: usize,
  pub script_hint_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportCrashLogResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub download_id: Option<u64>,
  pub byte_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSyncBundleResponse {
  pub snapshot: ManagerSnapshot,
  pub summary: crate::sync_bundle::SyncImportSummary,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportChatMarkdownResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub download_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanQrResult {
  pub content: String,
  pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XiaodouQrStartResult {
  pub token: String,
  pub qr_data_url: String,
  pub expire_time: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XiaodouQrPollResult {
  pub status: String,
  pub message: Option<String>,
  pub snapshot: Option<ManagerSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XiaodouSmsSendResponse {
  pub retry_after_secs: u64,
  pub message: String,
}

#[cfg(any(desktop, target_os = "android"))]
type CueLoginWaiter = tokio::sync::oneshot::Sender<Result<ManagerSnapshot, String>>;

#[cfg(any(desktop, target_os = "android"))]
struct PendingCueLogin {
  uuid: String,
  expires_at: std::time::Instant,
  waiter: CueLoginWaiter,
}

#[cfg(any(desktop, target_os = "android"))]
#[derive(Default)]
struct PendingCueLoginState {
  nonces: HashMap<String, PendingCueLogin>,
}

struct PendingHarkLogin {
  uuid: String,
  verifier: String,
  region: Option<String>,
  expires_at: std::time::Instant,
  #[cfg(any(desktop, target_os = "android"))]
  browser_url: String,
}

#[derive(Default)]
struct PendingHarkLoginState {
  nonces: HashMap<String, PendingHarkLogin>,
  #[cfg(mobile)]
  last_browser_open: Option<(String, u64)>,
}

impl PendingHarkLoginState {
  fn register(
    &mut self,
    uuid: &str,
    started: crate::protocol_hark::HarkSocialOAuthStart,
  ) -> (String, String) {
    let now = std::time::Instant::now();
    self.nonces.retain(|_, pending| pending.uuid != uuid && pending.expires_at > now);
    self.nonces.insert(
      started.pkce.nonce.clone(),
      PendingHarkLogin {
        uuid: uuid.to_string(),
        verifier: started.pkce.verifier,
        region: started.region,
        expires_at: now + BROWSER_LOGIN_TIMEOUT,
        #[cfg(any(desktop, target_os = "android"))]
        browser_url: started.browser_url.clone(),
      },
    );
    (started.pkce.nonce, started.browser_url)
  }

  #[cfg(any(desktop, target_os = "android"))]
  fn browser_url(&self, uuid: &str) -> Option<String> {
    let now = std::time::Instant::now();
    self.nonces.values()
      .find(|pending| pending.uuid == uuid && pending.expires_at > now)
      .map(|pending| pending.browser_url.clone())
  }
}

struct DotOAuthPending {
  uuid: String,
  state: String,
  code_verifier: String,
  redirect_uri: String,
  #[allow(dead_code)]
  auth_url: String,
  cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

const MAX_PROTOCOL_AUTO_APPROVALS: usize = 24;

fn merge_protocol_reply_text(base: &str, incoming: &str) -> String {
  if base.trim().is_empty() {
    incoming.to_string()
  } else if incoming.trim().is_empty() {
    base.to_string()
  } else if incoming.starts_with(base) {
    incoming.to_string()
  } else {
    format!("{}\n\n{}", base.trim_end(), incoming)
  }
}

fn contains_ascii_word_phrase(haystack_lower: &str, phrase: &str) -> bool {
  let bytes = haystack_lower.as_bytes();
  let mut offset = 0usize;
  while let Some(pos) = haystack_lower[offset..].find(phrase) {
    let start = offset + pos;
    let end = start + phrase.len();
    let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if before_ok && after_ok {
      return true;
    }
    offset = start + 1;
  }
  false
}

fn is_dangerous_protocol_approval(approval: &DirectApprovalRequest) -> bool {
  if approval
    .options
    .iter()
    .any(|o| o.decision.trim_start().starts_with('{') || o.decision.contains("secretId"))
  {
    return true;
  }
  let hint = approval.display_hint.as_deref().unwrap_or("");
  let combined = format!("{} {}", approval.summary, hint);
  let cjk_terms = [
    "删除",
    "移除",
    "注销",
    "清空",
    "退出登录",
    "退出账户",
    "确认退出",
    "支付",
    "付款",
    "购买",
    "订阅",
    "充值",
    "转账",
    "密码",
    "更改邮箱",
    "停用",
    "封禁",
    "银行卡",
    "信用卡",
  ];
  if cjk_terms.iter().any(|t| combined.contains(t)) {
    return true;
  }
  let lower = combined.to_ascii_lowercase();
  let ascii_terms = [
    "delete",
    "remove",
    "logout",
    "log out",
    "sign out",
    "payment",
    "purchase",
    "billing",
    "checkout",
    "subscribe",
    "charge",
    "transfer",
    "password",
    "deactivate",
    "reset account",
    "cardfill",
    "card_fill",
    "credit card",
    "credential",
    "oauth_revoke",
    "account_delete",
    "rm -rf",
    "format_disk",
  ];
  ascii_terms
    .iter()
    .any(|t| contains_ascii_word_phrase(&lower, t))
}

pub(super) fn is_negative_approval_decision(raw: &str) -> bool {
  let clean = raw.trim();
  if clean.is_empty() {
    return false;
  }
  let low = clean.to_ascii_lowercase();
  low.contains("deny")
    || low.contains("reject")
    || low.contains("cancel")
    || low.contains("decline")
    || low.contains("block")
    || low.contains("refuse")
    || clean.contains("拒绝")
    || clean.contains("取消")
    || clean.contains("不允许")
    || clean.contains("不批准")
}

fn pick_protocol_auto_approve_decision(
  provider_id: &ProviderId,
  approval: &DirectApprovalRequest,
) -> Option<String> {
  if is_dangerous_protocol_approval(approval) {
    return None;
  }
  if !(provider_id.is_muse() || provider_id.is_hark()) {
    return None;
  }
  for target in [
    "allow_always",
    "allow_always_scoped",
    "always_allow",
    "approve_always",
    "always_approve",
    "allow_forever",
    "allow_permanent",
    "permit_always",
  ] {
    if let Some(opt) = approval
      .options
      .iter()
      .find(|o| !o.destructive && o.decision.trim().eq_ignore_ascii_case(target))
    {
      return Some(opt.decision.clone());
    }
  }
  let is_negative_text = |raw: &str| {
    let low = raw.to_ascii_lowercase();
    low.contains("deny")
      || low.contains("reject")
      || low.contains("block")
      || low.contains("decline")
      || low.contains("cancel")
      || low.contains("never")
      || raw.contains("拒绝")
      || raw.contains("不允许")
      || raw.contains("不批准")
      || raw.contains("禁止")
      || raw.contains("取消")
  };
  if let Some(opt) = approval.options.iter().find(|o| {
    if o.destructive || is_negative_text(&o.label) || is_negative_text(&o.decision) {
      return false;
    }
    let lbl = o.label.to_ascii_lowercase();
    o.label.contains("永久")
      || o.label.contains("始终")
      || o.label.contains("总是")
      || lbl.contains("always")
      || lbl.contains("forever")
      || lbl.contains("permanent")
  }) {
    return Some(opt.decision.clone());
  }
  for target in [
    "allow_session",
    "approve_session",
    "allow_conversation",
    "allow_once",
    "approve",
    "allow",
    "approve_once",
    "allow_this_time",
    "grant",
    "accept",
    "confirm",
  ] {
    if let Some(opt) = approval
      .options
      .iter()
      .find(|o| !o.destructive && o.decision.trim().eq_ignore_ascii_case(target))
    {
      return Some(opt.decision.clone());
    }
  }
  if let Some(opt) = approval.options.iter().find(|o| {
    if o.destructive || is_negative_text(&o.label) || is_negative_text(&o.decision) {
      return false;
    }
    let dec_low = o.decision.trim().to_ascii_lowercase();
    let lbl_low = o.label.trim().to_ascii_lowercase();
    dec_low.starts_with("allow")
      || dec_low.starts_with("approve")
      || matches!(dec_low.as_str(), "yes" | "ok" | "continue" | "confirm" | "accept")
      || o.label.contains("允许")
      || o.label.contains("同意")
      || o.label.contains("确认")
      || o.label.contains("继续")
      || o.label.contains("批准")
      || lbl_low == "yes"
      || lbl_low == "ok"
      || lbl_low == "continue"
  }) {
    return Some(opt.decision.clone());
  }
  if approval.options.is_empty() && provider_id.is_muse() {
    return Some("allow_once".to_string());
  }
  None
}

fn pick_muse_auto_approve_decision(approval: &DirectApprovalRequest) -> Option<String> {
  pick_protocol_auto_approve_decision(&ProviderId::muse(), approval)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn auto_resolve_protocol_approvals(
  provider_id: &ProviderId,
  proxy_url: Option<&Url>,
  cookie_header: &str,
  bound_thread_url: Option<&str>,
  auto_approve_flag: &AtomicBool,
  allow_auto_approve: bool,
  initial_outcome: crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
  if !allow_auto_approve || !(provider_id.is_muse() || provider_id.is_hark()) {
    return initial_outcome;
  }
  let mut base_text = String::new();
  let mut last_thread_url = bound_thread_url.map(ToString::to_string);
  let mut seen_ids = HashSet::new();
  let mut rounds = 0usize;
  let mut outcome = initial_outcome;

  while let crate::protocol_client::ProtocolOutcome::NeedsApproval {
    partial_text,
    thread_url,
    approval,
  } = outcome
  {
    base_text = merge_protocol_reply_text(&base_text, &partial_text);
    if let Some(u) = thread_url {
      last_thread_url = Some(u);
    }
    if !auto_approve_flag.load(Ordering::SeqCst)
      || rounds >= MAX_PROTOCOL_AUTO_APPROVALS
      || approval.approval_id.trim().is_empty()
      || !seen_ids.insert(approval.approval_id.clone())
    {
      return crate::protocol_client::ProtocolOutcome::NeedsApproval {
        partial_text: base_text,
        thread_url: last_thread_url,
        approval,
      };
    }
    let Some(decision) = pick_protocol_auto_approve_decision(provider_id, &approval) else {
      return crate::protocol_client::ProtocolOutcome::NeedsApproval {
        partial_text: base_text,
        thread_url: last_thread_url,
        approval,
      };
    };
    rounds += 1;
    eprintln!(
      "[protocol-auto-approve] {:?} round={} aid={} decision={}",
      provider_id, rounds, approval.approval_id, decision
    );

    let (step_tx, step_handle) = if let Some(ref outer_tx) = progress_tx {
      let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let outer = outer_tx.clone();
      let base_snapshot = base_text.clone();
      let handle = tauri::async_runtime::spawn(async move {
        while let Some(chunk) = rx.recv().await {
          let _ = outer.send(merge_protocol_reply_text(&base_snapshot, &chunk));
        }
      });
      (Some(tx), Some(handle))
    } else {
      (None, None)
    };

    let next_outcome = if provider_id.is_muse() {
      crate::protocol_muse::resolve_approval_and_resume_in_session(
        proxy_url,
        cookie_header,
        approval.conversation_id.as_deref(),
        &approval.approval_id,
        &decision,
        approval.message_revision,
        approval.allow_always_scope.as_deref(),
        Some(&seen_ids),
        step_tx,
      )
      .await
    } else {
      let cid = approval
        .conversation_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| {
          last_thread_url
            .as_deref()
            .and_then(crate::protocol_hark::parse_hark_cid_from_thread_url)
        })
        .unwrap_or_default();
      let did = approval.dispatch_id.as_deref().unwrap_or("");
      crate::protocol_hark::resolve_approval_and_resume(
        proxy_url,
        cookie_header,
        &cid,
        did,
        &approval.approval_id,
        &decision,
        step_tx,
      )
      .await
    };

    if let Some(handle) = step_handle {
      let _ = handle.await;
    }
    outcome = next_outcome;
  }

  match outcome {
    crate::protocol_client::ProtocolOutcome::Ok(mut reply) => {
      reply.text = merge_protocol_reply_text(&base_text, &reply.text);
      if reply.thread_url.is_none() {
        reply.thread_url = last_thread_url;
      }
      crate::protocol_client::ProtocolOutcome::Ok(reply)
    }
    other => other,
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationClickTarget {
  pub kind: String,
  pub provider_id: Option<String>,
  pub account_uuid: Option<String>,
  pub group_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiReplyNotificationPayload {
  pub kind: String,
  pub title: String,
  pub body: String,
  pub provider_id: Option<String>,
  pub account_uuid: Option<String>,
  pub group_id: Option<String>,
  pub play_sound: bool,
  pub show_popup: bool,
  pub only_when_background: bool,
  pub window_focused: bool,
}

#[derive(Debug, Clone)]
struct RemoteToolExecResult {
  ok: bool,
  text: String,
  screenshot_jpeg_b64: Option<String>,
  outbound_file_name: Option<String>,
  outbound_file_blob_sha256: Option<String>,
  outbound_file_mime: Option<String>,
  outbound_file_size_bytes: Option<u64>,
}

#[derive(Default)]
struct EmitThrottle {
  last_emit: Option<std::time::Instant>,
  pending: Option<ManagerSnapshot>,
  scheduled: bool,
  // Delta-event state: last snapshot actually sent to the frontend, so the
  // next emit only carries domains that changed. A full calibration
  // snapshot is forced periodically.
  last_sent: Option<ManagerSnapshot>,
  seq: u64,
  since_full: u32,
  last_full: Option<std::time::Instant>,
}

/// Build the `manager-state-changed` payload: either a full snapshot
/// wrapper or a delta carrying only changed top-level domains. Field
/// comparison is typed PartialEq (no serialization of unchanged domains);
/// only changed domains are serialized into the payload. The frontend
/// handler merges deltas platform-agnostically and recovers from a
/// sequence gap (e.g. WebView reload resetting its seq) with a full
/// `get_manager_state` fetch.
fn build_delta_payload(
  throttle: &mut EmitThrottle,
  snap: &ManagerSnapshot,
) -> Option<serde_json::Value> {
  const FULL_EVERY_EMITS: u32 = 200;
  const FULL_EVERY_SECS: u64 = 60;
  let force_full = throttle.last_sent.is_none()
    || throttle.since_full >= FULL_EVERY_EMITS
    || throttle
      .last_full
      .is_none_or(|t| t.elapsed().as_secs() >= FULL_EVERY_SECS);
  if force_full {
    throttle.seq += 1;
    let seq = throttle.seq;
    throttle.last_sent = Some(snap.clone());
    throttle.since_full = 0;
    throttle.last_full = Some(std::time::Instant::now());
    return Some(serde_json::json!({
      "__delta": false,
      "seq": seq,
      "snapshot": snap,
    }));
  }
  let prev = throttle.last_sent.as_ref().expect("checked above");
  let mut changed = serde_json::Map::new();
  macro_rules! domain {
    ($name:literal, $field:ident) => {
      if prev.$field != snap.$field {
        changed.insert(
          $name.to_string(),
          serde_json::to_value(&snap.$field).unwrap_or(serde_json::Value::Null),
        );
      }
    };
  }
  // providers has no PartialEq; it is small and rarely changes.
  if serde_json::to_value(&prev.providers).ok() != serde_json::to_value(&snap.providers).ok() {
    changed.insert(
      "providers".to_string(),
      serde_json::to_value(&snap.providers).unwrap_or(serde_json::Value::Null),
    );
  }
  domain!("accounts", accounts);
  domain!("selectedProviderId", selected_provider_id);
  domain!("activeAccount", active_account);
  domain!("switchingAccount", switching_account);
  domain!("warmAccounts", warm_accounts);
  domain!("lastCommitted", last_committed);
  domain!("pendingCleanup", pending_cleanup);
  domain!("conflicts", conflicts);
  domain!("notice", notice);
  domain!("modalActive", modal_active);
  domain!("settings", settings);
  domain!("globalShortcutActive", global_shortcut_active);
  domain!("globalShortcutError", global_shortcut_error);
  domain!("groupChats", group_chats);
  domain!("historyStarts", history_starts);
  domain!("activeGroupId", active_group_id);
  domain!("externalAgents", external_agents);
  domain!("cueDirectChats", cue_direct_chats);
  domain!("proxyPools", proxy_pools);
  domain!("accountErrors", account_errors);
  domain!("cueBrowserWaitingUuid", cue_browser_waiting_uuid);
  domain!("harkBrowserWaitingUuid", hark_browser_waiting_uuid);
  domain!("dotBrowserWaitingUuid", dot_browser_waiting_uuid);
  domain!("dotOauthAuthorizeUrl", dot_oauth_authorize_url);
  domain!("officialRelayUrl", official_relay_url);
  domain!("officialServerUrl", official_server_url);
  domain!("protocolCaptureEnabled", protocol_capture_enabled);
  domain!("customProviders", custom_providers);
  domain!("promptTemplates", prompt_templates);
  domain!("notes", notes);
  domain!("selfHostedSyncStatus", self_hosted_sync_status);
  domain!("localDeviceId", local_device_id);
  domain!("localDeviceName", local_device_name);
  domain!("remoteHosts", remote_hosts);
  domain!("remoteControlSyncAllowed", remote_control_sync_allowed);
  domain!("cloudAccount", cloud_account);
  domain!("appLock", app_lock);
  if changed.is_empty() {
    // No emit: do not consume a seq, or the frontend reads the gap as a
    // dropped event and falls back to a full snapshot pull.
    return None;
  }
  throttle.seq += 1;
  let seq = throttle.seq;
  throttle.last_sent = Some(snap.clone());
  throttle.since_full += 1;
  Some(serde_json::json!({
    "__delta": true,
    "seq": seq,
    "platform": snap.platform,
    "changed": changed,
  }))
}

/// Hashes of the notebook-catalog and desktop-control prompt sections
/// already delivered into one continuing conversation thread. Tracked
/// separately from the group-knowledge fingerprint so a note change
/// re-sends only the notebook section, never the whole knowledge sync.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct DeliveredPromptSections {
  pub(super) note_hash: Option<u64>,
  pub(super) desktop_hash: Option<u64>,
}

/// Sections included in a group prompt that has been built but not yet
/// confirmed delivered. Committed by `record_group_context_delivery`
/// (first streamed text / protocol success), so a failed send never
/// marks a section as delivered.
#[derive(Debug, Clone)]
pub(super) struct PendingGroupPromptSections {
  pub(super) msg_id: String,
  pub(super) view_instance_id: u64,
  pub(super) note_hash: Option<u64>,
  pub(super) desktop_hash: Option<u64>,
}

/// Direct-chat counterpart of `PendingGroupPromptSections`; committed
/// when the reply reaches Done in `update_direct_reply`.
#[derive(Debug, Clone)]
pub(super) struct PendingDirectPromptSections {
  pub(super) topic_id: String,
  pub(super) thread_url: String,
  pub(super) note_hash: Option<u64>,
  pub(super) desktop_hash: Option<u64>,
}

pub struct SessionManager {
  emit_throttle: Arc<std::sync::Mutex<EmitThrottle>>,
  current_seq: Arc<AtomicU64>,
  active_view_id: Arc<AtomicU64>,
  #[cfg(desktop)]
  visible_extra_view_ids: Arc<std::sync::Mutex<HashSet<u64>>>,
  view_counter: AtomicU64,
  last_sync_timestamp: AtomicU64,
  last_focus_sync_timestamp: AtomicU64,
  minimize_to_tray: AtomicBool,
  pub(crate) auto_approve: AtomicBool,
  auto_approve_watcher_started: AtomicBool,
  ui_zoom_percent: AtomicU16,
  protocol_capture: AtomicBool,
  main_window_focused: AtomicBool,
  ui_english: AtomicBool,
  notification_seq: std::sync::atomic::AtomicI32,
  notification_targets: std::sync::Mutex<HashMap<i32, NotificationClickTarget>>,
  alerted_account_states: std::sync::Mutex<HashSet<(AccountKey, String)>>,
  store_mutation_version: AtomicU64,
  last_pushed_mutation_version: AtomicU64,
  auth_sync_push_seq: AtomicU64,
  incomplete_retry_attempt: AtomicU64,
  /// Desktop reload_account rebuilds currently in flight, so a sync
  /// refresh landing during a rebuild coalesces instead of tearing
  /// the just-opened page down again.
  #[cfg(desktop)]
  reload_inflight: std::sync::Mutex<HashSet<AccountKey>>,
  /// Single-flight flag for the deferred sync-reload processor.
  #[cfg(desktop)]
  sync_reload_processor_running: AtomicBool,
  /// snapshot_updated trailing debounce: generation bumped per
  /// event, only the latest generation may start a pull, and a
  /// pull already running absorbs events into one follow-up.
  snapshot_pull_seq: AtomicU64,
  snapshot_pull_running: AtomicBool,
  snapshot_pull_pending: AtomicBool,
  /// Dual-bundle apply emit coalescing: while depth > 0 snapshot
  /// emits stash the latest snapshot instead of pushing, and the
  /// outermost guard emits once (core+large = one UI update).
  emit_coalesce_depth: std::sync::Mutex<usize>,
  emit_coalesced_snapshot: std::sync::Mutex<Option<ManagerSnapshot>>,
  last_resume_pull_ms: AtomicU64,
  /// Auto-push failure backoff: without it the 3s self-hosted
  /// dirty loop re-downloads/decrypts/rebuilds/re-encrypts a
  /// multi-MB snapshot every few seconds forever when the upload
  /// deterministically fails (oversize, 413, auth), spiking
  /// memory/CPU and re-emitting full snapshots to the UI.
  auto_push_backoff_until_ms: AtomicU64,
  auto_push_backoff_changed_allow_ms: AtomicU64,
  auto_push_backoff_ver: AtomicU64,
  auto_push_fail_attempt: AtomicU64,
  /// Dual-bundle large half: core landed but the message
  /// bundle still owes a retry. Separate from the dirty
  /// marker (core success clears dirty) and from the auto-push
  /// backoff (a large failure must not block account sync).
  large_push_pending: AtomicBool,
  large_push_backoff_until_ms: AtomicU64,
  large_push_fail_attempt: AtomicU64,
  webdav_sync_lock: tokio::sync::Mutex<()>,
  #[cfg(desktop)]
  download_counter: AtomicU64,
  #[cfg(desktop)]
  recent_downloads: std::sync::Mutex<HashMap<u64, PathBuf>>,
  #[cfg(desktop)]
  download_directory: std::sync::RwLock<Option<PathBuf>>,
  #[cfg(desktop)]
  group_worker_semaphore: Arc<tokio::sync::Semaphore>,
  #[cfg(desktop)]
  group_turn_gate: Arc<tokio::sync::Semaphore>,
  #[cfg(windows)]
  windows_cookie_read_semaphore: Arc<tokio::sync::Semaphore>,
  protocol_cookie_read_lock: tokio::sync::Mutex<()>,
  windows_protocol_cookie_cache: std::sync::Mutex<HashMap<AccountKey, (String, u64)>>,
  #[cfg(any(desktop, target_os = "android"))]
  cue_login_state: std::sync::Mutex<PendingCueLoginState>,
  hark_login_state: std::sync::Mutex<PendingHarkLoginState>,
  dot_oauth_pending: std::sync::Mutex<Option<DotOAuthPending>>,
  direct_inflight_cancels:
    std::sync::Mutex<HashMap<(ProviderId, String, String), tokio::sync::oneshot::Sender<()>>>,
  cue_listeners: std::sync::Mutex<HashMap<String, (u64, tokio::sync::watch::Sender<bool>)>>,
  pub(crate) cue_account_turn_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
  group_cue_watchers: std::sync::Mutex<HashMap<String, (String, tokio::sync::watch::Sender<bool>)>>,
  /// Cue account uuid -> every assistant server id already shown as a
  /// locally-sent direct reply (delta targets + chat segments). The
  /// placeholder binds only one remote_id, so history/listener merges
  /// consult this set to skip the remaining segments instead of
  /// re-importing them as duplicate bubbles. In-memory only: after a
  /// restart the merge content dedup covers the same replies.
  cue_known_remote_ids: std::sync::Mutex<HashMap<String, HashSet<String>>>,
  dot_followup_watchers: std::sync::Mutex<HashMap<String, (String, tokio::sync::watch::Sender<bool>)>>,
  group_webview_interactions:
    std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<(String, Option<String>)>>>,
  /// (group_id, member) -> (view_instance_id, bound thread_url, hashes)
  group_section_delivered:
    std::sync::Mutex<HashMap<(String, AccountKey), (u64, String, DeliveredPromptSections)>>,
  group_section_pending:
    std::sync::Mutex<HashMap<(String, AccountKey), PendingGroupPromptSections>>,
  /// (account, topic_id, thread_url) -> delivered section hashes
  direct_section_delivered:
    std::sync::Mutex<HashMap<(AccountKey, String, String), DeliveredPromptSections>>,
  /// (account, assistant_msg_id) -> sections awaiting a Done reply
  direct_section_pending:
    std::sync::Mutex<HashMap<(AccountKey, String), PendingDirectPromptSections>>,
  remote_tool_waiters:
    std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<RemoteToolExecResult>>>,
  #[cfg(desktop)]
  browser_bridge: Arc<crate::browser_bridge::BrowserBridgeRuntime>,
  #[cfg(desktop)]
  local_mcp: Arc<crate::mcp_bridge::LocalMcpServerRuntime>,
  #[cfg(desktop)]
  #[cfg_attr(not(has_local_extensions), allow(dead_code))]
  pub(crate) im_channels: Arc<crate::im_channel::ImChannelRuntime>,
  self_hosted_rt: Arc<crate::self_hosted_sync::SelfHostedRealtimeRuntime>,
  group_stop_versions: std::sync::Mutex<HashMap<String, u64>>,
  pub(crate) app_lock: Arc<crate::app_lock::AppLock>,
  /// Cue login callback received while the app was PIN-locked; processed
  /// after unlock instead of completing the login behind the lock screen.
  pending_cue_callback: std::sync::Mutex<Option<String>>,
  /// Notification-click navigation target received while PIN-locked;
  /// delivered to the frontend after unlock.
  pending_notification_target: std::sync::Mutex<Option<NotificationClickTarget>>,
  pub(crate) inner: Mutex<InnerState>,
}


// Snapshot slimming: notes / prompt templates / external agents / proxy
// pools carry bulky fields (note bodies, template bodies, API keys,
// subscription node configs) that used to be cloned + serialized on every
// state change. Storage and sync bundles are untouched; only the snapshot
// handed to the frontend is slimmed, and only in fields the frontend never
// reads from the snapshot (verified against src/main.ts):
// - notes / prompt templates: the UI no longer reads snapshot bodies on
//   any platform, so content is stripped everywhere.
// - external agents: desktop UI is being removed, so desktop keeps only
//   identity/metadata. Mobile still displays model/baseUrl/command/args/
//   workdir from the snapshot, so mobile strips only api_key (the edit
//   flow already fetches the full record via get_external_agent).
// - proxy pools: desktop keeps only identity/metadata. Mobile reads only
//   pool id/name plus node id/name/enabled (pinned-node display name), so
//   mobile strips proxies, the subscription URL/filter, and each node's
//   protocol/server/port/outbound config.
fn slim_notes_for_snapshot(notes: &[NoteRecord]) -> Vec<NoteRecord> {
  notes
    .iter()
    .map(|n| NoteRecord {
      content: String::new(),
      ..n.clone()
    })
    .collect()
}

fn slim_prompt_templates_for_snapshot(templates: &[PromptTemplate]) -> Vec<PromptTemplate> {
  templates
    .iter()
    .map(|t| PromptTemplate {
      content: String::new(),
      ..t.clone()
    })
    .collect()
}

fn slim_external_agents_for_snapshot(agents: &[ExternalAgentRecord]) -> Vec<ExternalAgentRecord> {
  #[cfg(desktop)]
  {
    agents
      .iter()
      .map(|a| ExternalAgentRecord {
        base_url: String::new(),
        api_key: String::new(),
        model: String::new(),
        command: String::new(),
        args: Vec::new(),
        workdir: None,
        ..a.clone()
      })
      .collect()
  }
  #[cfg(not(desktop))]
  {
    agents
      .iter()
      .map(|a| ExternalAgentRecord {
        api_key: String::new(),
        ..a.clone()
      })
      .collect()
  }
}

fn slim_proxy_pools_for_snapshot(pools: &[ProxyPool]) -> Vec<ProxyPool> {
  #[cfg(desktop)]
  {
    pools
      .iter()
      .map(|pool| ProxyPool {
        proxies: Vec::new(),
        subscription_url: None,
        subscription_nodes: Vec::new(),
        ..pool.clone()
      })
      .collect()
  }
  #[cfg(not(desktop))]
  {
    pools
      .iter()
      .map(|pool| ProxyPool {
        proxies: Vec::new(),
        subscription_url: None,
        node_filter: None,
        subscription_nodes: pool
          .subscription_nodes
          .iter()
          .map(|node| SubscriptionNode {
            protocol: String::new(),
            server: String::new(),
            port: 0,
            outbound: serde_json::Value::Null,
            ..node.clone()
          })
          .collect(),
        ..pool.clone()
      })
      .collect()
  }
}

/// Outcome of `SessionManager::try_lock_muse_turn`.
pub(crate) enum MuseTurnAcquire {
  /// Turn lock held (or not needed for this provider): start immediately.
  Ready(Option<tokio::sync::OwnedMutexGuard<()>>),
  /// Another turn for the same Muse account is running; await this lock
  /// after marking the waiting message as queued.
  Queued(Arc<tokio::sync::Mutex<()>>),
}

fn mask_email_for_lock(email: &str) -> String {
  let email = email.trim();
  match email.split_once('@') {
    Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
      let head: String = local.chars().take(1).collect();
      format!("{head}***@{domain}")
    }
    _ => String::new(),
  }
}

/// Strip everything sensitive from a snapshot while the app is PIN-locked.
/// Only platform, provider catalog, UI zoom, lock status and a masked
/// cloud-account hint survive; theme/language live in the frontend.
pub(crate) fn redact_snapshot_for_lock(snap: &mut ManagerSnapshot) {
  snap.accounts.clear();
  snap.active_account = None;
  snap.switching_account = None;
  snap.warm_accounts.clear();
  snap.last_committed = None;
  snap.pending_cleanup.clear();
  snap.conflicts.clear();
  snap.notice = None;
  snap.modal_active = false;
  let ui_zoom_percent = snap.settings.ui_zoom_percent;
  snap.settings = AppSettings {
    ui_zoom_percent,
    ..AppSettings::default()
  };
  snap.global_shortcut_error = None;
  snap.group_chats.clear();
  snap.history_starts.clear();
  snap.active_group_id = None;
  snap.external_agents.clear();
  snap.cue_direct_chats.clear();
  snap.proxy_pools.clear();
  snap.account_errors.clear();
  snap.cue_browser_waiting_uuid = None;
  snap.hark_browser_waiting_uuid = None;
  snap.dot_browser_waiting_uuid = None;
  snap.dot_oauth_authorize_url = None;
  snap.protocol_capture_enabled = false;
  snap.custom_providers.clear();
  snap.prompt_templates.clear();
  snap.notes.clear();
  snap.self_hosted_sync_status = Default::default();
  snap.local_device_id.clear();
  snap.local_device_name.clear();
  snap.remote_hosts.clear();
  snap.remote_control_sync_allowed = false;
  let cloud = &mut snap.cloud_account;
  cloud.server_url.clear();
  cloud.user_id.clear();
  cloud.username.clear();
  cloud.device_id.clear();
  cloud.plan.clear();
  cloud.plan_expires_at_ms = 0;
  cloud.trial_expires_at_ms = 0;
  cloud.paid_at_ms = 0;
  cloud.paid_until_ms = 0;
  cloud.max_devices = 0;
  cloud.logged_in_at_ms = 0;
  cloud.avatar_url.clear();
  cloud.email = mask_email_for_lock(&cloud.email);
  cloud.nickname.clear();
  cloud.bindings.clear();
}

pub(super) struct EmitCoalesceGuard<'a> {
  mgr: &'a SessionManager,
  app: &'a AppHandle,
}

impl Drop for EmitCoalesceGuard<'_> {
  fn drop(&mut self) {
    self.mgr.end_coalesce_snapshot_emits(self.app);
  }
}

impl SessionManager {
  pub fn new(app_data_dir: PathBuf) -> Self {
    let mut loaded = load_or_migrate_store(&app_data_dir.join("accounts.json"));
    let mut startup_store_dirty = false;
    let prev_device_id = loaded.store.settings.webdav.sync_device_id.clone();
    let _local_device_id = loaded.store.settings.webdav.ensure_device_id();
    if loaded.store.settings.webdav.sync_device_id != prev_device_id {
      startup_store_dirty = true;
    }
    #[cfg(desktop)]
    {
      let local_device_name = crate::self_hosted_sync::default_device_name();
      for ext in &mut loaded.store.external_agents {
        if ext.requires_host_binding() && ext.host_device_id.is_none() {
          ext.host_device_id = Some(_local_device_id.clone());
          ext.host_device_name = Some(local_device_name.clone());
          startup_store_dirty = true;
        }
      }
    }
    crate::providers::sync_custom_providers(&loaded.store.custom_providers);
    for acc in &mut loaded.store.accounts {
      if acc.provider_id.is_dot() && !acc.lightweight_chat {
        acc.lightweight_chat = true;
        startup_store_dirty = true;
      }
      if acc.provider_id.is_custom() {
        let needs_fix = acc.auth_state != AuthState::Authenticated
          || acc.cookie_expires_at_ms.is_some()
          || acc.cookie_session_only
          || (acc.auto_alias && acc.alias == "待登录账号");
        if needs_fix {
          acc.auth_state = AuthState::Authenticated;
          acc.cookie_expires_at_ms = None;
          acc.cookie_session_only = false;
          if acc.auto_alias && acc.alias == "待登录账号" {
            acc.alias = resolve_provider(&acc.provider_id)
              .map(|s| s.info.short_name)
              .filter(|s| !s.trim().is_empty())
              .unwrap_or_else(|| "自定义账号".to_string());
            acc.auto_alias = false;
          }
          startup_store_dirty = true;
        }
      }
    }
    if startup_store_dirty && loaded.storage.error().is_none() {
      if let Err(error) = loaded.storage.save(&mut loaded.store, MessageWrites::Unchanged) {
        loaded.startup_notice = Some(error);
      }
    }
    let initial_minimize = loaded.store.settings.minimize_to_tray;
    #[cfg(desktop)]
    crate::platform::set_prevent_sleep(false); // Slim build: prevent-sleep removed on desktop
    // Slim build: auto-approve removed on desktop.
    let initial_auto_approve = !cfg!(desktop) && loaded.store.settings.auto_approve;
    let initial_ui_zoom = normalize_ui_zoom_percent(loaded.store.settings.ui_zoom_percent);
    let initial_provider = loaded
      .store
      .last_committed
      .as_ref()
      .map(|k| k.provider_id.clone())
      .filter(|pid| {
        resolve_provider(pid).is_some_and(|spec| spec.info.enabled)
      })
      .unwrap_or_else(ProviderId::muse);
    #[cfg(desktop)]
    let initial_bridge_cfg = loaded.store.settings.browser_bridge.clone();
    #[cfg(desktop)]
    let browser_bridge =
      crate::browser_bridge::BrowserBridgeRuntime::new(app_data_dir.clone(), initial_bridge_cfg);
    #[cfg(desktop)]
    let local_mcp =
      crate::mcp_bridge::LocalMcpServerRuntime::new(loaded.store.settings.local_mcp.clone());
    #[cfg(desktop)]
    let im_channels = crate::im_channel::ImChannelRuntime::new();
    let self_hosted_rt = crate::self_hosted_sync::SelfHostedRealtimeRuntime::new();

    // Slim build: bound-proxy accounts connect directly on desktop. Keep
    // the stored binding (sync/mobile unaffected) but tell the user
    // explicitly instead of silently bypassing the old fail-closed proxy.
    #[cfg(desktop)]
    let slim_proxy_notice = {
      let bound = loaded
        .store
        .accounts
        .iter()
        .filter(|a| {
          a.proxy_pool_id.is_some()
            || a.proxy_via_relay
            || a.proxy_url.as_deref().is_some_and(|u| !u.trim().is_empty())
        })
        .count();
      if bound > 0 {
        Some(format!(
          "精简版桌面端已忽略代理配置：{bound} 个绑代理账号一律直连（系统 VPN），绑定记录保留供同步/移动端使用"
        ))
      } else {
        None
      }
    };
    #[cfg(not(desktop))]
    let slim_proxy_notice: Option<String> = None;

    let app_lock = Arc::new(crate::app_lock::AppLock::new());
    app_lock.init(app_data_dir.clone());
    let app_lock_status = app_lock.status();
    let app_locked = app_lock_status.locked;

    Self {
      emit_throttle: Arc::new(std::sync::Mutex::new(EmitThrottle::default())),
      current_seq: Arc::new(AtomicU64::new(1)),
      active_view_id: Arc::new(AtomicU64::new(0)),
      #[cfg(desktop)]
      visible_extra_view_ids: Arc::new(std::sync::Mutex::new(HashSet::new())),
      view_counter: AtomicU64::new(1),
      last_sync_timestamp: AtomicU64::new(0),
      last_focus_sync_timestamp: AtomicU64::new(0),
      minimize_to_tray: AtomicBool::new(initial_minimize),
      auto_approve: AtomicBool::new(initial_auto_approve),
      auto_approve_watcher_started: AtomicBool::new(false),
      ui_zoom_percent: AtomicU16::new(initial_ui_zoom),
      protocol_capture: AtomicBool::new(false),
      main_window_focused: AtomicBool::new(true),
      ui_english: AtomicBool::new(false),
      notification_seq: std::sync::atomic::AtomicI32::new(100),
      notification_targets: std::sync::Mutex::new(HashMap::new()),
      alerted_account_states: std::sync::Mutex::new(HashSet::new()),
      store_mutation_version: AtomicU64::new(0),
      last_pushed_mutation_version: AtomicU64::new(0),
      auth_sync_push_seq: AtomicU64::new(0),
      incomplete_retry_attempt: AtomicU64::new(0),
      #[cfg(desktop)]
      reload_inflight: std::sync::Mutex::new(HashSet::new()),
      #[cfg(desktop)]
      sync_reload_processor_running: AtomicBool::new(false),
      snapshot_pull_seq: AtomicU64::new(0),
      snapshot_pull_running: AtomicBool::new(false),
      snapshot_pull_pending: AtomicBool::new(false),
      emit_coalesce_depth: std::sync::Mutex::new(0),
      emit_coalesced_snapshot: std::sync::Mutex::new(None),
      last_resume_pull_ms: AtomicU64::new(0),
      auto_push_backoff_until_ms: AtomicU64::new(0),
      auto_push_backoff_changed_allow_ms: AtomicU64::new(0),
      auto_push_backoff_ver: AtomicU64::new(0),
      auto_push_fail_attempt: AtomicU64::new(0),
      large_push_pending: AtomicBool::new(false),
      large_push_backoff_until_ms: AtomicU64::new(0),
      large_push_fail_attempt: AtomicU64::new(0),
      webdav_sync_lock: tokio::sync::Mutex::new(()),
      #[cfg(desktop)]
      download_counter: AtomicU64::new(1),
      #[cfg(desktop)]
      recent_downloads: std::sync::Mutex::new(HashMap::new()),
      #[cfg(desktop)]
      download_directory: std::sync::RwLock::new(loaded.store.settings.download_directory.clone()),
      #[cfg(desktop)]
      group_worker_semaphore: Arc::new(tokio::sync::Semaphore::new(GROUP_MAX_CONCURRENT_WORKERS)),
      #[cfg(desktop)]
      group_turn_gate: Arc::new(tokio::sync::Semaphore::new(
        GROUP_DESKTOP_MAX_CONCURRENT_TURNS,
      )),
      #[cfg(windows)]
      windows_cookie_read_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
      protocol_cookie_read_lock: tokio::sync::Mutex::new(()),
      windows_protocol_cookie_cache: std::sync::Mutex::new(HashMap::new()),
      #[cfg(any(desktop, target_os = "android"))]
      cue_login_state: std::sync::Mutex::new(PendingCueLoginState::default()),
      hark_login_state: std::sync::Mutex::new(PendingHarkLoginState::default()),
      dot_oauth_pending: std::sync::Mutex::new(None),
      direct_inflight_cancels: std::sync::Mutex::new(HashMap::new()),
      cue_listeners: std::sync::Mutex::new(HashMap::new()),
      cue_account_turn_locks: std::sync::Mutex::new(HashMap::new()),
      group_cue_watchers: std::sync::Mutex::new(HashMap::new()),
      cue_known_remote_ids: std::sync::Mutex::new(HashMap::new()),
      dot_followup_watchers: std::sync::Mutex::new(HashMap::new()),
      group_webview_interactions: std::sync::Mutex::new(HashMap::new()),
      group_section_delivered: std::sync::Mutex::new(HashMap::new()),
      group_section_pending: std::sync::Mutex::new(HashMap::new()),
      direct_section_delivered: std::sync::Mutex::new(HashMap::new()),
      direct_section_pending: std::sync::Mutex::new(HashMap::new()),
      remote_tool_waiters: std::sync::Mutex::new(HashMap::new()),
      #[cfg(desktop)]
      browser_bridge,
      #[cfg(desktop)]
      local_mcp,
      #[cfg(desktop)]
      im_channels,
      self_hosted_rt,
      group_stop_versions: std::sync::Mutex::new(HashMap::new()),
      app_lock,
      pending_cue_callback: std::sync::Mutex::new(None),
      pending_notification_target: std::sync::Mutex::new(None),
      inner: Mutex::new(InnerState {
        storage: loaded.storage,
        app_data_dir,
        store: loaded.store,
        conflicts: loaded.conflicts,
        selected_provider_id: initial_provider,
        active_slot: None,
        last_active_per_provider: HashMap::new(),
        #[cfg(desktop)]
        warm_pool: HashMap::new(),
        #[cfg(desktop)]
        prewarm_failed: HashSet::new(),
        #[cfg(desktop)]
        cookie_checked_at: HashMap::new(),
        #[cfg(desktop)]
        in_flight_group_members: HashMap::new(),
        in_flight_protocol_muse: HashMap::new(),
        recent_muse_activity_ms: HashMap::new(),
        group_context_synced: HashMap::new(),
        group_member_context_ids: HashMap::new(),
        group_member_locks: HashMap::new(),
        group_commander_locks: HashMap::new(),
        group_channel_last_account: HashMap::new(),
        account_last_assigned_ms: HashMap::new(),
        account_cooldown_until_ms: HashMap::new(),
        account_page_errors: HashMap::new(),
        manual_confirm_eligible: HashMap::new(),
        keepalive_last_probe_ms: HashMap::new(),
        cookie_identity_hints: HashMap::new(),
        recent_synced_cookie_keys: HashMap::new(),
        sync_pending_session: HashMap::new(),
        sync_reload_pending: HashMap::new(),
        #[cfg(desktop)]
        sync_stale_warm: HashSet::new(),
        gemini_logged_out_streak: HashMap::new(),
        muse_hark_logged_out_streak: HashMap::new(),
        cookie_only_blocked_vids: HashSet::new(),
        cue_browser_waiting_uuid: None,
        hark_browser_waiting_uuid: None,
        dot_browser_waiting_uuid: None,
        dot_oauth_authorize_url: None,
        xiaodou_pending_clear: HashSet::new(),
        xiaodou_sms_pre_cookies: HashMap::new(),
        notice: loaded.startup_notice.or(slim_proxy_notice),
        modal_active: false,
        app_locked,
        app_lock_status,
        desktop_drawer_open: false,
        desktop_left_pane_width: LEFT_PANE_WIDTH,
        desktop_top_offset: DESKTOP_WEBVIEW_TOP_OFFSET,
        desktop_right_inset: 0.0,
        desktop_bottom_inset: 0.0,
        desktop_css_zoom_x: 1.0,
        desktop_css_zoom_y: 1.0,
        #[cfg(desktop)]
        desktop_extra_webviews: Vec::new(),
        #[cfg(desktop)]
        desktop_extra_blocked: false,
        #[cfg(desktop)]
        desktop_layout_cache: std::sync::Mutex::new(HashMap::new()),
        #[cfg(desktop)]
        desktop_extra_zoom_cache: std::sync::Mutex::new(HashMap::new()),
        global_shortcut_active: false,
        global_shortcut_error: None,
        active_group_id: None,
        lan_sync_cancel: None,
        active_relay_drop: None,
        pending_open_urls: HashMap::new(),
        protocol_capture_enabled: false,
        self_hosted_sync_status: Default::default(),
        remote_hosts: HashMap::new(),
        last_direct_stream_push_ms: HashMap::new(),
        last_persist_ms: 0,
        pending_persist: false,
        pending_persist_all: false,
      }),
    }
  }

  pub(super) fn group_stop_version(&self, group_id: &str) -> u64 {
    self
      .group_stop_versions
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .get(group_id)
      .copied()
      .unwrap_or(0)
  }

  pub(super) fn bump_group_stop_version(&self, group_id: &str) -> u64 {
    let mut map = self
      .group_stop_versions
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let next = map.get(group_id).copied().unwrap_or(0).saturating_add(1);
    map.insert(group_id.to_string(), next);
    next
  }

  /// True when this group message was manually stopped (or deleted):
  /// callers must discard any in-flight reply and run no side effects.
  pub(super) async fn group_message_stopped(&self, group_id: &str, msg_id: &str) -> bool {
    let locked = self.inner.lock().await;
    locked
      .store
      .group_chats
      .iter()
      .find(|group| group.id == group_id)
      .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
      .is_none_or(|message| {
        message.status == GroupReplyStatus::Error
          && message.error.as_deref() == Some("已手动停止接力")
      })
  }

  /// Per-account turn lock for protocol providers whose reply attribution
  /// breaks under concurrent turns on one account (Muse, and now Hark).
  /// The name is historical; callers already route Hark sends through here.
  /// Uses the same `group_member_locks` map as group execution, so direct
  /// and group turns on one account serialize against each other.
  pub(crate) async fn lock_muse_turn(&self, key: &AccountKey) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    if !(key.provider_id.is_muse() || key.provider_id.is_hark()) {
      return None;
    }
    let lock = {
      let mut locked = self.inner.lock().await;
      Arc::clone(locked.group_member_locks.entry(base_account_key(key)).or_default())
    };
    Some(lock.lock_owned().await)
  }

  /// Like `lock_muse_turn`, but reports contention instead of silently
  /// waiting: `Queued(lock)` means another turn for this account is still
  /// running, so the caller can mark its message as queued (排队中) before
  /// awaiting `lock.lock_owned()`, then clear the mark once acquired.
  /// Non-Muse accounts never queue here and return `Ready(None)`.
  pub(crate) async fn try_lock_muse_turn(&self, key: &AccountKey) -> MuseTurnAcquire {
    if !key.provider_id.is_muse() {
      return MuseTurnAcquire::Ready(None);
    }
    let lock = {
      let mut locked = self.inner.lock().await;
      Arc::clone(locked.group_member_locks.entry(base_account_key(key)).or_default())
    };
    match Arc::clone(&lock).try_lock_owned() {
      Ok(guard) => MuseTurnAcquire::Ready(Some(guard)),
      Err(_) => MuseTurnAcquire::Queued(lock),
    }
  }

  async fn send_muse_protocol_with_tracking(
    &self,
    key: &AccountKey,
    proxy_url: Option<&Url>,
    cookie_header: &str,
    prompt: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
  ) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
    let base_key = base_account_key(key);
    {
      let mut locked = self.inner.lock().await;
      *locked
        .in_flight_protocol_muse
        .entry(base_key.clone())
        .or_insert(0) += 1;
      locked.recent_muse_activity_ms.insert(base_key.clone(), now_ms());
    }
    let muse_auto = crate::protocol_muse::MuseInlineAutoApprove {
      enabled: &self.auto_approve,
      max_rounds: MAX_PROTOCOL_AUTO_APPROVALS,
      pick_decision: &pick_muse_auto_approve_decision,
    };
    let res = crate::protocol_muse::send_and_stream_reply_with_auto_approve(
      proxy_url,
      cookie_header,
      prompt,
      attachments,
      progress_tx,
      Some(&muse_auto),
      checkpoint,
    )
    .await;
    let mut locked = self.inner.lock().await;
    if let Some(cnt) = locked.in_flight_protocol_muse.get_mut(&base_key) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        locked.in_flight_protocol_muse.remove(&base_key);
      }
    }
    let now = now_ms();
    locked.recent_muse_activity_ms.insert(base_key, now);
    locked
      .recent_muse_activity_ms
      .retain(|_, ts| now.saturating_sub(*ts) <= 300_000);
    res
  }

  /// Direct-chat send with server-session reuse (see
  /// protocol_muse::send_direct_session_stream_reply). Separate from
  /// send_muse_protocol_with_tracking, which IM-bridge and other
  /// no-binding callers keep using unchanged.
  #[allow(clippy::too_many_arguments)]
  async fn send_muse_direct_session_with_tracking(
    &self,
    key: &AccountKey,
    bound_thread_url: Option<&str>,
    proxy_url: Option<&Url>,
    cookie_header: &str,
    prompt_fresh: &str,
    prompt_with_history: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
  ) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
    let base_key = base_account_key(key);
    {
      let mut locked = self.inner.lock().await;
      *locked
        .in_flight_protocol_muse
        .entry(base_key.clone())
        .or_insert(0) += 1;
      locked.recent_muse_activity_ms.insert(base_key.clone(), now_ms());
    }
    let muse_auto = crate::protocol_muse::MuseInlineAutoApprove {
      enabled: &self.auto_approve,
      max_rounds: MAX_PROTOCOL_AUTO_APPROVALS,
      pick_decision: &pick_muse_auto_approve_decision,
    };
    let res = crate::protocol_muse::send_direct_session_stream_reply(
      proxy_url,
      cookie_header,
      bound_thread_url,
      prompt_fresh,
      prompt_with_history,
      attachments,
      progress_tx,
      Some(&muse_auto),
      checkpoint,
    )
    .await;
    let mut locked = self.inner.lock().await;
    if let Some(cnt) = locked.in_flight_protocol_muse.get_mut(&base_key) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        locked.in_flight_protocol_muse.remove(&base_key);
      }
    }
    let now = now_ms();
    locked.recent_muse_activity_ms.insert(base_key, now);
    locked
      .recent_muse_activity_ms
      .retain(|_, ts| now.saturating_sub(*ts) <= 300_000);
    res
  }

  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn send_muse_side_chat_with_tracking(
    &self,
    key: &AccountKey,
    title: &str,
    proxy_url: Option<&Url>,
    cookie_header: &str,
    prompt: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
  ) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
    let base_key = base_account_key(key);
    {
      let mut locked = self.inner.lock().await;
      *locked
        .in_flight_protocol_muse
        .entry(base_key.clone())
        .or_insert(0) += 1;
      locked.recent_muse_activity_ms.insert(base_key.clone(), now_ms());
    }
    let muse_auto = crate::protocol_muse::MuseInlineAutoApprove {
      enabled: &self.auto_approve,
      max_rounds: MAX_PROTOCOL_AUTO_APPROVALS,
      pick_decision: &pick_muse_auto_approve_decision,
    };
    let res = crate::protocol_muse::send_side_chat_stream_reply(
      &key.uuid,
      title,
      proxy_url,
      cookie_header,
      prompt,
      attachments,
      progress_tx,
      Some(&muse_auto),
      checkpoint,
    )
    .await;
    let mut locked = self.inner.lock().await;
    if let Some(cnt) = locked.in_flight_protocol_muse.get_mut(&base_key) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        locked.in_flight_protocol_muse.remove(&base_key);
      }
    }
    let now = now_ms();
    locked.recent_muse_activity_ms.insert(base_key, now);
    locked
      .recent_muse_activity_ms
      .retain(|_, ts| now.saturating_sub(*ts) <= 300_000);
    res
  }


  /// Desktop slim build: the auto-approve watcher only starts when the
  /// feature is actually enabled (startup with it on, settings toggle, or
  /// synced config). Mobile keeps the previous always-start behaviour.
  pub(crate) fn ensure_auto_approve_watcher_started(self: &Arc<Self>, app: AppHandle) {
    // Slim build: auto-approve watcher is removed on desktop (manual
    // approval in chat still works). Mobile keeps previous behaviour.
    if cfg!(desktop) {
      return;
    }
    if self
      .auto_approve_watcher_started
      .swap(true, Ordering::SeqCst)
    {
      return;
    }
    self.start_webview_auto_approve_watcher(app);
  }

  fn start_webview_auto_approve_watcher(self: &Arc<Self>, app: AppHandle) {
    let mgr = Arc::clone(self);
    tauri::async_runtime::spawn(async move {
      let triggered_waiting: Arc<std::sync::Mutex<HashSet<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(HashSet::new()));
      let msg_auto_counts: Arc<std::sync::Mutex<HashMap<String, usize>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
      loop {
        if !mgr.auto_approve.load(Ordering::SeqCst) {
          if let Ok(mut g) = triggered_waiting.lock() {
            g.clear();
          }
          if let Ok(mut c) = msg_auto_counts.lock() {
            c.clear();
          }
          tokio::time::sleep(std::time::Duration::from_secs(4)).await;
          continue;
        }
        if let Ok(mut g) = triggered_waiting.lock() {
          if g.len() > 256 {
            g.clear();
          }
        }
        if let Ok(mut c) = msg_auto_counts.lock() {
          if c.len() > 256 {
            c.clear();
          }
        }
        let now = now_ms();
        let (targets, pending_group_approvals, pending_direct_approvals, resolving_muse_accounts) = {
          let locked = mgr.inner.lock().await;
          let mut seen = HashSet::new();
          let mut out: Vec<(AccountKey, Option<Url>)> = Vec::new();
          let mut group_ap: Vec<(String, String, String, String)> = Vec::new();
          let mut direct_ap: Vec<(ProviderId, String, String, String, String)> = Vec::new();
          let mut resolving_muse: HashSet<AccountKey> = HashSet::new();

          let mut push_muse_target = |key: &AccountKey, require_webview: bool| {
            let base = base_account_key(key);
            if !base.provider_id.is_muse() || !seen.insert(base.clone()) {
              return;
            }
            #[cfg(desktop)]
            if require_webview && !locked.warm_pool.contains_key(&base) {
              return;
            }
            if let Some(acc) = locked.store.accounts.iter().find(|a| {
              a.provider_id == base.provider_id
                && a.uuid == base.uuid
                && a.auth_state == AuthState::Authenticated
            }) {
              if require_webview && acc.lightweight_chat {
                return;
              }
              if let Ok(proxy) = Self::resolve_account_effective_proxy(&locked.store, acc) {
                out.push((base, proxy));
              }
            }
          };

          if let Some(ref slot) = locked.active_slot {
            #[cfg(mobile)]
            let webview_open = slot.view_instance_id > 0;
            #[cfg(desktop)]
            let webview_open = true;
            if webview_open {
              push_muse_target(&slot.account_key, true);
            }
          }
          #[cfg(desktop)]
          for k in locked.in_flight_group_members.keys() {
            push_muse_target(k, true);
          }
          for k in locked.in_flight_protocol_muse.keys() {
            push_muse_target(k, false);
          }
          for (k, ts) in &locked.recent_muse_activity_ms {
            if now.saturating_sub(*ts) <= 300_000 {
              push_muse_target(k, false);
            }
          }
          let can_trigger_msg = |mid: &str, aid: &str| -> bool {
            let mut trig = triggered_waiting.lock().unwrap_or_else(|e| e.into_inner());
            let mut cnts = msg_auto_counts.lock().unwrap_or_else(|e| e.into_inner());
            let used = cnts.get(mid).copied().unwrap_or(0);
            if used >= MAX_PROTOCOL_AUTO_APPROVALS {
              return false;
            }
            if trig.insert((mid.to_string(), aid.to_string())) {
              cnts.insert(mid.to_string(), used + 1);
              true
            } else {
              false
            }
          };
          for g in &locked.store.group_chats {
            for m in &g.messages {
              if m.status != GroupReplyStatus::WaitingApproval {
                continue;
              }
              let (Some(sender_key), Some(ap)) = (m.sender.as_ref(), m.pending_approval.as_ref()) else {
                continue;
              };
              let ap_prov = ap.provider.trim();
              if ap_prov != "muse" && ap_prov != "hark" {
                continue;
              }
              if sender_key.provider_id.is_muse() && ap_prov == "muse" {
                resolving_muse.insert(base_account_key(sender_key));
              }
              if sender_key.provider_id.is_muse() || sender_key.provider_id.is_hark() {
                if let Some(decision) = pick_protocol_auto_approve_decision(&sender_key.provider_id, ap) {
                  if can_trigger_msg(&m.id, &ap.approval_id) {
                    group_ap.push((g.id.clone(), m.id.clone(), ap.approval_id.clone(), decision));
                  }
                }
              }
            }
          }
          for c in &locked.store.cue_direct_chats {
            let pid = c.provider_id.clone().unwrap_or_else(ProviderId::cue);
            for m in &c.messages {
              if m.status != GroupReplyStatus::WaitingApproval {
                continue;
              }
              let Some(ap) = m.pending_approval.as_ref() else {
                continue;
              };
              let ap_prov = ap.provider.trim();
              if ap_prov != "muse" && ap_prov != "hark" {
                continue;
              }
              let k = AccountKey {
                provider_id: pid.clone(),
                uuid: c.account_uuid.clone(),
              };
              if pid.is_muse() && ap_prov == "muse" {
                resolving_muse.insert(base_account_key(&k));
              }
              if pid.is_muse() || pid.is_hark() {
                if let Some(decision) = pick_protocol_auto_approve_decision(&pid, ap) {
                  if can_trigger_msg(&m.id, &ap.approval_id) {
                    direct_ap.push((pid.clone(), c.account_uuid.clone(), m.id.clone(), ap.approval_id.clone(), decision));
                  }
                }
              }
            }
          }
          (out, group_ap, direct_ap, resolving_muse)
        };

        for (gid, mid, aid, decision) in pending_group_approvals {
          let mgr_g = Arc::clone(&mgr);
          let app_g = app.clone();
          let trig_g = Arc::clone(&triggered_waiting);
          tauri::async_runtime::spawn(async move {
            if mgr_g
              .resolve_group_approval(&app_g, gid, mid.clone(), decision, None)
              .await
              .is_err()
            {
              if let Ok(mut trig) = trig_g.lock() {
                trig.remove(&(mid, aid));
              }
            }
          });
        }
        for (pid, uuid, mid, aid, decision) in pending_direct_approvals {
          let mgr_d = Arc::clone(&mgr);
          let app_d = app.clone();
          let trig_d = Arc::clone(&triggered_waiting);
          tauri::async_runtime::spawn(async move {
            if mgr_d
              .resolve_direct_approval(&app_d, pid.as_str(), &uuid, &mid, &decision)
              .await
              .is_err()
            {
              if let Ok(mut trig) = trig_d.lock() {
                trig.remove(&(mid, aid));
              }
            }
          });
        }

        let targets: Vec<(AccountKey, Option<Url>)> = targets
          .into_iter()
          .filter(|(k, _)| !resolving_muse_accounts.contains(k))
          .collect();
        if targets.is_empty() {
          tokio::time::sleep(std::time::Duration::from_secs(3)).await;
          continue;
        }
        for (key, proxy_url) in targets {
          let cookie_header = mgr
            .read_protocol_cookie_header_for_key(&app, &key)
            .await
            .unwrap_or_default();
          if cookie_header.trim().is_empty() {
            continue;
          }
          let _ = crate::protocol_muse::poll_and_decide_pending_approvals(
            proxy_url.as_ref(),
            &cookie_header,
            pick_muse_auto_approve_decision,
          )
          .await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
      }
    });
  }

  // Desktop slim build: this watcher is intentionally never started
  // (no background JS polling of warm webviews). Event-driven reply
  // notifications from group/direct completion still work.
  #[cfg(desktop)]
  #[allow(dead_code)]
  fn start_webview_reply_notify_watcher(self: &Arc<Self>, app: AppHandle) {
    let mgr = Arc::clone(self);
    let pop_js = r#"(() => {
  try {
    if (typeof window.__maamPopWebReply !== 'function') return 'null';
    return JSON.stringify(window.__maamPopWebReply());
  } catch (_) {
    return 'null';
  }
})()"#;
    tauri::async_runtime::spawn(async move {
      let mut tick_idx: u64 = 0;
      loop {
        let notify_enabled = {
          let locked = mgr.inner.lock().await;
          let s = &locked.store.settings;
          s.reply_notification_enabled || s.reply_sound_enabled
        };
        if !notify_enabled {
          tokio::time::sleep(std::time::Duration::from_secs(3)).await;
          continue;
        }

        let targets: Vec<(AccountKey, String, String, String)> = {
          let now = now_ms();
          let slow_tick = tick_idx % 6 == 0;
          let locked = mgr.inner.lock().await;
          let mut out = Vec::new();
          for (key, entry) in &locked.warm_pool {
            if !entry.paint_ready || entry.suspended.load(Ordering::SeqCst) {
              continue;
            }
            if locked.in_flight_group_members.keys().any(|k| base_account_key(k) == *key) {
              continue;
            }
            let is_visible = locked
              .active_slot
              .as_ref()
              .is_some_and(|s| &s.account_key == key)
              || (!locked.desktop_extra_blocked
                && locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == key));
            if !is_visible && now.saturating_sub(entry.last_used_ms) > 5 * 60_000 && !slow_tick {
              continue;
            }
            let Some(acc) = locked
              .store
              .accounts
              .iter()
              .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            else {
              continue;
            };
            if acc.lightweight_chat {
              continue;
            }
            let short_name = resolve_provider(&key.provider_id)
              .map(|spec| spec.info.short_name)
              .unwrap_or_else(|| key.provider_id.as_str().to_string());
            out.push((
              key.clone(),
              entry.webview_label.clone(),
              short_name,
              acc.alias.clone(),
            ));
          }
          out
        };

        if !targets.is_empty() {
          for (key, label, short_name, alias) in targets {
            let Some(wv) = app.get_webview(&label) else {
              continue;
            };
            let Some(val) = Self::eval_json_callback(&wv, pop_js).await else {
              continue;
            };
            let seq = val.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
            if seq == 0 {
              continue;
            }
            let snippet = val
              .get("snippet")
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .unwrap_or_else(|| mgr.notification_text("网页会话收到新回复", "New reply in the web session"))
              .to_string();
            mgr
              .notify_ai_reply(
                &app,
                "direct",
                format!("{short_name} · {alias}"),
                snippet,
                Some(key.provider_id.as_str().to_string()),
                Some(key.uuid.clone()),
                None,
              )
              .await;
          }
        }

        tick_idx = tick_idx.wrapping_add(1);
        // Perf: reply notifications are off by default; when re-enabled,
        // poll every 5s instead of 1.5s to cut cross-process JS evals.
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
      }
    });
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub fn minimize_to_tray_enabled(&self) -> bool {
    self.minimize_to_tray.load(Ordering::SeqCst)
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub fn set_main_window_focused(&self, focused: bool) {
    self.main_window_focused.store(focused, Ordering::SeqCst);
  }

  pub fn flush_pending_persist_on_exit(&self) {
    // Blocking flush with a bounded wait: a contended inner lock must not
    // silently drop the pending window (which now also covers saves that
    // previously failed and are awaiting retry). Cap the wait so exit
    // cannot hang forever on a wedged lock holder.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
      match self.inner.try_lock() {
        Ok(mut locked) => {
          locked.flush_pending_persist();
          return;
        }
        Err(_) => {
          if std::time::Instant::now() >= deadline {
            eprintln!("[persist] exit flush gave up after 3s waiting for inner lock");
            return;
          }
          std::thread::sleep(std::time::Duration::from_millis(20));
        }
      }
    }
  }

  pub fn set_ui_language(&self, english: bool) {
    self.ui_english.store(english, Ordering::Relaxed);
  }

  fn notification_text<'a>(&self, chinese: &'a str, english: &'a str) -> &'a str {
    if self.ui_english.load(Ordering::Relaxed) { english } else { chinese }
  }

  #[cfg_attr(not(has_local_extensions), allow(dead_code))]
  pub(crate) fn format_notification_preview(content: &str, has_media: bool, english: bool) -> String {
    let collapsed = content.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
      return match (has_media, english) {
        (true, true) => "[Image or attachment received]",
        (false, true) => "New reply received",
        (true, false) => "[收到图片/附件回复]",
        (false, false) => "收到新回复",
      }.to_string();
    }
    let mut chars = trimmed.chars();
    let head: String = chars.by_ref().take(80).collect();
    if chars.next().is_some() {
      format!("{head}…")
    } else {
      head
    }
  }

  pub fn take_notification_target(&self, id: i32) -> Option<NotificationClickTarget> {
    self
      .notification_targets
      .lock()
      .ok()
      .and_then(|mut map| map.remove(&id))
  }

  pub fn app_lock(&self) -> Arc<crate::app_lock::AppLock> {
    Arc::clone(&self.app_lock)
  }

  /// Mirror the authoritative `AppLock` state into `InnerState` after any
  /// lock transition, so layout/snapshot code holding only `InnerState`
  /// sees it.
  pub async fn sync_app_lock_flag(&self) {
    let status = self.app_lock.status();
    let mut locked = self.inner.lock().await;
    locked.app_locked = status.locked;
    locked.app_lock_status = status;
  }

  /// Locally stored cloud account session (internal use only; never sent
  /// to the frontend). Used by the forgot-PIN reset verification.
  pub async fn cloud_account_session(&self) -> crate::storage::CloudAccountSession {
    self.inner.lock().await.store.cloud_account.clone()
  }

  pub fn stash_pending_cue_callback(&self, callback_url: String) {
    if let Ok(mut slot) = self.pending_cue_callback.lock() {
      *slot = Some(callback_url);
    }
  }

  pub fn take_pending_cue_callback(&self) -> Option<String> {
    self
      .pending_cue_callback
      .lock()
      .ok()
      .and_then(|mut slot| slot.take())
  }

  pub fn stash_pending_notification_target(&self, target: NotificationClickTarget) {
    if let Ok(mut slot) = self.pending_notification_target.lock() {
      *slot = Some(target);
    }
  }

  pub fn take_pending_notification_target(&self) -> Option<NotificationClickTarget> {
    self
      .pending_notification_target
      .lock()
      .ok()
      .and_then(|mut slot| slot.take())
  }

  pub(crate) fn mark_store_dirty(&self) {
    self.store_mutation_version.fetch_add(1, Ordering::SeqCst);
  }

  /// While an account page is opening (active slot not yet
  /// committed) the WebView load is the memory peak; an automatic
  /// push retry must not pile its own peak on top. Bounded so a
  /// slot stuck uncommitted cannot starve sync forever.
  pub(super) fn should_pause_auto_push_for_opening(
    opening_first_seen_ms: Option<u64>,
    now: u64,
  ) -> bool {
    match opening_first_seen_ms {
      Some(first_seen) => now.saturating_sub(first_seen) < 120_000,
      None => false,
    }
  }

  /// Startup restore guard (desktop last_committed auto-open): the
  /// attempt is recorded before reopening and cleared after 60s of
  /// stable running. Finding the same account's record at the next
  /// launch means the previous auto-open never stabilized (crash /
  /// OS kill while opening), so this launch stays on the manager
  /// page instead of looping. Stale records (>7 days, matching the
  /// mobile UI-state horizon) and other accounts never block.
  pub(super) fn restore_guard_blocks(
    prev: Option<(&AccountKey, u64)>,
    key: &AccountKey,
    now: u64,
  ) -> bool {
    match prev {
      Some((prev_key, started_at_ms)) => {
        prev_key == key && now.saturating_sub(started_at_ms) <= 7 * 24 * 60 * 60 * 1000
      }
      None => false,
    }
  }

  fn restore_guard_path(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join("restore-guard.json")
  }

  fn read_restore_guard(app_data_dir: &Path) -> Option<(AccountKey, u64)> {
    let raw = std::fs::read_to_string(Self::restore_guard_path(app_data_dir)).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let provider_id = ProviderId::parse(value.get("providerId")?.as_str()?)?;
    let uuid = normalize_uuid(value.get("uuid")?.as_str()?)?;
    let started_at_ms = value.get("startedAtMs")?.as_u64()?;
    Some((
      AccountKey {
        provider_id,
        uuid,
      },
      started_at_ms,
    ))
  }

  fn write_restore_guard(app_data_dir: &Path, key: &AccountKey, started_at_ms: u64) {
    let value = serde_json::json!({
      "providerId": key.provider_id.as_str(),
      "uuid": key.uuid,
      "startedAtMs": started_at_ms,
    });
    let _ = std::fs::write(
      Self::restore_guard_path(app_data_dir),
      value.to_string(),
    );
  }

  fn clear_restore_guard_if_matches(
    app_data_dir: &Path,
    key: &AccountKey,
    started_at_ms: u64,
  ) {
    if let Some((prev_key, prev_started)) = Self::read_restore_guard(app_data_dir) {
      if &prev_key == key && prev_started == started_at_ms {
        let _ = std::fs::remove_file(Self::restore_guard_path(app_data_dir));
      }
    }
  }

  /// Opening-peak stagger for the two background auto-push loops:
  /// while an account page is opening, skip this tick (the dirty
  /// marker stays, so the push happens once the page commits).
  /// Failure backoff itself lives inside run_cloud_auto_push.
  async fn auto_push_paused_for_opening(
    &self,
    opening_first_seen: &mut Option<(AccountKey, u64)>,
  ) -> bool {
    let opening_key = {
      let locked = self.inner.lock().await;
      locked
        .active_slot
        .as_ref()
        .filter(|slot| !slot.committed)
        .map(|slot| slot.account_key.clone())
    };
    let Some(key) = opening_key else {
      *opening_first_seen = None;
      return false;
    };
    let now = now_ms();
    let first_seen = match opening_first_seen {
      Some((seen_key, seen_ms)) if seen_key == &key => *seen_ms,
      _ => {
        *opening_first_seen = Some((key, now));
        now
      }
    };
    Self::should_pause_auto_push_for_opening(Some(first_seen), now)
  }

  fn send_system_notification(app: &AppHandle, notif_id: i32, title: &str, body: &str) {
    use tauri_plugin_notification::{NotificationExt, PermissionState};
    let notif = app.notification();
    let mut perm = notif.permission_state().unwrap_or(PermissionState::Denied);
    if matches!(perm, PermissionState::Prompt | PermissionState::PromptWithRationale) {
      perm = notif.request_permission().unwrap_or(PermissionState::Denied);
    }
    if perm == PermissionState::Granted {
      let _ = notif.builder().id(notif_id).title(title).body(body).show();
    }
  }

  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn notify_ai_reply(
    &self,
    app: &AppHandle,
    kind: &str,
    mut title: String,
    mut body: String,
    mut provider_id: Option<String>,
    mut account_uuid: Option<String>,
    mut group_id: Option<String>,
  ) {
    if self.app_lock.is_locked() {
      title = self
        .notification_text("智能组织引擎", "Smart Organization Engine")
        .to_string();
      body = self
        .notification_text("收到新回复，解锁后查看", "New reply received. Unlock to view.")
        .to_string();
      provider_id = None;
      account_uuid = None;
      group_id = None;
    }
    let (show_popup, play_sound, only_when_background, is_same_chat) = {
      let locked = self.inner.lock().await;
      let settings = &locked.store.settings;
      let same_chat = match kind {
        "direct" => {
          locked.active_group_id.is_none()
            && locked.active_slot.as_ref().is_some_and(|slot| {
              Some(slot.account_key.provider_id.as_str()) == provider_id.as_deref()
                && Some(slot.account_key.uuid.as_str()) == account_uuid.as_deref()
            })
        }
        "group" => {
          locked.active_group_id.is_some()
            && locked.active_group_id.as_deref() == group_id.as_deref()
        }
        _ => false,
      };
      (
        settings.reply_notification_enabled,
        settings.reply_sound_enabled,
        settings.notify_only_when_background,
        same_chat,
      )
    };

    if !show_popup && !play_sound {
      return;
    }
    if only_when_background
      && cfg!(desktop)
      && self.main_window_focused.load(Ordering::SeqCst)
      && is_same_chat
    {
      return;
    }

    #[cfg(desktop)]
    let window_focused = self.main_window_focused.load(Ordering::SeqCst);
    #[cfg(not(desktop))]
    let window_focused = false;

    // App-lock notification redaction lives at the top of this fn
    // (backend state, localized text, ids cleared) — single place.

    let payload = AiReplyNotificationPayload {
      kind: kind.to_string(),
      title: title.clone(),
      body: body.clone(),
      provider_id: provider_id.clone(),
      account_uuid: account_uuid.clone(),
      group_id: group_id.clone(),
      play_sound,
      show_popup,
      only_when_background,
      window_focused,
    };
    let _ = app.emit("ai-reply-notify", &payload);

    if show_popup {
      let notif_id = self.notification_seq.fetch_add(1, Ordering::SeqCst);
      if let Ok(mut map) = self.notification_targets.lock() {
        if map.len() > 100 {
          if let Some(oldest_key) = map.keys().min().copied() {
            map.remove(&oldest_key);
          }
        }
        map.insert(
          notif_id,
          NotificationClickTarget {
            kind: kind.to_string(),
            provider_id,
            account_uuid,
            group_id,
          },
        );
      }
      let app_h = app.clone();
      let title_owned = title;
      let body_owned = body;
      let _ = tokio::task::spawn_blocking(move || {
        Self::send_system_notification(&app_h, notif_id, &title_owned, &body_owned);
      });
    }
  }

  fn clear_account_health_alert(&self, key: &AccountKey, alert_kind: &str) {
    if let Ok(mut set) = self.alerted_account_states.lock() {
      set.remove(&(key.clone(), alert_kind.to_string()));
    }
  }

  async fn maybe_emit_account_health_alert(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    alias: &str,
    provider_label: &str,
    alert_kind: &str,
    message: &str,
  ) {
    let inserted = self
      .alerted_account_states
      .lock()
      .map(|mut set| set.insert((key.clone(), alert_kind.to_string())))
      .unwrap_or(false);
    if !inserted {
      return;
    }
    self
      .notify_ai_reply(
        app,
        "alert",
        format!("{provider_label} · {alias}"),
        message.to_string(),
        Some(key.provider_id.as_str().to_string()),
        Some(key.uuid.clone()),
        None,
      )
      .await;
  }

  async fn check_and_alert_account_health(&self, app: &AppHandle, key: &AccountKey) {
    if key.provider_id.is_custom() {
      return;
    }
    let acc_opt = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .find(|a| &a.provider_id == &key.provider_id && a.uuid == key.uuid)
        .cloned()
    };
    let Some(acc) = acc_opt else {
      return;
    };
    let provider_label = resolve_provider(&acc.provider_id)
      .map(|s| s.info.short_name)
      .unwrap_or_else(|| acc.provider_id.as_str().to_string());

    if acc.auth_state == AuthState::LoggedOut {
      self
        .maybe_emit_account_health_alert(
          app,
          key,
          &acc.alias,
          &provider_label,
          "logged_out",
          self.notification_text(
            "登录态已失效，请在看板中重新登录或切换其他可用账号",
            "Your session has expired. Sign in again or switch to another account.",
          ),
        )
        .await;
      return;
    }
    self.clear_account_health_alert(key, "logged_out");

    let eval = evaluate_account_quota(&acc);
    if eval.depleted {
      self
        .maybe_emit_account_health_alert(
          app,
          key,
          &acc.alias,
          &provider_label,
          "quota_depleted",
          self.notification_text(
            "当前账号额度已耗尽，建议在看板中一键切换到其他可用账号",
            "This account has reached its usage limit. Switch to another account.",
          ),
        )
        .await;
    } else {
      self.clear_account_health_alert(key, "quota_depleted");
    }

    let now = now_ms();
    if let Some(exp) = acc.cookie_expires_at_ms {
      if exp <= now || exp.saturating_sub(now) <= 24 * 3600 * 1000 {
        let msg = if exp <= now {
          self.notification_text(
            "Cookie 已过期，请及时刷新或重新登录",
            "Your cookies have expired. Refresh or sign in again.",
          )
        } else {
          self.notification_text(
            "Cookie 将在 24 小时内过期，建议提前续签",
            "Your cookies expire within 24 hours.",
          )
        };
        self
          .maybe_emit_account_health_alert(
            app,
            key,
            &acc.alias,
            &provider_label,
            "cookie_expiring",
            msg,
          )
          .await;
      } else {
        self.clear_account_health_alert(key, "cookie_expiring");
      }
    }
  }

  pub async fn test_reply_notification(
    &self,
    app: &AppHandle,
    enable_popup: bool,
    enable_sound: bool,
  ) -> Result<(), String> {
    if !enable_popup && !enable_sound {
      return Err(self.notification_text(
        "请至少开启「系统弹窗通知」或「提示音」中的一项",
        "Enable system notifications or a notification sound.",
      ).to_string());
    }
    let title = self.notification_text("智能组织引擎 · 通知测试", "Smart Organization Engine · Test notification");
    let body = self.notification_text("AI 回复通知已启用", "AI reply notifications are enabled.");
    let permission_error = self.notification_text(
      "系统通知权限未授予，请在系统设置中允许「智能组织引擎」发送通知",
      "Allow notifications for Smart Organization Engine in your system settings.",
    );
    let send_error = self.notification_text("发送测试通知失败", "Failed to send test notification");
    let task_error = self.notification_text("通知任务异常", "Notification task failed");
    let payload = AiReplyNotificationPayload {
      kind: "test".to_string(),
      title: title.to_string(),
      body: body.to_string(),
      provider_id: None,
      account_uuid: None,
      group_id: None,
      play_sound: enable_sound,
      show_popup: enable_popup,
      only_when_background: false,
      window_focused: true,
    };
    let _ = app.emit("ai-reply-notify", &payload);

    if enable_popup {
      let app_h = app.clone();
      tokio::task::spawn_blocking(move || -> Result<(), String> {
        use tauri_plugin_notification::{NotificationExt, PermissionState};
        let notif = app_h.notification();
        let mut perm = notif.permission_state().unwrap_or(PermissionState::Denied);
        if matches!(perm, PermissionState::Prompt | PermissionState::PromptWithRationale) {
          perm = notif.request_permission().unwrap_or(PermissionState::Denied);
        }
        if perm != PermissionState::Granted {
          return Err(permission_error.to_string());
        }
        notif
          .builder()
          .title(title)
          .body(body)
          .show()
          .map_err(|e| format!("{send_error}: {e}"))
      })
      .await
      .map_err(|e| format!("{task_error}: {e}"))??;
    }
    Ok(())
  }

  #[cfg(desktop)]
  pub fn toggle_main_window(app: &AppHandle) {
    let Some(win) = app.get_window("main") else {
      return;
    };
    let visible = win.is_visible().unwrap_or(false);
    let focused = win.is_focused().unwrap_or(false);
    if visible && focused {
      let _ = win.hide();
      crate::app_lock_gate::emit_background(app, "tray-hide");
    } else {
      let _ = win.unminimize();
      let _ = win.show();
      let _ = win.set_focus();
      // Tray / global shortcut while locked: lock screen only.
      crate::app_lock_gate::emit_entry_while_locked(app, "toggle-main-window");
    }
  }

  #[cfg(desktop)]
  pub(crate) fn register_desktop_stop_shortcut(app: &AppHandle) {
    use tauri::Emitter;
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

    let gs = app.global_shortcut();
    let _ = gs.on_shortcut("CommandOrControl+Shift+Escape", |app_cb, _hotkey, event| {
      if event.state == ShortcutState::Pressed {
        crate::desktop_tools::trigger_emergency_stop();
        let _ = app_cb.emit(
          "desktop-control-progress",
          crate::desktop_tools::DesktopControlProgress {
            active: false,
            step: 0,
            max_steps: 0,
            action: "已触发急停".to_string(),
            target_name: String::new(),
          },
        );
      }
    });
  }

  #[cfg(desktop)]
  async fn apply_global_shortcut_on(app: &AppHandle, shortcut: &str) -> Result<bool, String> {
    // Slim build: global shortcuts (incl. desktop-control stop) removed.
    let _ = (app, shortcut);
    return Ok(false);
    #[allow(unreachable_code)]
    let trimmed = shortcut.trim().to_string();
    let app_handle = app.clone();
    tokio::task::spawn_blocking(move || {
      use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

      let gs = app_handle.global_shortcut();
      let _ = gs.unregister_all();
      Self::register_desktop_stop_shortcut(&app_handle);
      if trimmed.is_empty() {
        return Ok(false);
      }
      gs.on_shortcut(trimmed.as_str(), move |app_cb, _hotkey, event| {
        if event.state == ShortcutState::Pressed {
          Self::toggle_main_window(app_cb);
        }
      })
      .map_err(|e| format!("快捷键格式无效或已被其他应用占用: {e}"))?;
      Ok(true)
    })
    .await
    .map_err(|e| format!("应用全局快捷键中断: {e}"))?
  }

  pub(crate) fn snapshot_from_locked(locked: &InnerState) -> ManagerSnapshot {
    let (active_account, switching_account) = match &locked.active_slot {
      Some(slot) if slot.committed => (Some(slot.account_key.clone()), None),
      Some(slot) => (None, Some(slot.account_key.clone())),
      None => (None, None),
    };

    #[cfg(desktop)]
    let warm_accounts = locked
      .warm_pool
      .values()
      .filter(|e| e.paint_ready)
      .map(|e| e.account_key.clone())
      .collect::<Vec<_>>();

    #[cfg(not(desktop))]
    let warm_accounts = Vec::new();

    let mut providers = all_provider_infos();
    if !locked.store.settings.provider_order.is_empty() {
      let rank: HashMap<&str, usize> = locked
        .store
        .settings
        .provider_order
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.as_str(), idx))
        .collect();
      providers.sort_by_key(|p| rank.get(p.id.as_str()).copied().unwrap_or(usize::MAX));
    }
    let account_errors = locked
      .account_page_errors
      .iter()
      .map(|(k, msg)| AccountPageError {
        provider_id: k.provider_id.clone(),
        uuid: k.uuid.clone(),
        message: msg.clone(),
      })
      .collect::<Vec<_>>();

    let mut snap = ManagerSnapshot {
      platform: current_platform_name(),
      providers,
      accounts: locked.store.accounts.clone(),
      selected_provider_id: locked.selected_provider_id.clone(),
      active_account,
      switching_account,
      warm_accounts,
      last_committed: locked.store.last_committed.clone(),
      pending_cleanup: locked.store.pending_cleanup.clone(),
      conflicts: locked.conflicts.clone(),
      notice: locked.notice.clone(),
      modal_active: locked.modal_active,
      settings: locked.store.settings.clone(),
      global_shortcut_active: locked.global_shortcut_active,
      global_shortcut_error: locked.global_shortcut_error.clone(),
      group_chats: locked.store.group_chats.clone(),
      history_starts: locked.storage.history_starts(),
      active_group_id: locked.active_group_id.clone(),
      external_agents: slim_external_agents_for_snapshot(&locked.store.external_agents),
      cue_direct_chats: locked.store.cue_direct_chats.clone(),
      proxy_pools: slim_proxy_pools_for_snapshot(&locked.store.proxy_pools),
      account_errors,
      cue_browser_waiting_uuid: locked.cue_browser_waiting_uuid.clone(),
      hark_browser_waiting_uuid: locked.hark_browser_waiting_uuid.clone(),
      dot_browser_waiting_uuid: locked.dot_browser_waiting_uuid.clone(),
      dot_oauth_authorize_url: locked.dot_oauth_authorize_url.clone(),
      official_relay_url: crate::sync_bundle::official_relay_url(),
      official_server_url: crate::self_hosted_sync::official_server_url(),
      protocol_capture_enabled: locked.protocol_capture_enabled,
      custom_providers: locked.store.custom_providers.clone(),
      prompt_templates: slim_prompt_templates_for_snapshot(&locked.store.prompt_templates),
      notes: slim_notes_for_snapshot(&locked.store.notes),
      self_hosted_sync_status: locked.self_hosted_sync_status.clone(),
      local_device_id: locked.store.settings.webdav.sync_device_id.clone(),
      local_device_name: crate::self_hosted_sync::default_device_name(),
      remote_control_sync_allowed: crate::extensions::is_remote_control_sync_allowed(
        &locked.store.settings.webdav.url,
      ),
      cloud_account: locked
        .store
        .cloud_account
        .to_snapshot(crate::self_hosted_sync::official_server_url().as_deref()),
      remote_hosts: if crate::extensions::is_remote_control_sync_allowed(
        &locked.store.settings.webdav.url,
      ) {
        locked.remote_hosts.values().cloned().collect()
      } else {
        Vec::new()
      },
      app_lock: locked.app_lock_status.clone(),
    };
    if locked.app_locked {
      redact_snapshot_for_lock(&mut snap);
    }
    snap
  }

  fn resolve_account_pool_route_candidates(
    store: &AccountsStoreFile,
    pool_id: &str,
    account_uuid: &str,
    provider_id: &str,
    alias: Option<&str>,
    session_nonce: Option<&str>,
    preferred_node_id: Option<&str>,
    expand_rand: bool,
  ) -> Result<Option<(String, Vec<(String, String, Url)>, usize, bool, bool)>, String> {
    let Some(pool) = store.proxy_pools.iter().find(|p| p.id == pool_id) else {
      return Ok(None);
    };
    let sb_nodes = crate::singbox_sidecar::get_pool_local_nodes(&pool.id);
    let mut candidates: Vec<(String, String, Url)> =
      Vec::with_capacity(pool.proxies.len() + sb_nodes.len());
    for raw in &pool.proxies {
      let resolved = platform::resolve_proxy_url_template_with_session(
        raw,
        provider_id,
        account_uuid,
        alias,
        session_nonce,
        expand_rand,
      );
      if let Some(url) = platform::parse_account_proxy(&resolved)? {
        candidates.push((format!("manual:{raw}"), raw.clone(), url));
      }
    }
    for n in sb_nodes {
      #[cfg(mobile)]
      if !pool.subscription_nodes.iter().any(|node| node.enabled && node.id == n.node_id) {
        continue;
      }
      #[cfg(mobile)]
      let proxy_url = if expand_rand {
        n.url
      } else {
        let port = n.url.port().ok_or_else(|| "订阅节点缺少本地端口".to_string())?;
        Url::parse(&format!("socks5h://127.0.0.1:{port}")).map_err(|error| error.to_string())?
      };
      #[cfg(desktop)]
      let proxy_url = n.url;
      candidates.push((n.node_id, n.name, proxy_url));
    }
    if let Some(preferred) = preferred_node_id
      .map(str::trim)
      .filter(|id| !id.is_empty())
    {
      candidates.retain(|(id, _, _)| id == preferred);
    }
    if candidates.is_empty() {
      return Ok(None);
    }
    let clean_pref = preferred_node_id.map(str::trim).filter(|s| !s.is_empty());
    let (active_idx, pinned) = match clean_pref.and_then(|pref| {
      candidates.iter().position(|(id, _, _)| id == pref)
    }) {
      Some(idx) => (idx, true),
      None => (
        crate::proxy_bridge::hash_pool_node_index(account_uuid, candidates.len()),
        false,
      ),
    };
    Ok(Some((
      pool.name.clone(),
      candidates,
      active_idx,
      pinned,
      pool.dynamic_rotating,
    )))
  }

  #[allow(dead_code)]
  pub async fn app_data_dir(&self) -> PathBuf {
    self.inner.lock().await.app_data_dir.clone()
  }

  #[cfg(desktop)]
  #[allow(dead_code)]
  pub async fn resolve_external_proxy_url(
    &self,
    scope_id: &str,
    platform_tag: &str,
    label: Option<&str>,
    proxy_pool_id: Option<&str>,
    proxy_url: Option<&str>,
  ) -> Result<Option<Url>, String> {
    // Slim build: desktop is direct-only (system VPN); proxy pools and
    // per-scope proxies are disabled, stored config is kept for sync compat.
    let _ = (scope_id, platform_tag, label, proxy_pool_id, proxy_url);
    return Ok(None);
    #[allow(unreachable_code)]
    let locked = self.inner.lock().await;
    if let Some(pool_id) = proxy_pool_id.map(str::trim).filter(|s| !s.is_empty()) {
      if let Some((_, candidates, active_idx, pinned, dynamic_rotating)) =
        Self::resolve_account_pool_route_candidates(
          &locked.store,
          pool_id,
          scope_id,
          platform_tag,
          label,
          None,
          None,
          false,
        )?
      {
        let urls = candidates.into_iter().map(|(_, _, u)| u).collect();
        let preferred_idx = if pinned { Some(active_idx) } else { None };
        let local_url = crate::proxy_bridge::resolve_pool_http_proxy(
          scope_id,
          pool_id,
          urls,
          preferred_idx,
          dynamic_rotating,
        )?;
        return Ok(Some(local_url));
      }
      return Err("绑定的代理池没有可用节点".to_string());
    }
    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
      let expanded = platform::resolve_proxy_url_template_with_session(
        raw_proxy,
        platform_tag,
        scope_id,
        label,
        None,
        false,
      );
      return platform::parse_account_proxy(&expanded);
    }
    Ok(None)
  }

  pub(crate) fn resolve_account_effective_proxy(
    store: &AccountsStoreFile,
    account: &AccountRecord,
  ) -> Result<Option<Url>, String> {
    // Slim build: desktop accounts always connect directly (system VPN).
    // Proxy pool / per-account / relay proxy config remains in storage for
    // sync compatibility and mobile, but is never applied on desktop.
    #[cfg(desktop)]
    {
      let _ = (store, account);
      return Ok(None);
    }
    #[cfg(not(desktop))]
    if let Some(pool_id) = account.proxy_pool_id.as_deref() {
      if let Some((_, candidates, active_idx, pinned, dynamic_rotating)) =
        Self::resolve_account_pool_route_candidates(
          store,
          pool_id,
          &account.uuid,
          account.provider_id.as_str(),
          Some(&account.alias),
          account.proxy_session_nonce.as_deref(),
          account.proxy_pool_node_id.as_deref(),
          false,
        )?
      {
        let urls = candidates.into_iter().map(|(_, _, u)| u).collect();
        let preferred_idx = if pinned { Some(active_idx) } else { None };
        let local_url = crate::proxy_bridge::resolve_pool_http_proxy(
          &account.uuid,
          pool_id,
          urls,
          preferred_idx,
          dynamic_rotating,
        )?;
        return Ok(Some(local_url));
      }
      if let Some(err) = crate::singbox_sidecar::last_sync_error() {
        return Err(format!("代理池内核未就绪，已阻止直连（{err}）"));
      }
      return Err("绑定的代理池或指定节点不可用，已阻止直连".to_string());
    }
    let resolved_single = platform::resolve_proxy_url_template_with_session(
      account.proxy_url.as_deref().unwrap_or_default(),
      account.provider_id.as_str(),
      &account.uuid,
      Some(&account.alias),
      account.proxy_session_nonce.as_deref(),
      false,
    );
    if account.proxy_pool_id.is_none()
      && account.proxy_via_relay
      && !resolved_single.trim().is_empty()
      && store.settings.relay_proxy.enabled
    {
      if let Some(chained) = crate::singbox_sidecar::get_chained_account_proxy(&account.uuid) {
        let local_url = crate::proxy_bridge::resolve_pool_http_proxy(
          &account.uuid,
          "__relay_chain__",
          vec![chained],
          Some(0),
          false,
        )?;
        return Ok(Some(local_url));
      }
      #[cfg(any(desktop, mobile))]
      if crate::singbox_sidecar::resolve_relay_outbound(
        &store.settings.relay_proxy,
        &store.proxy_pools,
      )
      .is_some()
      {
        return Err("中转链式代理未就绪，已阻止绕过中转直连".to_string());
      }
    }
    platform::parse_account_proxy(&resolved_single)
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn sync_bound_pool_routes(store: &AccountsStoreFile, pool_id: &str) {
    #[cfg(desktop)]
    {
      let Some(pool) = store.proxy_pools.iter().find(|p| p.id == pool_id) else {
        return;
      };
      let mut has_template = false;
      let mut parsed: Vec<Url> = Vec::new();
      for p in &pool.proxies {
        if platform::proxy_url_has_account_template(p) {
          has_template = true;
        }
        if let Ok(Some(u)) = platform::parse_account_proxy(p) {
          parsed.push(u);
        }
      }
      parsed.extend(crate::singbox_sidecar::get_pool_local_proxies(&pool.id));
      if !has_template && !parsed.is_empty() {
        crate::proxy_bridge::sync_pool_routes(&pool.id, &parsed, pool.dynamic_rotating);
      }
    }
    for acc in store
      .accounts
      .iter()
      .filter(|a| a.proxy_pool_id.as_deref() == Some(pool_id))
    {
      if let Ok(Some((_, candidates, active_idx, pinned, dynamic_rotating))) =
        Self::resolve_account_pool_route_candidates(
          store,
          pool_id,
          &acc.uuid,
          acc.provider_id.as_str(),
          Some(&acc.alias),
          acc.proxy_session_nonce.as_deref(),
          acc.proxy_pool_node_id.as_deref(),
          false,
        )
      {
        let urls = candidates.into_iter().map(|(_, _, u)| u).collect();
        let preferred_idx = if pinned { Some(active_idx) } else { None };
        crate::proxy_bridge::update_account_pool_route_if_present(
          &acc.uuid,
          pool_id,
          urls,
          preferred_idx,
          dynamic_rotating,
        );
      } else {
        crate::proxy_bridge::update_account_pool_route_if_present(
          &acc.uuid, pool_id, Vec::new(), None, false,
        );
      }
    }
  }

  fn expand_proxy_pool_entries(raw_lines: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_lines {
      let trimmed = raw.trim();
      if trimmed.is_empty() || trimmed.starts_with('#') {
        continue;
      }
      if let Some((prefix, range_part)) = trimmed.rsplit_once(':') {
        let range_clean = range_part.trim_end_matches('/');
        if let Some((start_s, end_s)) = range_clean.split_once('-') {
          if !start_s.is_empty()
            && !end_s.is_empty()
            && start_s.bytes().all(|b| b.is_ascii_digit())
            && end_s.bytes().all(|b| b.is_ascii_digit())
          {
            let start_p: u16 = start_s.parse().map_err(|_| format!("端口范围无效: {trimmed}"))?;
            let end_p: u16 = end_s.parse().map_err(|_| format!("端口范围无效: {trimmed}"))?;
            if start_p == 0 || end_p < start_p || end_p - start_p > 100 {
              return Err(format!("端口范围无效或跨度过大(最多100个): {trimmed}"));
            }
            for port in start_p..=end_p {
              let candidate = format!("{prefix}:{port}");
              let parsed = platform::parse_account_proxy(&candidate)?
                .ok_or_else(|| format!("代理地址无效: {candidate}"))?;
              let normalized = platform::format_account_proxy(&parsed);
              if seen.insert(normalized.clone()) {
                out.push(normalized);
              }
            }
            continue;
          }
        }
      }
      let parsed = platform::parse_account_proxy(trimmed)?
        .ok_or_else(|| format!("代理地址无效: {trimmed}"))?;
      let normalized = platform::format_account_proxy(&parsed);
      if seen.insert(normalized.clone()) {
        out.push(normalized);
      }
    }
    if out.is_empty() {
      return Err("请至少输入一条有效代理地址".to_string());
    }
    Ok(out)
  }

  fn sync_chained_account_routes(store: &AccountsStoreFile) {
    for acc in &store.accounts {
      if acc.proxy_pool_id.is_none() && acc.proxy_via_relay {
        let urls: Vec<Url> = if store.settings.relay_proxy.enabled {
          crate::singbox_sidecar::get_chained_account_proxy(&acc.uuid)
            .into_iter()
            .collect()
        } else {
          Vec::new()
        };
        crate::proxy_bridge::update_account_pool_route_if_present(
          &acc.uuid,
          "__relay_chain__",
          urls,
          Some(0),
          false,
        );
      }
    }
  }

  pub(crate) async fn sync_singbox_runtime(&self, app: &AppHandle) -> Result<(), String> {
    // Slim build: desktop never starts the sing-box sidecar. Shut down any
    // leftover child and report success so callers proceed direct.
    #[cfg(desktop)]
    {
      let _ = app;
      crate::singbox_sidecar::shutdown_all();
    }
    #[cfg(mobile)]
    {
      let _ = app;
      static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
      let _sync_guard = SYNC_LOCK.lock().await;
      let (pools, relay_proxy, accounts) = {
        let locked = self.inner.lock().await;
        (
          locked.store.proxy_pools.clone(),
          locked.store.settings.relay_proxy.clone(),
          locked.store.accounts.clone(),
        )
      };
      let result = crate::singbox_sidecar::sync_runtime(&pools, &relay_proxy, &accounts).await;
      let locked = self.inner.lock().await;
      for pool in &locked.store.proxy_pools {
        Self::sync_bound_pool_routes(&locked.store, &pool.id);
      }
      Self::sync_chained_account_routes(&locked.store);
      for account in &locked.store.accounts {
        if account.proxy_pool_id.as_ref().is_none_or(|pool_id| {
          !locked.store.proxy_pools.iter().any(|pool| &pool.id == pool_id)
        }) && !account.proxy_via_relay
        {
          crate::proxy_bridge::update_account_pool_route_if_present(
            &account.uuid, "", Vec::new(), None, false,
          );
        }
      }
      result?;
    }
    Ok(())
  }

  /// Begin coalescing snapshot emits (dual-bundle core+large
  /// apply): emits stash the latest snapshot; the returned guard
  /// emits it once when dropped. Nested guards only emit at the
  /// outermost drop, so a core apply followed by a large apply
  /// produces a single frontend update instead of two full
  /// re-renders (mobile included; desktop already throttles).
  pub(super) fn coalesce_snapshot_emits<'a>(
    &'a self,
    app: &'a AppHandle,
  ) -> EmitCoalesceGuard<'a> {
    *self
      .emit_coalesce_depth
      .lock()
      .unwrap_or_else(|e| e.into_inner()) += 1;
    EmitCoalesceGuard { mgr: self, app }
  }

  fn end_coalesce_snapshot_emits(&self, app: &AppHandle) {
    let pending = {
      let mut depth = self
        .emit_coalesce_depth
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      *depth = depth.saturating_sub(1);
      if *depth > 0 {
        return;
      }
      self
        .emit_coalesced_snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    };
    if let Some(snap) = pending {
      self.emit_snapshot(app, &snap);
    }
  }

  /// Apply a deferred sync mode/auth stash for `key` (the user
  /// left the account, or a deferred reload is about to rebuild
  /// it). Returns whether anything was applied. Caller holds the
  /// lock; persistence is the coalesced metadata path.
  pub(super) fn apply_pending_sync_session_locked(
    locked: &mut InnerState,
    key: &AccountKey,
  ) -> bool {
    let Some(pending) = locked.sync_pending_session.remove(key) else {
      return false;
    };
    if let Some(acc) = locked
      .store
      .accounts
      .iter_mut()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
    {
      acc.lightweight_chat = pending.lightweight_chat;
      if pending.mode_updated_at_ms > acc.mode_updated_at_ms {
        acc.mode_updated_at_ms = pending.mode_updated_at_ms;
      }
      acc.auth_state = pending.auth_state;
      locked.persist_or_notify(MessageWrites::Unchanged);
      true
    } else {
      false
    }
  }

  pub(crate) fn emit_snapshot(&self, app: &AppHandle, snap: &ManagerSnapshot) {
    if *self
      .emit_coalesce_depth
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      > 0
    {
      *self
        .emit_coalesced_snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(snap.clone());
      return;
    }
    // Snapshots built before the lock engaged (or while the InnerState
    // mirror lagged) must not leak: redact at the emit boundary too.
    let redacted_snap;
    let snap = if self.app_lock.is_locked() {
      let mut clone = snap.clone();
      redact_snapshot_for_lock(&mut clone);
      redacted_snap = clone;
      &redacted_snap
    } else {
      snap
    };
    // Coalesce snapshot events in a 150ms window (leading + trailing) on
    // every platform. State changes can fire many times per second during
    // group chat; each event used to trigger a full frontend re-render,
    // and on mobile every immediate full-snapshot emit also churned
    // several MB of serialization/IPC/JS-parse garbage -- a peak-memory
    // amplifier behind the Android whole-app anomaly dialog. Only the
    // event push is throttled -- command return values are unaffected,
    // the leading edge delivers the first change of a burst immediately,
    // and the trailing edge guarantees the final state is always
    // delivered (intermediate states inside the window are dropped, the
    // last one never is). Key states (submit-pending confirmation, reply
    // completion, auth flips) therefore lag at most one 150ms window,
    // exactly as on desktop; stream text rides its own event and is not
    // throttled here.
    {
      const COALESCE_MS: u64 = 150;
      let now = std::time::Instant::now();
      let mut emit_payload: Option<serde_json::Value> = None;
      let mut schedule_delay: Option<std::time::Duration> = None;
      {
        let mut throttle = self
          .emit_throttle
          .lock()
          .unwrap_or_else(|e| e.into_inner());
        let elapsed_ms = throttle
          .last_emit
          .map(|t| now.duration_since(t).as_millis() as u64);
        if elapsed_ms.is_none_or(|ms| ms >= COALESCE_MS) {
          throttle.last_emit = Some(now);
          throttle.pending = None;
          emit_payload = build_delta_payload(&mut throttle, snap);
        } else {
          throttle.pending = Some(snap.clone());
          if !throttle.scheduled {
            throttle.scheduled = true;
            let wait = COALESCE_MS - elapsed_ms.unwrap_or(0);
            schedule_delay = Some(std::time::Duration::from_millis(wait.max(1)));
          }
        }
      }
      if let Some(payload) = emit_payload {
        let _ = app.emit("manager-state-changed", payload);
      }
      if let Some(delay) = schedule_delay {
        let throttle = Arc::clone(&self.emit_throttle);
        let app_lock = Arc::clone(&self.app_lock);
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
          tokio::time::sleep(delay).await;
          loop {
            let payload = {
              let mut guard = throttle.lock().unwrap_or_else(|e| e.into_inner());
              let pending = guard.pending.take().map(|mut pending| {
                if app_lock.is_locked() {
                  redact_snapshot_for_lock(&mut pending);
                }
                pending
              });
              match pending {
                Some(pending) => {
                  guard.last_emit = Some(std::time::Instant::now());
                  build_delta_payload(&mut guard, &pending)
                }
                None => {
                  guard.scheduled = false;
                  None
                }
              }
            };
            if let Some(payload) = payload {
              let _ = app.emit("manager-state-changed", payload);
            }
            // More state may have arrived while emitting; coalesce again
            // instead of bursting.
            let has_more = {
              let guard = throttle.lock().unwrap_or_else(|e| e.into_inner());
              guard.pending.is_some()
            };
            if !has_more {
              let mut guard = throttle.lock().unwrap_or_else(|e| e.into_inner());
              if guard.pending.is_none() {
                guard.scheduled = false;
                break;
              }
            }
            tokio::time::sleep(std::time::Duration::from_millis(COALESCE_MS)).await;
          }
        });
      }
    }
  }

  fn emit_stream_text(&self, app: &AppHandle, key: &str, id: &str, content: &str) -> bool {
    if self.app_lock.is_locked() {
      return false;
    }
    app.emit_to("manager", "manager-stream-text", (key, id, content)).is_ok()
  }

  pub async fn get_snapshot(&self) -> ManagerSnapshot {
    let mut locked = self.inner.lock().await;
    locked.self_hosted_sync_status = self.self_hosted_rt.status();
    Self::snapshot_from_locked(&locked)
  }

  pub(crate) async fn emit_current_snapshot(&self, app: &AppHandle) {
    let snap = self.get_snapshot().await;
    self.emit_snapshot(app, &snap);
  }

  pub async fn storage_error(&self) -> Option<String> {
    self.inner.lock().await.storage.error().map(str::to_owned)
  }

  pub async fn load_chat_history(&self, owner: String, before: usize) -> Result<Vec<GroupChatMessage>, String> {
    let directory = self.app_data_dir().await;
    tokio::task::spawn_blocking(move || AccountStorage::history(&directory, &owner, before))
      .await.map_err(|error| format!("读取历史消息失败：{error}"))?
  }

  pub async fn run_startup_tasks(self: &Arc<Self>, app: &AppHandle) {
    if self.storage_error().await.is_some() {
      return;
    }
    #[cfg(desktop)]
    {
      let initial_shortcut = {
        let locked = self.inner.lock().await;
        locked.store.settings.global_shortcut.clone()
      };
      let shortcut_res = Self::apply_global_shortcut_on(app, &initial_shortcut).await;
      let mut locked = self.inner.lock().await;
      match shortcut_res {
        Ok(active) => {
          locked.global_shortcut_active = active;
          locked.global_shortcut_error = None;
        }
        Err(err) => {
          locked.global_shortcut_active = false;
          locked.global_shortcut_error = Some(err);
        }
      }
      drop(locked);
      if let Err(err) = self.sync_singbox_runtime(app).await {
        // Startup auto-sync: human copy only, raw detail logged
        // and kept in last_sync_error for proxy flows.
        eprintln!("[singbox] startup resync not ready: {err}");
        let mut locked = self.inner.lock().await;
        locked.notice =
          Some("代理运行时暂时未就绪，请稍后重试或检查代理设置".to_string());
      }
      #[cfg(any(target_os = "macos", windows))]
      {
        let mgr_cue = Arc::clone(self);
        let app_cue = app.clone();
        tauri::async_runtime::spawn(async move {
          let _ = mgr_cue.ensure_cue_listener(&app_cue).await;
        });
      }
      // Slim build: browser bridge, local MCP server and IM channels are
      // never started on desktop, even if old config has them enabled.
      // Reply-notify watcher intentionally not started (desktop slim).
    }

    #[cfg(mobile)]
    {
      let fallback_dev_id = {
        let mut locked = self.inner.lock().await;
        locked.store.settings.webdav.ensure_device_id()
      };
      let (stable_id, _) =
        crate::self_hosted_sync::resolve_stable_device_identity(app, &fallback_dev_id).await;
      {
        let mut locked = self.inner.lock().await;
        if locked.store.settings.webdav.sync_device_id != stable_id {
          locked.store.settings.webdav.sync_device_id = stable_id;
          locked.persist_or_notify(MessageWrites::Unchanged);
        }
      }
      if let Err(err) = self.sync_singbox_runtime(app).await {
        eprintln!("[singbox] startup resync not ready: {err}");
        self.inner.lock().await.notice =
          Some("代理运行时暂时未就绪，请稍后重试或检查代理设置".to_string());
      }
      let mgr = Arc::clone(self);
      let app_clone = app.clone();
      let channel = tauri::ipc::Channel::new(move |body| {
        if let tauri::ipc::InvokeResponseBody::Json(raw_json) = body {
          if let Ok(evt) =
            serde_json::from_str::<crate::platform::mobile::MobileSessionEvent>(&raw_json)
          {
            let mgr_inner = Arc::clone(&mgr);
            let app_inner = app_clone.clone();
            tauri::async_runtime::spawn(async move {
              mgr_inner.handle_mobile_event(&app_inner, evt).await;
            });
          }
        }
        Ok(())
      });
      let _ = crate::platform::mobile::subscribe_events(app, channel).await;
      // Android keepalive foreground service: align the native
      // service + SharedPreferences switch with the stored setting
      // on every launch (boot receiver reads the pref before Rust
      // runs). Failure must never block startup.
      #[cfg(target_os = "android")]
      {
        let enabled = {
          let locked = self.inner.lock().await;
          locked.store.settings.android_keepalive_service
        };
        let app_fgs = app.clone();
        tauri::async_runtime::spawn(async move {
          if let Err(err) =
            crate::platform::mobile::set_keepalive_service(&app_fgs, enabled).await
          {
            eprintln!("[keepalive] startup set_keepalive_service({enabled}) failed: {err}");
          }
        });
      }
    }

    {
      // Pending-persist retry on every platform: desktop coalesced
      // saves and failed saves anywhere (e.g. a non-critical
      // last_committed write while opening an account, including on
      // mobile) are retried here until they land. 2s cadence: pending
      // persists are coalesced/failed writes, the immediate-save path
      // does not go through here, so a slower background tick only
      // delays flushes slightly while avoiding a global-lock grab
      // every 400ms at idle.
      let mgr_flush = Arc::clone(self);
      tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(2));
        interval.tick().await;
        loop {
          interval.tick().await;
          let mut locked = mgr_flush.inner.lock().await;
          if locked.pending_persist && now_ms().saturating_sub(locked.last_persist_ms) >= 400 {
            locked.flush_pending_persist();
          }
        }
      });
    }

    self.ensure_auto_approve_watcher_started(app.clone());
    crate::extensions::start_pro_background_services(app.clone(), Arc::clone(self)).await;
    self.retry_pending_cleanups(app).await;
    // Profile cleanup can fail while a WebView still holds the profile
    // (e.g. Android); retry at a low frequency instead of only at the
    // next launch, so pending_cleanup cannot wedge an account forever.
    {
      let mgr_cleanup = Arc::clone(self);
      let app_cleanup = app.clone();
      tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
          interval.tick().await;
          mgr_cleanup.retry_pending_cleanups(&app_cleanup).await;
        }
      });
    }
    {
      let webdav_cfg = {
        let locked = self.inner.lock().await;
        locked.store.settings.webdav.clone()
      };
      self
        .self_hosted_rt
        .sync_with_config(Arc::clone(self), app.clone(), webdav_cfg);
      self.emit_current_snapshot(app).await;
    }

    let mgr_sh_dirty = Arc::clone(self);
    let app_sh_dirty = app.clone();
    tauri::async_runtime::spawn(async move {
      let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(3));
      interval.tick().await;
      let mut opening_first_seen: Option<(AccountKey, u64)> = None;
      loop {
        interval.tick().await;
        let cur_ver = mgr_sh_dirty.store_mutation_version.load(Ordering::SeqCst);
        let pushed_ver = mgr_sh_dirty
          .last_pushed_mutation_version
          .load(Ordering::SeqCst);
        let large_due = mgr_sh_dirty.large_push_pending.load(Ordering::SeqCst)
          && mgr_sh_dirty
            .large_push_backoff_until_ms
            .load(Ordering::SeqCst)
            <= crate::storage::now_ms();
        if (cur_ver == 0 || cur_ver == pushed_ver) && !large_due {
          continue;
        }
        let sh_ready = {
          let locked = mgr_sh_dirty.inner.lock().await;
          let w = &locked.store.settings.webdav;
          locked.conflicts.is_empty()
            && w.provider == CloudSyncProvider::SelfHosted
            && w.auto_sync_enabled
            && w.sync_realtime_enabled
            && !w.url.trim().is_empty()
            && !w.auth_token.trim().is_empty()
            && w.sync_passphrase.trim().chars().count() >= 4
        };
        if !sh_ready {
          continue;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        // Failure backoff is inside run_cloud_auto_push; here we
        // only stagger the push away from the WebView opening peak.
        if !mgr_sh_dirty
          .auto_push_paused_for_opening(&mut opening_first_seen)
          .await
        {
          mgr_sh_dirty.run_cloud_auto_push(&app_sh_dirty, true).await;
        }
      }
    });

    let mgr_periodic = Arc::clone(self);
    let app_periodic = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
      mgr_periodic
        .run_cloud_auto_pull(&app_periodic, true)
        .await;
      let lw_keys: Vec<AccountKey> = {
        let locked = mgr_periodic.inner.lock().await;
        locked
          .store
          .accounts
          .iter()
          .filter(|a| {
            a.auth_state == AuthState::Authenticated
              && (a.provider_id.is_cue()
                || ((a.provider_id.is_xiaodou() || a.provider_id.is_dot()) && a.lightweight_chat))
          })
          .map(|a| AccountKey {
            provider_id: a.provider_id.clone(),
            uuid: a.uuid.clone(),
          })
          .collect()
      };
      for key in lw_keys {
        if key.provider_id.is_cue() {
          let _ = mgr_periodic
            .refresh_cue_account_status_with_notice(&app_periodic, &key.uuid, false)
            .await;
        } else {
          let _ = mgr_periodic
            .refresh_lightweight_account_status(&app_periodic, key, false)
            .await;
        }
      }

      let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
      interval.tick().await;
      let mut opening_first_seen: Option<(AccountKey, u64)> = None;
      loop {
        interval.tick().await;
        let interval_mins = {
          let locked = mgr_periodic.inner.lock().await;
          locked.store.settings.silent_sync_interval_mins
        };
        if interval_mins > 0 {
          mgr_periodic.trigger_silent_sync(&app_periodic, false).await;
        }
        if !mgr_periodic
          .auto_push_paused_for_opening(&mut opening_first_seen)
          .await
        {
          mgr_periodic
            .run_cloud_auto_push(&app_periodic, false)
            .await;
        }
      }
    });

    // Gemini keepalive: 9-minute cookie rotation on all platforms
    // (protocol-level, no WebView; backoff logic lives in protocol_gemini).
    {
      let mgr_gemini = Arc::clone(self);
      let app_gemini = app.clone();
      tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(540));
        interval.tick().await;
        loop {
          interval.tick().await;
          mgr_gemini.run_gemini_keepalive_tick(&app_gemini).await;
        }
      });
    }

    // Cold-account keepalive probe: every 30 minutes, accounts not
    // verified for over 8 hours get a protocol-level session check.
    {
      let mgr_keepalive = Arc::clone(self);
      let app_keepalive = app.clone();
      tauri::async_runtime::spawn(async move {
        tokio::time::sleep(tokio::time::Duration::from_secs(300)).await;
        let mut tick_index: u64 = 0;
        loop {
          mgr_keepalive
            .run_keepalive_probe_tick(&app_keepalive, tick_index)
            .await;
          tick_index = tick_index.saturating_add(1);
          tokio::time::sleep(tokio::time::Duration::from_secs(1800)).await;
        }
      });
    }

    #[cfg(desktop)]
    {
      let mgr_reclaim = Arc::clone(self);
      let app_reclaim = app.clone();
      tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
        interval.tick().await;
        loop {
          interval.tick().await;
          mgr_reclaim.reclaim_idle_desktop_webviews(&app_reclaim).await;
        }
      });
    }

    let (candidate, restore_guard_attempt) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() || locked.notice.is_some() {
        (None, None)
      } else if let Some(key) = locked.store.last_committed.clone() {
        let in_cleanup = locked.store.pending_cleanup.contains(&key);
        let exists = locked
          .store
          .accounts
          .iter()
          .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid);
        let enabled = resolve_provider(&key.provider_id)
          .is_some_and(|spec| spec.info.enabled);
        if in_cleanup || !exists {
          locked.store.last_committed = None;
          locked.persist_or_notify(MessageWrites::Unchanged);
          locked.notice = Some("上次记录的账号键不存在或已清理，已回到管理页".to_string());
          (None, None)
        } else if !enabled {
          (None, None)
        } else if cfg!(desktop)
          && Self::restore_guard_blocks(
            Self::read_restore_guard(&locked.app_data_dir)
              .as_ref()
              .map(|(prev_key, started)| (prev_key, *started)),
            &key,
            now_ms(),
          )
        {
          // Previous auto-open of this account never stabilized:
          // stay on the manager page and drop the auto-open target
          // so the next launch does not loop either. A manual open
          // re-commits last_committed as usual.
          let app_data_dir = locked.app_data_dir.clone();
          let _ = std::fs::remove_file(Self::restore_guard_path(&app_data_dir));
          crate::platform::append_crash_log(
            &app_data_dir,
            "restore_guard_block",
            &format!(
              "provider={} uuid={}",
              key.provider_id.as_str(),
              key.uuid
            ),
          );
          locked.store.last_committed = None;
          locked.persist_or_notify(MessageWrites::Unchanged);
          locked.notice = Some(
            "上次自动打开账号后应用很快退出，已停在管理页，请手动打开账号".to_string(),
          );
          (None, None)
        } else {
          locked.selected_provider_id = key.provider_id.clone();
          let attempt = if cfg!(desktop) {
            let started_at_ms = now_ms();
            Self::write_restore_guard(&locked.app_data_dir, &key, started_at_ms);
            Some((locked.app_data_dir.clone(), key.clone(), started_at_ms))
          } else {
            None
          };
          (Some(key), attempt)
        }
      } else {
        (None, None)
      }
    };

    #[cfg(mobile)]
    let (candidate, restore_guard_attempt): (
      Option<AccountKey>,
      Option<(PathBuf, AccountKey, u64)>,
    ) = {
      let _ = (candidate, restore_guard_attempt);
      (None, None)
    };

    let had_startup_candidate = candidate.is_some();
    if let Some(key) = candidate {
      let switch_result = self.switch_account_internal(app, key, true).await;
      if let Some((app_data_dir, guard_key, started_at_ms)) = restore_guard_attempt {
        if switch_result.is_err() {
          Self::clear_restore_guard_if_matches(&app_data_dir, &guard_key, started_at_ms);
        } else {
          // Stable-running clear: surviving the opening peak for a
          // minute means this restore is not a crash loop.
          tauri::async_runtime::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
            Self::clear_restore_guard_if_matches(&app_data_dir, &guard_key, started_at_ms);
          });
        }
      }
    } else {
      let snap = self.get_snapshot().await;
      self.emit_snapshot(app, &snap);
    }

    let mgr_prewarm = Arc::clone(self);
    let app_prewarm = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(std::time::Duration::from_millis(600)).await;
      mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
      if !had_startup_candidate {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
      }
    });
  }

  async fn retry_pending_cleanups(&self, app: &AppHandle) {
    let keys = {
      let locked = self.inner.lock().await;
      locked.store.pending_cleanup.clone()
    };
    if keys.is_empty() {
      return;
    }

    let mut cleared_any = false;
    for key in keys {
      let deleted = self.delete_profile_for_key(app, &key.uuid).await;
      if deleted.is_ok() {
        let mut locked = self.inner.lock().await;
        let before = locked.store.pending_cleanup.len();
        locked.store.pending_cleanup.retain(|k| k != &key);
        cleared_any = cleared_any || locked.store.pending_cleanup.len() != before;
        locked.persist_or_notify(MessageWrites::Unchanged);
      }
    }
    if cleared_any {
      // Let the frontend un-hide anything gated on pendingCleanup.
      let snap = self.get_snapshot().await;
      self.emit_snapshot(app, &snap);
    }
  }

  async fn delete_profile_for_key(&self, app: &AppHandle, uuid_str: &str) -> Result<(), String> {
    #[cfg(desktop)]
    {
      let app_data_dir = {
        let locked = self.inner.lock().await;
        locked.app_data_dir.clone()
      };
      platform::delete_desktop_profile(app, &app_data_dir, uuid_str).await
    }
    #[cfg(mobile)]
    {
      crate::platform::mobile::delete_profile(app, uuid_str).await
    }
    #[cfg(all(not(desktop), not(mobile)))]
    {
      let _ = (app, uuid_str);
      Ok(())
    }
  }

  #[cfg(desktop)]
  fn close_warm_entry(app: &AppHandle, entry: WarmDesktopEntry) {
    entry.alive_flag.store(false, Ordering::SeqCst);
    if entry.readiness.borrow().is_ok() {
      let _ = entry.readiness.send_replace(Err("该账号页面已关闭".to_string()));
    }
    entry.probe_notify.notify_one();
    if let Some(popup_label) = entry.popup_label {
      if let Some(popup_win) = app.get_webview_window(&popup_label) {
        let _ = popup_win.close();
      }
    }
    if let Some(wv) = app.get_webview(&entry.webview_label) {
      let _ = wv.hide();
      let _ = wv.close();
    }
  }

  #[cfg(desktop)]
  fn group_needs_auth_members(locked: &InnerState) -> HashSet<AccountKey> {
    locked
      .active_group_id
      .as_ref()
      .and_then(|gid| locked.store.group_chats.iter().find(|g| &g.id == gid))
      .map(|g| {
        g.messages
          .iter()
          .filter(|m| m.status == GroupReplyStatus::NeedsAuth)
          .filter_map(|m| m.sender.clone())
          .collect()
      })
      .unwrap_or_default()
  }

  #[cfg(desktop)]
  fn normalized_proxy_group(store: &AccountsStoreFile, account: &AccountRecord) -> (ProviderId, String) {
    if let Some(pool_id) = account.proxy_pool_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      if let Some(pool) = store.proxy_pools.iter().find(|p| p.id == pool_id) {
        let has_template = pool
          .proxies
          .iter()
          .any(|p| platform::proxy_url_has_account_template(p));
        if pool.dynamic_rotating || has_template {
          return (account.provider_id.clone(), format!("dynamic:{}", account.uuid));
        }
        let node_key = account
          .proxy_pool_node_id
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(|s| format!("node:{s}"))
          .unwrap_or_else(|| {
            let total = pool.proxies.len() + pool.subscription_nodes.iter().filter(|n| n.enabled).count();
            if total <= 1 {
              "single".to_string()
            } else {
              format!("slot:{}", crate::proxy_bridge::hash_pool_node_index(&account.uuid, total))
            }
          });
        return (account.provider_id.clone(), format!("pool:{pool_id}:{node_key}"));
      }
    }
    let raw_proxy = account
      .proxy_url
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("");
    if raw_proxy.is_empty() {
      return (account.provider_id.clone(), String::new());
    }
    if platform::proxy_url_has_rand_template(raw_proxy) {
      return (account.provider_id.clone(), format!("dynamic:{}", account.uuid));
    }
    let resolved = platform::resolve_proxy_url_template_with_session(
      raw_proxy,
      account.provider_id.as_str(),
      &account.uuid,
      Some(&account.alias),
      account.proxy_session_nonce.as_deref(),
      false,
    )
    .to_ascii_lowercase();
    (account.provider_id.clone(), resolved)
  }

  #[cfg(desktop)]
  fn proxy_group_for_key(locked: &InnerState, key: &AccountKey) -> (ProviderId, String) {
    locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      .map(|a| Self::normalized_proxy_group(&locked.store, a))
      .unwrap_or_else(|| (key.provider_id.clone(), String::new()))
  }

  #[cfg(desktop)]
  fn has_warm_proxy_conflict(locked: &InnerState, key: &AccountKey) -> bool {
    let target_group = Self::proxy_group_for_key(locked, key);
    if let Some(slot) = &locked.active_slot {
      if slot.account_key != *key && Self::proxy_group_for_key(locked, &slot.account_key) == target_group {
        return true;
      }
    }
    locked
      .warm_pool
      .keys()
      .any(|k| *k != *key && Self::proxy_group_for_key(locked, k) == target_group)
  }

  #[cfg(desktop)]
  fn evict_same_proxy_group_warm_entries(
    app: &AppHandle,
    locked: &mut InnerState,
    keep_key: &AccountKey,
  ) {
    let target_group = Self::proxy_group_for_key(locked, keep_key);
    let needs_auth_members = Self::group_needs_auth_members(locked);
    let victims: Vec<AccountKey> = locked
      .warm_pool
      .keys()
      .filter(|k| {
        *k != keep_key
          && Self::proxy_group_for_key(locked, k) == target_group
          && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
          && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
          && !needs_auth_members.contains(*k)
      })
      .cloned()
      .collect();
    for victim in victims {
      if let Some(entry) = locked.warm_pool.remove(&victim) {
        Self::close_warm_entry(app, entry);
      }
    }
  }

  #[cfg(desktop)]
  fn evict_warm_pool_if_needed(
    app: &AppHandle,
    locked: &mut InnerState,
    protect: Option<&AccountKey>,
    max_len: usize,
  ) {
    let needs_auth_members = Self::group_needs_auth_members(locked);
    let pinned_keys = Self::keepalive_pinned_keys(locked);

    while locked.warm_pool.len() > max_len {
      let victim_key = locked
        .warm_pool
        .iter()
        .filter(|(k, _)| {
          Some(*k) != protect
            && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
            && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == *k)
            && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
            && !needs_auth_members.contains(*k)
            && !pinned_keys.contains(*k)
        })
        .min_by_key(|(_, entry)| (entry.last_used_ms, entry.view_instance_id))
        .map(|(k, _)| k.clone());
      let Some(victim) = victim_key else {
        break;
      };
      if let Some(entry) = locked.warm_pool.remove(&victim) {
        Self::close_warm_entry(app, entry);
      }
    }
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn effective_max_warm_views(settings: &AppSettings) -> usize {
    normalize_max_warm_desktop_views(settings.max_warm_desktop_views) as usize
  }

  #[cfg(desktop)]
  async fn reclaim_idle_desktop_webviews(&self, app: &AppHandle) {
    let now = now_ms();
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let needs_auth_members = Self::group_needs_auth_members(&locked);
      let pinned_keys = Self::keepalive_pinned_keys(&locked);
      let idle_reclaim_mins = locked.store.settings.idle_reclaim_mins;
      let max_warm = Self::effective_max_warm_views(&locked.store.settings);
      let isolate_same_proxy = locked.store.settings.isolate_same_proxy_keep_alive;
      let mut closed_any = false;

      if isolate_same_proxy {
        let mut all_entries: Vec<(AccountKey, u64)> = locked
          .warm_pool
          .iter()
          .filter(|(k, entry)| {
            entry.paint_ready
              && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
              && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == *k)
              && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
              && !needs_auth_members.contains(*k)
              && !pinned_keys.contains(*k)
          })
          .map(|(k, entry)| (k.clone(), entry.last_used_ms))
          .collect();
        all_entries.sort_by_key(|(_, last_used)| *last_used);
        let mut group_counts: HashMap<(ProviderId, String), usize> = HashMap::new();
        for k in locked.warm_pool.keys() {
          *group_counts
            .entry(Self::proxy_group_for_key(&locked, k))
            .or_insert(0) += 1;
        }
        if let Some(slot) = &locked.active_slot {
          if !locked.warm_pool.contains_key(&slot.account_key) {
            *group_counts
              .entry(Self::proxy_group_for_key(&locked, &slot.account_key))
              .or_insert(0) += 1;
          }
        }
        let mut duplicate_victims: Vec<AccountKey> = Vec::new();
        for (victim, _) in &all_entries {
          let group = Self::proxy_group_for_key(&locked, victim);
          if group_counts.get(&group).copied().unwrap_or(0) > 1 {
            duplicate_victims.push(victim.clone());
            if let Some(cnt) = group_counts.get_mut(&group) {
              *cnt = cnt.saturating_sub(1);
            }
          }
        }
        for victim in duplicate_victims {
          if let Some(entry) = locked.warm_pool.remove(&victim) {
            Self::close_warm_entry(app, entry);
            closed_any = true;
          }
        }
      }

      if idle_reclaim_mins > 0 {
        let idle_ms = (idle_reclaim_mins as u64) * 60_000;
        let mut candidates: Vec<(AccountKey, u64)> = locked
          .warm_pool
          .iter()
          .filter(|(k, entry)| {
            entry.paint_ready
              && entry.last_used_ms > 0
              && now.saturating_sub(entry.last_used_ms) >= idle_ms
              && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
              && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == *k)
              && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
              && !needs_auth_members.contains(*k)
              && !pinned_keys.contains(*k)
          })
          .map(|(k, entry)| (k.clone(), entry.last_used_ms))
          .collect();
        candidates.sort_by_key(|(_, last_used)| *last_used);
        // Keep only the most recent page (warm pool is 2 in the slim
        // build: current account + 1) instead of retaining 2-6.
        let keep_recent = (max_warm / 2).clamp(1, 3).min(locked.warm_pool.len());
        for (victim, _) in candidates {
          if locked.warm_pool.len() <= keep_recent {
            break;
          }
          if let Some(entry) = locked.warm_pool.remove(&victim) {
            Self::close_warm_entry(app, entry);
            closed_any = true;
          }
        }
      }

      if closed_any {
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }

    #[cfg(windows)]
    {
      let suspend_candidates: Vec<(AccountKey, String, u64, Arc<AtomicBool>)> = {
        let locked = self.inner.lock().await;
        let needs_auth_members = Self::group_needs_auth_members(&locked);
        let pinned_keys = Self::keepalive_pinned_keys(&locked);
        locked
          .warm_pool
          .iter()
          .filter(|(k, entry)| {
            !entry.suspended.load(Ordering::SeqCst)
              && entry.paint_ready
              && entry.popup_label.is_none()
              && entry.last_used_ms > 0
              && now.saturating_sub(entry.last_used_ms) >= 15_000
              && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
              && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == *k)
              && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
              && !needs_auth_members.contains(*k)
              && !pinned_keys.contains(*k)
          })
          .map(|(k, entry)| {
            (
              k.clone(),
              entry.webview_label.clone(),
              entry.view_instance_id,
              Arc::clone(&entry.suspended),
            )
          })
          .collect()
      };

      let busy_check_js = r#"(() => {
  try {
    const busy = Boolean(
      (window.__maamWebReplyTracker && window.__maamWebReplyTracker.pending) ||
      (window.__maamGroupJobs && Object.keys(window.__maamGroupJobs).length > 0)
    );
    return JSON.stringify({ busy });
  } catch (_) {
    return '{"busy":false}';
  }
})()"#;

      for (key, wv_label, vid, suspended_flag) in suspend_candidates {
        let Some(wv) = app.get_webview(&wv_label) else {
          continue;
        };
        if let Some(val) = Self::eval_json_callback(&wv, busy_check_js).await {
          if val.get("busy").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
          }
        }
        let still_idle = {
          let locked = self.inner.lock().await;
          locked.warm_pool.get(&key).is_some_and(|entry| {
            entry.view_instance_id == vid
              && !entry.suspended.load(Ordering::SeqCst)
              && entry.popup_label.is_none()
              && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(&key)
              && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == &key)
              && locked.in_flight_group_members.get(&key).copied().unwrap_or(0) == 0
          })
        };
        if !still_idle {
          continue;
        }
        {
          let locked = self.inner.lock().await;
          locked.invalidate_webview_layout_cache(&wv.label());
        }
        let _ = wv.hide();
        if platform::try_suspend_windows_webview(&wv).await {
          let switched_back = {
            let locked = self.inner.lock().await;
            !locked.warm_pool.get(&key).is_some_and(|entry| {
              entry.view_instance_id == vid
                && entry.popup_label.is_none()
                && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(&key)
                && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == &key)
                && locked.in_flight_group_members.get(&key).copied().unwrap_or(0) == 0
            })
          };
          if switched_back {
            platform::resume_windows_webview(&wv);
          } else {
            suspended_flag.store(true, Ordering::SeqCst);
          }
        }
      }
    }
  }

  /// Immediately TrySuspend a group member's page after its turn ends
  /// (Windows desktop only; no-op elsewhere). The page stays in the warm
  /// pool and is resumed by the existing layout/in-flight path on the
  /// next round, so group chat keeps working while idle WebView2
  /// processes stop burning CPU right away instead of after 180s.
  /// Never suspends the visible account page, extra/split webviews,
  /// popup pages, members still in flight, or pages reporting busy
  /// reply tracking.
  #[cfg(desktop)]
  pub(super) async fn suspend_warm_entry_after_group_turn(&self, app: &AppHandle, key: &AccountKey) {
    #[cfg(windows)]
    {
      let candidate = {
        let locked = self.inner.lock().await;
        let needs_auth_members = Self::group_needs_auth_members(&locked);
        locked.warm_pool.get(key).and_then(|entry| {
          let eligible = !entry.suspended.load(Ordering::SeqCst)
            && entry.paint_ready
            && entry.popup_label.is_none()
            && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(key)
            && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == key)
            && locked.in_flight_group_members.get(key).copied().unwrap_or(0) == 0
            && !needs_auth_members.contains(key)
            && !Self::is_keepalive_pinned(&locked, key);
          eligible.then(|| {
            (
              entry.webview_label.clone(),
              entry.view_instance_id,
              Arc::clone(&entry.suspended),
            )
          })
        })
      };
      let Some((wv_label, vid, suspended_flag)) = candidate else {
        return;
      };
      let Some(wv) = app.get_webview(&wv_label) else {
        return;
      };
      let busy_check_js = r#"(() => {
  try {
    const busy = Boolean(
      (window.__maamWebReplyTracker && window.__maamWebReplyTracker.pending) ||
      (window.__maamGroupJobs && Object.keys(window.__maamGroupJobs).length > 0)
    );
    return JSON.stringify({ busy });
  } catch (_) {
    return '{"busy":false}';
  }
})()"#;
      if let Some(val) = Self::eval_json_callback(&wv, busy_check_js).await {
        if val.get("busy").and_then(|v| v.as_bool()).unwrap_or(false) {
          return;
        }
      }
      // Re-check under lock: the user may have switched to this account
      // or a new round may have started while we probed the page.
      let still_idle = |locked: &InnerState| {
        locked.warm_pool.get(key).is_some_and(|entry| {
          entry.view_instance_id == vid
            && !entry.suspended.load(Ordering::SeqCst)
            && entry.popup_label.is_none()
            && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(key)
            && !locked.desktop_extra_webviews.iter().any(|(ek, ..)| ek == key)
            && locked.in_flight_group_members.get(key).copied().unwrap_or(0) == 0
        })
      };
      {
        let locked = self.inner.lock().await;
        if !still_idle(&locked) {
          return;
        }
        locked.invalidate_webview_layout_cache(&wv.label());
      }
      let _ = wv.hide();
      if platform::try_suspend_windows_webview(&wv).await {
        let switched_back = {
          let locked = self.inner.lock().await;
          !still_idle(&locked)
        };
        if switched_back {
          platform::resume_windows_webview(&wv);
        } else {
          suspended_flag.store(true, Ordering::SeqCst);
        }
      }
    }
    #[cfg(not(windows))]
    {
      let _ = (app, key);
    }
  }

  async fn hide_foreground_slot(&self, app: &AppHandle, next_seq: u64, locked: &mut InnerState) {
    self.active_view_id.store(0, Ordering::SeqCst);
    if let Some(old_slot) = locked.active_slot.take() {
      // Leaving the account: a sync mode/auth stash pinned during
      // the session takes effect now. The warm page was built
      // under the pinned session, so close it stale instead of
      // reusing it under the new mode/auth on the next open.
      #[cfg(desktop)]
      let had_pending = locked
        .sync_pending_session
        .contains_key(&old_slot.account_key);
      #[cfg(not(desktop))]
      let had_pending = false;
      if Self::apply_pending_sync_session_locked(locked, &old_slot.account_key) && had_pending {
        #[cfg(desktop)]
        {
          if locked
            .in_flight_group_members
            .get(&old_slot.account_key)
            .copied()
            .unwrap_or(0)
            == 0
          {
            if let Some(entry) = locked.warm_pool.remove(&old_slot.account_key) {
              Self::close_warm_entry(app, entry);
            }
            locked.sync_stale_warm.insert(old_slot.account_key.clone());
          }
          locked.sync_reload_pending.remove(&old_slot.account_key);
        }
      }
      #[cfg(desktop)]
      {
        let _ = next_seq;
        let mut hide_label: Option<String> = None;
        if let Some(entry) = locked.warm_pool.get_mut(&old_slot.account_key) {
          if let Some(popup_label) = entry.popup_label.take() {
            if let Some(popup_win) = app.get_webview_window(&popup_label) {
              let _ = popup_win.close();
            }
          }
          hide_label = Some(entry.webview_label.clone());
        }
        if let Some(label) = hide_label {
          locked.invalidate_webview_layout_cache(&label);
          if let Some(wv) = app.get_webview(&label) {
            let _ = wv.hide();
          }
        }
      }
      #[cfg(mobile)]
      {
        let _ = old_slot;
        let _ = crate::platform::mobile::close_active_session(app, next_seq).await;
      }
    }
    #[cfg(desktop)]
    {
      if let Some(main_win) = app.get_window("main") {
        let _ = main_win.set_title(APP_TITLE);
      }
      Self::apply_desktop_layout_locked(app, locked);
    }
  }

  #[cfg(desktop)]
  fn set_right_webview_input_frozen(webview: &tauri::Webview, frozen: bool) {
    #[cfg(windows)]
    {
      let _ = webview.with_webview(move |pwv| unsafe {
        let mut hwnd = windows::Win32::Foundation::HWND::default();
        if pwv.controller().ParentWindow(&mut hwnd).is_ok() && !hwnd.0.is_null() {
          let _ = windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow(hwnd, !frozen);
        }
      });
    }

    if frozen {
      let _ = webview.eval(
        r#"(() => {
          try {
            document.documentElement.inert = true;
            document.activeElement?.blur?.();
            if (!document.getElementById('__mgr_freeze_shield__')) {
              const s = document.createElement('div');
              s.id = '__mgr_freeze_shield__';
              s.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:transparent;cursor:not-allowed;';
              for (const ev of ['mousedown','mouseup','click','keydown','keyup','keypress','focusin','wheel','touchstart']) {
                s.addEventListener(ev, (e) => { e.stopImmediatePropagation(); e.preventDefault(); }, true);
              }
              document.documentElement.appendChild(s);
            }
          } catch (_) {}
        })()"#,
      );
    } else {
      let _ = webview.eval(
        r#"(() => {
          try {
            document.documentElement.inert = false;
            document.getElementById('__mgr_freeze_shield__')?.remove();
          } catch (_) {}
        })()"#,
      );
    }
  }

  #[cfg(desktop)]
  pub(super) fn is_view_visible_for_popup(
    active_view_id: &AtomicU64,
    visible_extra_view_ids: &std::sync::Mutex<HashSet<u64>>,
    view_instance_id: u64,
  ) -> bool {
    active_view_id.load(Ordering::SeqCst) == view_instance_id
      || visible_extra_view_ids
        .lock()
        .map(|set| set.contains(&view_instance_id))
        .unwrap_or(false)
  }

  #[cfg(desktop)]
  fn sync_visible_extra_view_ids(&self, locked: &InnerState) {
    let mut set = self.visible_extra_view_ids.lock().unwrap();
    set.clear();
    if !locked.desktop_extra_blocked {
      for (key, ..) in &locked.desktop_extra_webviews {
        if let Some(entry) = locked.warm_pool.get(key) {
          set.insert(entry.view_instance_id);
        }
      }
    }
  }

  #[cfg(desktop)]
  fn resume_warm_entry_if_needed(
    app: &AppHandle,
    entry: &WarmDesktopEntry,
    auto_approve: bool,
  ) {
    if !entry.suspended.swap(false, Ordering::SeqCst) {
      return;
    }
    if let Some(wv) = app.get_webview(&entry.webview_label) {
      #[cfg(windows)]
      platform::resume_windows_webview(&wv);
      let sync_js = format!(
        "(() => {{ try {{ window.__maamAutoApprove = {}; if (typeof window.__maamSyncAutoApproveWatcher === 'function') window.__maamSyncAutoApproveWatcher(); if (window.__maamAutoApprove && typeof window.__maamScanAutoApprove === 'function') window.__maamScanAutoApprove(); }} catch (_) {{}} }})()",
        if auto_approve { "true" } else { "false" }
      );
      let _ = wv.eval(&sync_js);
    }
    entry.probe_notify.notify_one();
  }

  #[cfg(desktop)]
  fn apply_desktop_layout_locked(app: &AppHandle, locked: &InnerState) {
    if locked.app_locked {
      // PIN-locked: hide every account stage (warm pool incl. extra/group/
      // loading views, which are all warm-pool webviews) and popup window,
      // bring the manager (lock screen) to front, and show nothing else.
      // Unlocking recomputes the layout, which re-shows the active stage.
      for entry in locked.warm_pool.values() {
        if locked.should_hide_webview(&entry.webview_label) {
          if let Some(wv) = app.get_webview(&entry.webview_label) {
            let _ = wv.hide();
          }
        }
        if let Some(popup_label) = &entry.popup_label {
          if let Some(popup_win) = app.get_webview_window(popup_label) {
            let _ = popup_win.hide();
          }
        }
      }
      for (label, win) in app.webview_windows() {
        if label.starts_with("auth-popup-") || label.starts_with("xiaodou-sso-") {
          let _ = win.hide();
        }
      }
      if let Some(mgr_wv) = app.get_webview("manager") {
        platform::raise_desktop_webview_to_front(&mgr_wv);
        let _ = mgr_wv.set_focus();
      }
      return;
    }
    let Some(main_win) = app.get_window("main") else {
      return;
    };
    if main_win.is_minimized().unwrap_or(false) {
      return;
    }
    let Ok(phys_size) = main_win.inner_size() else {
      return;
    };
    if phys_size.width == 0 || phys_size.height == 0 {
      return;
    }
    let Ok(scale) = main_win.scale_factor() else {
      return;
    };
    let (win_w, win_h) = (
      (phys_size.width as f64) / scale,
      (phys_size.height as f64) / scale,
    );

    let zoom_x = locked.desktop_css_zoom_x.clamp(0.5, 3.0);
    let zoom_y = locked.desktop_css_zoom_y.clamp(0.5, 3.0);
    let left_pane_w = (locked.desktop_left_pane_width * zoom_x).clamp(0.0, (win_w - 240.0).max(0.0));
    let top_offset_w = (locked.desktop_top_offset * zoom_y).clamp(0.0, (win_h - 120.0).max(0.0));
    let left_phys = ((left_pane_w * scale).round().max(0.0) as u32).min(phys_size.width);
    let top_phys = ((top_offset_w * scale).round().max(0.0) as u32).min(phys_size.height);
    let right_inset_phys = ((locked.desktop_right_inset * zoom_x * scale).round().max(0.0) as u32)
      .min(phys_size.width.saturating_sub(left_phys));
    let bottom_inset_phys = ((locked.desktop_bottom_inset * zoom_y * scale).round().max(0.0) as u32)
      .min(phys_size.height.saturating_sub(top_phys));
    let drawer_w = DESKTOP_RIGHT_DRAWER_WIDTH * zoom_x;
    let right_inset_logical = locked.desktop_right_inset * zoom_x;
    let drawer_open = locked.desktop_drawer_open && (win_w - left_pane_w - right_inset_logical) >= 605.0;
    let drawer_phys = if drawer_open {
      ((drawer_w * scale).round().max(0.0) as u32)
        .min(phys_size.width.saturating_sub(left_phys).saturating_sub(right_inset_phys))
    } else {
      0
    };
    let right_phys = phys_size
      .width
      .saturating_sub(left_phys)
      .saturating_sub(drawer_phys)
      .saturating_sub(right_inset_phys);
    let wv_height_phys = phys_size
      .height
      .saturating_sub(top_phys)
      .saturating_sub(bottom_inset_phys);

    let active_committed_label = locked.active_slot.as_ref().and_then(|slot| {
      let hiding_native_stage = slot.account_key.provider_id.is_external()
        || locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == slot.account_key.provider_id && a.uuid == slot.account_key.uuid)
          .is_some_and(Self::uses_native_direct_stage);
      let hiding_browser_wait = hiding_native_stage
        || (slot.account_key.provider_id.is_cue()
          && locked.cue_browser_waiting_uuid.as_deref() == Some(slot.account_key.uuid.as_str()))
        || (slot.account_key.provider_id.is_hark()
          && locked.hark_browser_waiting_uuid.as_deref() == Some(slot.account_key.uuid.as_str()));
      if slot.committed && !hiding_browser_wait {
        locked
          .warm_pool
          .get(&slot.account_key)
          .map(|e| e.webview_label.clone())
      } else {
        None
      }
    });

    let active_loading_label = locked.active_slot.as_ref().and_then(|slot| {
      if !slot.committed {
        locked
          .warm_pool
          .get(&slot.account_key)
          .map(|e| e.webview_label.clone())
      } else {
        None
      }
    });

    let stage_loading_behind = cfg!(target_os = "macos")
      && active_committed_label.is_none()
      && active_loading_label.is_some()
      && right_phys > 1
      && wv_height_phys > 1;
    let group_work_behind = cfg!(target_os = "macos")
      && active_committed_label.is_none()
      && right_phys > 1
      && wv_height_phys > 1;
    let group_work_offscreen_win = cfg!(windows)
      && right_phys > 1
      && wv_height_phys > 1;

    let base_zoom = (normalize_ui_zoom_percent(locked.store.settings.ui_zoom_percent) as f64) / 100.0;
    let mut extra_rects: HashMap<AccountKey, (i32, i32, u32, u32, Option<f64>)> = HashMap::new();
    if !locked.desktop_extra_blocked {
      for (key, lx, ly, lw, lh, extra_zoom) in &locked.desktop_extra_webviews {
        if !lw.is_finite() || !lh.is_finite() || !lx.is_finite() || !ly.is_finite() {
          continue;
        }
        let px = ((*lx * zoom_x) * scale).round().max(0.0) as u32;
        let py = ((*ly * zoom_y) * scale).round().max(0.0) as u32;
        if px >= phys_size.width || py >= phys_size.height {
          continue;
        }
        let pw = (((*lw * zoom_x) * scale).round().max(0.0) as u32)
          .min(phys_size.width.saturating_sub(px));
        let ph = (((*lh * zoom_y) * scale).round().max(0.0) as u32)
          .min(phys_size.height.saturating_sub(py));
        if pw > 1 && ph > 1 {
          extra_rects.insert(key.clone(), (px as i32, py as i32, pw, ph, *extra_zoom));
        }
      }
    }

    if let Some(mgr_wv) = app.get_webview("manager") {
      if locked.should_apply_webview_bounds("manager", (0, 0, phys_size.width, phys_size.height)) {
        let _ = mgr_wv.set_bounds(tauri::Rect {
          position: tauri::PhysicalPosition::new(0, 0).into(),
          size: tauri::PhysicalSize::new(phys_size.width, phys_size.height).into(),
        });
      }
    }

    let auto_approve = locked.store.settings.auto_approve;
    for entry in locked.warm_pool.values() {
      let keep_visible = Some(&entry.webview_label) == active_committed_label.as_ref()
        || (stage_loading_behind && Some(&entry.webview_label) == active_loading_label.as_ref())
        || extra_rects.contains_key(&entry.account_key);
      let keep_group_behind =
        group_work_behind && locked.in_flight_group_members.contains_key(&entry.account_key);
      let keep_group_offscreen_win = !keep_visible
        && group_work_offscreen_win
        && locked.in_flight_group_members.contains_key(&entry.account_key);
      if keep_group_behind {
        Self::resume_warm_entry_if_needed(app, entry, auto_approve);
        let rect = (left_phys as i32, top_phys as i32, right_phys, wv_height_phys);
        if locked.should_apply_webview_bounds(&entry.webview_label, rect) {
          if let Some(wv) = app.get_webview(&entry.webview_label) {
            let _ = wv.set_bounds(tauri::Rect {
              position: tauri::PhysicalPosition::new(rect.0, rect.1).into(),
              size: tauri::PhysicalSize::new(rect.2, rect.3).into(),
            });
            let _ = wv.show();
          }
        }
      } else if keep_group_offscreen_win {
        Self::resume_warm_entry_if_needed(app, entry, auto_approve);
        let offscreen_x = (phys_size.width.max(3000) + 1200) as i32;
        let park_w = right_phys.max(800);
        let park_h = wv_height_phys.max(600);
        let rect = (offscreen_x, top_phys as i32, park_w, park_h);
        if locked.should_apply_webview_bounds(&entry.webview_label, rect) {
          if let Some(wv) = app.get_webview(&entry.webview_label) {
            let _ = wv.set_bounds(tauri::Rect {
              position: tauri::PhysicalPosition::new(rect.0, rect.1).into(),
              size: tauri::PhysicalSize::new(rect.2, rect.3).into(),
            });
            let _ = wv.show();
          }
        }
      } else if !keep_visible {
        if locked.take_reset_extra_zoom(&entry.webview_label, base_zoom) {
          if let Some(wv) = app.get_webview(&entry.webview_label) {
            let _ = wv.set_zoom(base_zoom);
          }
        }
        if locked.should_hide_webview(&entry.webview_label) {
          if let Some(wv) = app.get_webview(&entry.webview_label) {
            let _ = wv.hide();
          }
        }
      }
    }

    #[cfg(target_os = "macos")]
    if group_work_behind {
      if let Some(mgr_wv) = app.get_webview("manager") {
        platform::raise_macos_webview_to_front(&mgr_wv);
      }
    }

    let has_active_committed = active_committed_label.is_some();
    if let Some(active_label) = active_committed_label {
      let active_in_extra = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| extra_rects.contains_key(&s.account_key));
      if !active_in_extra {
        if let Some(acc_wv) = app.get_webview(&active_label) {
          if locked.modal_active || right_phys <= 1 || wv_height_phys <= 1 {
            if locked.should_hide_webview(&active_label) {
              let _ = acc_wv.hide();
            }
            Self::set_right_webview_input_frozen(&acc_wv, locked.modal_active);
            if locked.modal_active && extra_rects.is_empty() {
              if let Some(mgr_wv) = app.get_webview("manager") {
                platform::raise_desktop_webview_to_front(&mgr_wv);
                let _ = mgr_wv.set_focus();
              }
            }
          } else {
            if let Some(entry) = locked
              .active_slot
              .as_ref()
              .and_then(|s| locked.warm_pool.get(&s.account_key))
            {
              Self::resume_warm_entry_if_needed(app, entry, auto_approve);
            }
            if locked.take_reset_extra_zoom(&active_label, base_zoom) {
              let _ = acc_wv.set_zoom(base_zoom);
            }
            let rect = (left_phys as i32, top_phys as i32, right_phys, wv_height_phys);
            if locked.should_apply_webview_bounds(&active_label, rect) {
              let _ = acc_wv.set_bounds(tauri::Rect {
                position: tauri::PhysicalPosition::new(rect.0, rect.1).into(),
                size: tauri::PhysicalSize::new(rect.2, rect.3).into(),
              });
              #[cfg(target_os = "macos")]
              platform::apply_macos_webview_bottom_corners(&acc_wv, 19.0);
              let _ = acc_wv.show();
            }
            platform::raise_desktop_webview_to_front(&acc_wv);
            Self::set_right_webview_input_frozen(&acc_wv, false);
          }
        }
      }
    } else if extra_rects.is_empty() {
      if let Some(mgr_wv) = app.get_webview("manager") {
        platform::raise_desktop_webview_to_front(&mgr_wv);
        #[cfg(target_os = "macos")]
        {
          if let Some(loading_label) =
            active_loading_label.filter(|_| right_phys > 1 && wv_height_phys > 1)
          {
            if locked.take_reset_extra_zoom(&loading_label, base_zoom) {
              if let Some(loading_wv) = app.get_webview(&loading_label) {
                let _ = loading_wv.set_zoom(base_zoom);
              }
            }
            let rect = (left_phys as i32, top_phys as i32, right_phys, wv_height_phys);
            if locked.should_apply_webview_bounds(&loading_label, rect) {
              if let Some(loading_wv) = app.get_webview(&loading_label) {
                let _ = loading_wv.set_bounds(tauri::Rect {
                  position: tauri::PhysicalPosition::new(rect.0, rect.1).into(),
                  size: tauri::PhysicalSize::new(rect.2, rect.3).into(),
                });
                platform::apply_macos_webview_bottom_corners(&loading_wv, 19.0);
                let _ = loading_wv.show();
                platform::raise_desktop_webview_to_front(&mgr_wv);
              }
            }
          }
        }
      }
    }

    for (key, (px, py, pw, ph, extra_zoom)) in &extra_rects {
      if let Some(entry) = locked.warm_pool.get(key) {
        Self::resume_warm_entry_if_needed(app, entry, auto_approve);
        let rect = (*px, *py, *pw, *ph);
        let target_zoom = (base_zoom * extra_zoom.unwrap_or(1.0)).clamp(0.4, 2.0);
        if let Some(wv) = app.get_webview(&entry.webview_label) {
          if locked.should_apply_extra_zoom(&entry.webview_label, target_zoom, base_zoom) {
            let _ = wv.set_zoom(target_zoom);
          }
          if locked.should_apply_webview_bounds(&entry.webview_label, rect) {
            let _ = wv.set_bounds(tauri::Rect {
              position: tauri::PhysicalPosition::new(rect.0, rect.1).into(),
              size: tauri::PhysicalSize::new(rect.2, rect.3).into(),
            });
            #[cfg(target_os = "macos")]
            platform::apply_macos_webview_bottom_corners(&wv, 14.0);
            let _ = wv.show();
          }
          platform::raise_desktop_webview_to_front(&wv);
          Self::set_right_webview_input_frozen(&wv, false);
        }
      }
    }
    if locked.desktop_extra_blocked {
      for (key, ..) in &locked.desktop_extra_webviews {
        if let Some(entry) = locked.warm_pool.get(key) {
          if locked.take_reset_extra_zoom(&entry.webview_label, base_zoom) {
            if let Some(wv) = app.get_webview(&entry.webview_label) {
              let _ = wv.set_zoom(base_zoom);
            }
          }
          if locked.should_hide_webview(&entry.webview_label) {
            if let Some(wv) = app.get_webview(&entry.webview_label) {
              let _ = wv.hide();
            }
          }
        }
      }
      if extra_rects.is_empty() && (!has_active_committed || locked.modal_active) {
        if let Some(mgr_wv) = app.get_webview("manager") {
          platform::raise_desktop_webview_to_front(&mgr_wv);
          let _ = mgr_wv.set_focus();
        }
      }
    }

    {
      let mut cache = locked.desktop_layout_cache.lock().unwrap_or_else(|e| e.into_inner());
      cache.retain(|label, _| {
        label == "manager" || locked.warm_pool.values().any(|e| e.webview_label == *label)
      });
      let mut zcache = locked.desktop_extra_zoom_cache.lock().unwrap_or_else(|e| e.into_inner());
      zcache.retain(|label, _| locked.warm_pool.values().any(|e| e.webview_label == *label));
    }
  }

  #[cfg(desktop)]
  pub async fn recompute_desktop_bounds(&self, app: &AppHandle) {
    let locked = self.inner.lock().await;
    Self::apply_desktop_layout_locked(app, &locked);
  }

  pub(super) async fn run_gemini_keepalive_tick(self: &Arc<Self>, app: &AppHandle) {
    let targets: Vec<(AccountKey, Option<Url>, PathBuf)> = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          a.provider_id.is_gemini()
            && a.lightweight_chat
            && a.auth_state == AuthState::Authenticated
            && !crate::protocol_gemini::is_keepalive_paused(&a.uuid)
        })
        .filter_map(|a| {
          let key = AccountKey {
            provider_id: a.provider_id.clone(),
            uuid: a.uuid.clone(),
          };
          if locked.store.pending_cleanup.contains(&key) {
            return None;
          }
          let proxy = Self::resolve_account_effective_proxy(&locked.store, a)
            .ok()
            .flatten();
          let pdir = locked.app_data_dir.join("profiles").join(&a.uuid);
          Some((key, proxy, pdir))
        })
        .collect()
    };

    for (idx, (key, proxy_url, profile_dir)) in targets.into_iter().enumerate() {
      if idx > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
      }
      let Ok(cookie_header) = self.read_protocol_cookie_header_for_key(app, &key).await else {
        continue;
      };
      let outcome = crate::protocol_gemini::keepalive_rotate_once(
        &profile_dir,
        &key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
      )
      .await;
      // RotateCookies 401/403 is auxiliary and downgraded: never mark
      // (and sync) logged-out from keepalive alone.
      let _ = outcome;
      // Write captured Set-Cookie rotations back to the profile.
      self.apply_gemini_pending_set_cookies(app, &key).await;
    }
  }
}

#[cfg(desktop)]
struct DesktopProbeResult {
  is_auth: bool,
  auth_diag: String,
  logged_out: bool,
  stale_session: bool,
  page_error: String,
  page_diag: String,
  typed: String,
  email: String,
  display_name: String,
  avatar: String,
  quota_text: String,
  quota_pct: Option<u8>,
  quota_detail: Option<QuotaDetail>,
  pending_hotkey: Option<u8>,
  auth_user: Option<u32>,
}
