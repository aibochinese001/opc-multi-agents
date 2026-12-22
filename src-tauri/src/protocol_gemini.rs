use crate::protocol_client::{
  build_fresh_protocol_http_client_http1, build_protocol_http_client, extract_markdown_media,
  format_reqwest_error, ProtocolOutcome, ProtocolReply, CHROME_UA, DirectUploadAttachment,
};
use crate::storage::GroupMediaAttachment;
use base64::Engine as _;
use reqwest::header::{
  HeaderMap, HeaderName, HeaderValue, ACCEPT, ACCEPT_LANGUAGE, CONTENT_TYPE, COOKIE, ORIGIN,
  REFERER, SET_COOKIE, USER_AGENT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const GEMINI_APP_URL: &str = "https://gemini.google.com/app";
const GEMINI_GENERATE_URL: &str =
  "https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate";
const GEMINI_ROTATE_URL: &str = "https://accounts.google.com/RotateCookies";
const GEMINI_UPLOAD_URL: &str = "https://content-push.googleapis.com/upload";
const GEMINI_DEFAULT_BL: &str = "boq_assistant-bard-web-server_20250101.00_p0";
const GEMINI_ROTATED_COOKIE_FILE: &str = "gemini_rotated_cookie.json";
const GEMINI_AUTH_USER_FILE: &str = "gemini_auth_user.json";
const GEMINI_SESSION_TTL: Duration = Duration::from_secs(600);
const GEMINI_ROTATE_INTERVAL_SECS: u64 = 480;
const GEMINI_MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024;
const GEMINI_429_BACKOFF_MS: u64 = 3_600_000;

static GEMINI_REQ_COUNTER: AtomicU64 = AtomicU64::new(100_000);
static GEMINI_SESSIONS: OnceLock<Mutex<HashMap<String, CachedGeminiSession>>> = OnceLock::new();
static GEMINI_KEEPALIVE_BACKOFF: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeminiRotateOutcome {
  Rotated(String),
  Unchanged,
  AuthFailed(String),
  RateLimited,
  TransientError(String),
}

/// RotateCookies is auxiliary: a 401/403 there is downgraded and must
/// never veto a session the /app page (or web probe) would accept.
pub fn gemini_rotate_outcome_vetoes_session(outcome: &GeminiRotateOutcome) -> bool {
  let _ = outcome;
  false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeminiAppResponseClass {
  /// 401 or an accounts.google.com redirect: the login is really gone.
  NeedsAuth,
  /// 403 / consent / sorry interstitial: keep the cookie, pending check.
  FallbackBlocked,
  FallbackRateLimited,
  FallbackHttp,
  /// 2xx: inspect the body for the SNlM0e session token.
  ProbeBody,
}

/// Exact host match: myaccounts.google.com (account management, a
/// page a signed-in user can land on) must never be read as the
/// accounts.google.com sign-in redirect.
pub fn is_accounts_google_host(host: &str) -> bool {
  host
    .trim()
    .trim_end_matches('.')
    .eq_ignore_ascii_case("accounts.google.com")
}

fn is_exact_google_host(host: &str, expected: &str) -> bool {
  host
    .trim()
    .trim_end_matches('.')
    .eq_ignore_ascii_case(expected)
}

pub fn classify_gemini_app_response(status: u16, final_host: &str) -> GeminiAppResponseClass {
  // Evidence priority: a 429/403 is rate-limit / risk-control evidence
  // even when the redirect chain ends on accounts.google.com; the
  // landing host must not swallow it into a logged-out verdict.
  if status == 429 {
    GeminiAppResponseClass::FallbackRateLimited
  } else if status == 403
    || is_exact_google_host(final_host, "consent.google.com")
    || is_exact_google_host(final_host, "sorry.google.com")
  {
    GeminiAppResponseClass::FallbackBlocked
  } else if status == 401 || is_accounts_google_host(final_host) {
    GeminiAppResponseClass::NeedsAuth
  } else if !(200..300).contains(&status) {
    GeminiAppResponseClass::FallbackHttp
  } else {
    GeminiAppResponseClass::ProbeBody
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeminiStreamResponseClass {
  NeedsAuth,
  Blocked,
  RateLimited,
  Http,
  Ok,
}

pub fn classify_gemini_stream_response(status: u16, final_host: &str) -> GeminiStreamResponseClass {
  if status == 429 {
    GeminiStreamResponseClass::RateLimited
  } else if status == 403
    || is_exact_google_host(final_host, "consent.google.com")
    || is_exact_google_host(final_host, "sorry.google.com")
  {
    GeminiStreamResponseClass::Blocked
  } else if status == 401 || is_accounts_google_host(final_host) {
    GeminiStreamResponseClass::NeedsAuth
  } else if !(200..300).contains(&status) {
    GeminiStreamResponseClass::Http
  } else {
    GeminiStreamResponseClass::Ok
  }
}

/// A StreamGenerate auth failure may be retried once after a
/// force-refresh re-resolve, but only when no streamed content was
/// received/emitted yet (retrying after partial output could
/// duplicate the send).
/// Anything the stream already produced counts as emitted for the
/// auth-retry gate: visible text, thought, media, and the
/// conversation ids (cid/rid prove the send was accepted server
/// side). Retrying after any of these could duplicate the send.
pub fn frame_has_emitted_content(frame: &GeminiParsedFrame, last_emitted: &str) -> bool {
  !last_emitted.trim().is_empty()
    || frame
      .text
      .as_deref()
      .is_some_and(|t| !t.trim().is_empty())
    || frame
      .thought
      .as_deref()
      .is_some_and(|t| !t.trim().is_empty())
    || !frame.media.is_empty()
    || frame
      .cid
      .as_deref()
      .is_some_and(|t| !t.trim().is_empty())
    || frame
      .rid
      .as_deref()
      .is_some_and(|t| !t.trim().is_empty())
}

pub fn should_retry_stream_auth(
  class: GeminiStreamResponseClass,
  emitted_any_content: bool,
  already_retried: bool,
) -> bool {
  class == GeminiStreamResponseClass::NeedsAuth && !emitted_any_content && !already_retried
}

/// Non-sensitive NeedsAuth diagnostic: stage/status/host/slot/retry/
/// TS source only — never cookie values or email addresses.
fn log_gemini_needs_auth(
  stage: &str,
  status: u16,
  final_host: &str,
  slot: Option<u32>,
  retried: bool,
  ts_source: &str,
) {
  eprintln!(
    "[gemini] needs_auth stage={stage} status={status} final_host={final_host} slot={slot:?} retried={retried} ts_source={ts_source}"
  );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeminiAppBodyClass {
  Found,
  /// 200 without SNlM0e on every slot: retain cookie as
  /// pending-verification, never mark (and sync) logged-out.
  FallbackNoToken,
}

pub fn classify_gemini_app_body(has_snlm0e: bool) -> GeminiAppBodyClass {
  if has_snlm0e {
    GeminiAppBodyClass::Found
  } else {
    GeminiAppBodyClass::FallbackNoToken
  }
}

/// Marker prefix for identity-mismatch outcomes. Mismatch rides the
/// FallbackWebView channel (never NeedsAuth): the page/session is
/// usable, it is just a different Google account than the bound one,
/// so callers must flag it and keep the original login state.
pub const GEMINI_IDENTITY_MISMATCH_PREFIX: &str = "身份不一致：";

pub fn is_gemini_identity_mismatch_msg(msg: &str) -> bool {
  msg.starts_with(GEMINI_IDENTITY_MISMATCH_PREFIX)
}

pub fn normalize_identity_email(raw: Option<&str>) -> Option<String> {
  raw
    .map(|v| v.trim().to_ascii_lowercase())
    .filter(|v| v.contains('@') && v.len() <= 120)
}

/// Slot scan order: bound slot first, then persisted, then 0..=3.
/// Slot 0 is the Google default account and is a real slot.
pub fn gemini_slot_candidates(
  bound_auth_user: Option<u32>,
  persisted_auth_user: Option<u32>,
) -> Vec<u32> {
  let mut out: Vec<u32> = Vec::new();
  for cand in [bound_auth_user, persisted_auth_user, Some(0), Some(1), Some(2), Some(3)] {
    if let Some(n) = cand {
      if n <= 9 && !out.contains(&n) {
        out.push(n);
      }
    }
  }
  out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeminiSlotIdentity {
  /// Usable session whose identity matches the binding (or no
  /// binding yet: caller may bind this single identity).
  Match,
  /// Usable session, but a different Google account than bound.
  Mismatch,
  /// Usable session but identity could not be read while a binding
  /// exists: cannot confirm, keep scanning / pending.
  Unconfirmed,
}

pub fn classify_gemini_slot_identity(
  bound_email: Option<&str>,
  slot_email: Option<&str>,
) -> GeminiSlotIdentity {
  let bound = normalize_identity_email(bound_email);
  let slot = normalize_identity_email(slot_email);
  match (bound, slot) {
    (None, _) => GeminiSlotIdentity::Match,
    (Some(b), Some(e)) if b == e => GeminiSlotIdentity::Match,
    (Some(_), Some(_)) => GeminiSlotIdentity::Mismatch,
    (Some(_), None) => GeminiSlotIdentity::Unconfirmed,
  }
}

/// Entry URL for opening Gemini in the bound slot. Some(0) is the
/// default account (/app); None (unknown) also opens /app and the
/// probe/scan locates the slot.
pub fn gemini_entry_url(bound_auth_user: Option<u32>) -> String {
  match bound_auth_user {
    Some(n) if n > 0 => format!("https://gemini.google.com/u/{n}/app"),
    _ => GEMINI_APP_URL.to_string(),
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedGeminiRotatedCookie {
  psid_hash: String,
  secure_1psidts: String,
  updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedGeminiAuthUser {
  psid_hash: String,
  auth_user: u32,
}

#[derive(Debug, Clone)]
pub struct GeminiSessionInfo {
  pub snlm0e: String,
  pub bl: String,
  pub fsid: String,
  pub email: Option<String>,
  pub display_name: Option<String>,
  pub avatar_url: Option<String>,
  pub cookie_header: String,
  pub auth_user: Option<u32>,
  /// "rotated" when the TS came from the persisted rotation shadow
  /// store / a rotation response, "webview" for the raw profile
  /// cookie. Diagnostics only.
  pub ts_source: &'static str,
}

#[derive(Debug, Clone)]
struct CachedGeminiSession {
  cookie_fingerprint: String,
  proxy_key: String,
  auth_user: Option<u32>,
  /// Binding the session was resolved under. A binding change (local
  /// or via sync merge) must not reuse a session resolved for a
  /// different bound identity/slot.
  bound_email: Option<String>,
  bound_auth_user: Option<u32>,
  info: GeminiSessionInfo,
  rotated_1psidts: Option<String>,
  last_rotate_ms: u64,
  fetched_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct GeminiParsedFrame {
  pub cid: Option<String>,
  pub rid: Option<String>,
  pub rcid: Option<String>,
  pub text: Option<String>,
  pub thought: Option<String>,
  pub media: Vec<GroupMediaAttachment>,
  pub auth_error: bool,
  pub rate_limited: bool,
  pub rpc_error_code: Option<i64>,
}

fn sessions_map() -> &'static Mutex<HashMap<String, CachedGeminiSession>> {
  GEMINI_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs_u64() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn now_ms_u64() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

pub fn invalidate_account_caches(account_uuid: &str) {
  let clean = account_uuid.trim();
  if clean.is_empty() {
    return;
  }
  if let Ok(mut guard) = sessions_map().lock() {
    guard.remove(clean);
  }
}

fn keepalive_backoff_map() -> &'static Mutex<HashMap<String, u64>> {
  GEMINI_KEEPALIVE_BACKOFF.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn is_keepalive_paused(account_uuid: &str) -> bool {
  let clean = account_uuid.trim();
  if clean.is_empty() {
    return false;
  }
  let now = now_ms_u64();
  keepalive_backoff_map()
    .lock()
    .ok()
    .and_then(|g| g.get(clean).copied())
    .is_some_and(|until| until == u64::MAX || now < until)
}

pub fn reset_keepalive_backoff(account_uuid: &str) {
  let clean = account_uuid.trim();
  if clean.is_empty() {
    return;
  }
  if let Ok(mut g) = keepalive_backoff_map().lock() {
    g.remove(clean);
  }
}

fn set_keepalive_pause(account_uuid: &str, until_ms: u64) {
  let clean = account_uuid.trim();
  if clean.is_empty() {
    return;
  }
  if let Ok(mut g) = keepalive_backoff_map().lock() {
    g.insert(clean.to_string(), until_ms);
  }
}

fn psid_hash(cookie_header: &str) -> Option<String> {
  let psid = extract_cookie_value(cookie_header, "__Secure-1PSID")?;
  let digest = Sha256::digest(psid.as_bytes());
  Some(format!("{digest:x}"))
}

fn load_persisted_rotated_1psidts(profile_dir: &Path, cookie_header: &str) -> Option<String> {
  let expected_hash = psid_hash(cookie_header)?;
  let raw = std::fs::read_to_string(profile_dir.join(GEMINI_ROTATED_COOKIE_FILE)).ok()?;
  let parsed: PersistedGeminiRotatedCookie = serde_json::from_str(&raw).ok()?;
  if parsed.psid_hash != expected_hash || parsed.secure_1psidts.trim().is_empty() {
    return None;
  }
  Some(parsed.secure_1psidts)
}

fn save_persisted_rotated_1psidts(
  profile_dir: &Path,
  cookie_header: &str,
  new_1psidts: &str,
) {
  let clean_ts = new_1psidts.trim();
  if clean_ts.is_empty() {
    return;
  }
  let Some(hash) = psid_hash(cookie_header) else {
    return;
  };
  if std::fs::create_dir_all(profile_dir).is_err() {
    return;
  }
  let payload = PersistedGeminiRotatedCookie {
    psid_hash: hash,
    secure_1psidts: clean_ts.to_string(),
    updated_at_ms: now_ms_u64(),
  };
  let Ok(serialized) = serde_json::to_string_pretty(&payload) else {
    return;
  };
  let final_path = profile_dir.join(GEMINI_ROTATED_COOKIE_FILE);
  let tmp_path = profile_dir.join(format!("{GEMINI_ROTATED_COOKIE_FILE}.tmp"));
  if std::fs::write(&tmp_path, serialized.as_bytes()).is_ok() {
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = std::fs::rename(&tmp_path, &final_path);
  }
}

pub fn extract_auth_user_from_url(raw: &str) -> Option<u32> {
  let parsed = url::Url::parse(raw).ok()?;
  let mut segs = parsed.path_segments()?;
  if segs.next() == Some("u") {
    let idx = segs.next()?.parse::<u32>().ok()?;
    return Some(idx);
  }
  None
}

fn gemini_app_url(auth_user: Option<u32>) -> String {
  match auth_user {
    Some(n) if n > 0 => format!("https://gemini.google.com/u/{n}/app"),
    _ => GEMINI_APP_URL.to_string(),
  }
}

fn gemini_generate_url(auth_user: Option<u32>) -> String {
  match auth_user {
    Some(n) if n > 0 => format!(
      "https://gemini.google.com/u/{n}/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
    ),
    _ => GEMINI_GENERATE_URL.to_string(),
  }
}

fn load_persisted_auth_user(profile_dir: &Path, cookie_header: &str) -> Option<u32> {
  let expected_hash = psid_hash(cookie_header)?;
  let raw = std::fs::read_to_string(profile_dir.join(GEMINI_AUTH_USER_FILE)).ok()?;
  let parsed: PersistedGeminiAuthUser = serde_json::from_str(&raw).ok()?;
  if parsed.psid_hash != expected_hash {
    return None;
  }
  Some(parsed.auth_user)
}

pub fn save_persisted_auth_user_for_psid(
  profile_dir: &Path,
  psid_value: &str,
  auth_user: Option<u32>,
) {
  let final_path = profile_dir.join(GEMINI_AUTH_USER_FILE);
  let Some(idx) = auth_user else {
    let _ = std::fs::remove_file(&final_path);
    return;
  };
  let clean_psid = psid_value.trim();
  if clean_psid.is_empty() {
    return;
  }
  if std::fs::create_dir_all(profile_dir).is_err() {
    return;
  }
  let digest = Sha256::digest(clean_psid.as_bytes());
  let payload = PersistedGeminiAuthUser {
    psid_hash: format!("{digest:x}"),
    auth_user: idx,
  };
  let Ok(serialized) = serde_json::to_string_pretty(&payload) else {
    return;
  };
  let tmp_path = profile_dir.join(format!("{GEMINI_AUTH_USER_FILE}.tmp"));
  if std::fs::write(&tmp_path, serialized.as_bytes()).is_ok() {
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = std::fs::rename(&tmp_path, &final_path);
  }
}

/// Merge a rotated __Secure-1PSIDTS value into exported cookie specs
/// (pure; used when building a sync snapshot so the newest TS, which
/// protocol rotation only persists locally, travels with the bundle).
pub fn merge_rotated_ts_value_into_specs(
  specs: &mut Vec<crate::platform::ImportedCookieSpec>,
  new_ts: &str,
) {
  let clean = new_ts.trim();
  if clean.is_empty() {
    return;
  }
  if let Some(existing) = specs.iter_mut().find(|c| c.name == "__Secure-1PSIDTS") {
    existing.value = clean.to_string();
    return;
  }
  let template = specs
    .iter()
    .find(|c| c.name == "__Secure-1PSID")
    .cloned()
    .unwrap_or(crate::platform::ImportedCookieSpec {
      name: String::new(),
      value: String::new(),
      domain: ".google.com".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("none".to_string()),
      max_age_secs: None,
    });
  specs.push(crate::platform::ImportedCookieSpec {
    name: "__Secure-1PSIDTS".to_string(),
    value: clean.to_string(),
    ..template
  });
}

/// If a persisted rotated TS matches these specs' PSID, merge it in.
pub fn merge_persisted_rotated_ts_into_specs(
  profile_dir: &Path,
  specs: &mut Vec<crate::platform::ImportedCookieSpec>,
) {
  let header = specs
    .iter()
    .filter(|c| !c.name.trim().is_empty())
    .map(|c| format!("{}={}", c.name.trim(), c.value))
    .collect::<Vec<_>>()
    .join("; ");
  if let Some(ts) = load_persisted_rotated_1psidts(profile_dir, &header) {
    merge_rotated_ts_value_into_specs(specs, &ts);
  }
}

pub fn clear_persisted_state(profile_dir: &Path, account_uuid: &str) {
  invalidate_account_caches(account_uuid);
  reset_keepalive_backoff(account_uuid);
  clear_rotated_cookie_file(profile_dir);
}

pub fn clear_rotated_cookie_file(profile_dir: &Path) {
  let _ = std::fs::remove_file(profile_dir.join(GEMINI_ROTATED_COOKIE_FILE));
}

/// The in-app web page just proved the profile (WebView) cookie is
/// signed in. Any persisted rotated TS is now suspect — it may be
/// older than the WebView's own rotation and would otherwise keep
/// overriding it in protocol mode — so drop the shadow store and
/// the protocol session cache; the next protocol send re-reads the
/// WebView cookie and re-resolves from scratch.
pub fn on_web_probe_authenticated(profile_dir: &Path, account_uuid: &str) {
  clear_rotated_cookie_file(profile_dir);
  invalidate_account_caches(account_uuid);
  reset_keepalive_backoff(account_uuid);
}

/// After the raw WebView cookie succeeded where the rotated-shadow
/// cookie failed, make the shadow store agree with reality: persist
/// the raw TS with a fresh timestamp, or delete the file when the
/// raw cookie carries no TS.
fn reconcile_rotated_cookie_after_raw_success(profile_dir: &Path, raw_cookie: &str) {
  match extract_cookie_value(raw_cookie, "__Secure-1PSIDTS") {
    Some(ts) => save_persisted_rotated_1psidts(profile_dir, raw_cookie, &ts),
    None => clear_rotated_cookie_file(profile_dir),
  }
}

fn ts_source_for(effective_cookie: &str, raw_cookie: &str) -> &'static str {
  if effective_cookie == raw_cookie {
    "webview"
  } else {
    "rotated"
  }
}

/// Whether a freshly resolved session may enter the cache. With a
/// bound identity, an identity-less session must never be cached:
/// a later send would hit it and fail Unconfirmed (or worse, be
/// trusted) instead of re-scanning slots.
pub fn should_cache_gemini_session(bound_email: Option<&str>, session_email: Option<&str>) -> bool {
  normalize_identity_email(bound_email).is_none()
    || normalize_identity_email(session_email).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedSessionDecision {
  Use,
  /// Cached identity mismatches / is unconfirmed, or the binding
  /// changed since caching: drop the entry and re-scan slots once
  /// before reporting anything.
  Rescan,
  Miss,
}

fn cached_session_decision(
  entry: &CachedGeminiSession,
  cookie_fingerprint: &str,
  proxy_key: &str,
  persisted_auth_user: Option<u32>,
  bound_email: Option<&str>,
  bound_auth_user: Option<u32>,
) -> CachedSessionDecision {
  if entry.cookie_fingerprint != cookie_fingerprint
    || entry.proxy_key != proxy_key
    || entry.auth_user != persisted_auth_user
    || entry.fetched_at.elapsed() >= GEMINI_SESSION_TTL
  {
    return CachedSessionDecision::Miss;
  }
  if entry.bound_email != normalize_identity_email(bound_email)
    || entry.bound_auth_user != bound_auth_user
  {
    return CachedSessionDecision::Rescan;
  }
  match classify_gemini_slot_identity(bound_email, entry.info.email.as_deref()) {
    GeminiSlotIdentity::Match => CachedSessionDecision::Use,
    GeminiSlotIdentity::Mismatch | GeminiSlotIdentity::Unconfirmed => {
      CachedSessionDecision::Rescan
    }
  }
}

pub fn effective_cookie_header(profile_dir: &Path, raw_cookie: &str) -> String {
  if let Some(persisted_ts) = load_persisted_rotated_1psidts(profile_dir, raw_cookie) {
    merge_rotated_cookie_header(raw_cookie, &persisted_ts)
  } else {
    raw_cookie.to_string()
  }
}

pub fn extract_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    if let Some((k, v)) = trimmed.split_once('=') {
      if k.trim() == name {
        let val = v.trim().trim_matches('"').trim();
        if !val.is_empty() {
          return Some(val.to_string());
        }
      }
    }
  }
  None
}

pub fn has_gemini_auth_cookie(cookie_header: &str) -> bool {
  extract_cookie_value(cookie_header, "__Secure-1PSID").is_some()
}

/// Pre-validate pasted/imported Gemini cookies before writing them, so a
/// paste that lacks the key login cookie fails with actionable guidance
/// instead of a generic auth failure after import.
pub fn validate_gemini_cookie_specs(
  specs: &[crate::platform::ImportedCookieSpec],
) -> Result<(), String> {
  let has = |name: &str| {
    specs
      .iter()
      .any(|c| c.name == name && !c.value.trim().is_empty())
  };
  if !has("SAPISID") || !has("__Secure-1PSIDTS") {
    eprintln!(
      "[gemini] pasted cookie missing key cookies: SAPISID={} __Secure-1PSIDTS={} (export may be incomplete; verification may hit risk control)",
      has("SAPISID"),
      has("__Secure-1PSIDTS")
    );
  }
  if !has("__Secure-1PSID") {
    return Err(
      "粘贴的 Cookie 缺少关键登录 Cookie __Secure-1PSID：请在已登录的 gemini.google.com 页面用 Cookie Editor 导出 JSON（需包含 .google.com 域的 Cookie）后整段粘贴"
        .to_string(),
    );
  }
  Ok(())
}

/// Keep only the Google auth cookies Gemini actually needs. A full
/// Cookie-Editor export can carry dozens of unrelated .google.com
/// cookies; sending them all makes an oversized Cookie header that
/// Google's front end may reset (surfacing as "error sending request").
pub fn sanitize_gemini_cookie_header(raw_cookie: &str) -> String {
  const KEEP: &[&str] = &[
    "__Secure-1PSID",
    "__Secure-1PSIDTS",
    "__Secure-1PSIDCC",
    "__Secure-3PSID",
    "__Secure-3PSIDTS",
    "__Secure-3PSIDCC",
    "__Secure-1PAPISID",
    "__Secure-3PAPISID",
    "__Secure-ENID",
    "SID",
    "HSID",
    "SSID",
    "APISID",
    "SAPISID",
    "SIDCC",
    "NID",
    "AEC",
    "OTZ",
    "LSID",
    "__Host-GAPS",
    "__Host-1PLSID",
    "__Host-3PLSID",
    "CONSENT",
    "SOCS",
  ];
  let mut seen: Vec<String> = Vec::new();
  let mut parts: Vec<String> = Vec::new();
  for seg in raw_cookie.split(';') {
    let t = seg.trim();
    let Some((k, v)) = t.split_once('=') else {
      continue;
    };
    let name = k.trim();
    if !KEEP.contains(&name) || v.trim().is_empty() || seen.iter().any(|s| s == name) {
      continue;
    }
    seen.push(name.to_string());
    parts.push(format!("{name}={}", v.trim()));
  }
  if parts.is_empty() {
    raw_cookie.trim().to_string()
  } else {
    parts.join("; ")
  }
}

pub fn merge_rotated_cookie_header(raw_cookie: &str, new_1psidts: &str) -> String {
  let clean_ts = new_1psidts.trim();
  if clean_ts.is_empty() {
    return raw_cookie.trim().to_string();
  }
  let mut parts: Vec<String> = Vec::new();
  let mut replaced = false;
  for seg in raw_cookie.split(';') {
    let t = seg.trim();
    if t.is_empty() {
      continue;
    }
    if let Some((k, _)) = t.split_once('=') {
      if k.trim() == "__Secure-1PSIDTS" {
        if !replaced {
          parts.push(format!("__Secure-1PSIDTS={clean_ts}"));
          replaced = true;
        }
        continue;
      }
    }
    parts.push(t.to_string());
  }
  if !replaced {
    parts.push(format!("__Secure-1PSIDTS={clean_ts}"));
  }
  parts.join("; ")
}

fn cookie_fingerprint(cookie_header: &str) -> String {
  let psid = extract_cookie_value(cookie_header, "__Secure-1PSID").unwrap_or_default();
  let psidts = extract_cookie_value(cookie_header, "__Secure-1PSIDTS").unwrap_or_default();
  let sapisid = extract_cookie_value(cookie_header, "SAPISID").unwrap_or_default();
  format!("{psid}|{psidts}|{sapisid}")
}

fn base_headers(cookie_header: &str, referer: &str) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(CHROME_UA));
  // Client hints must agree with the UA platform; a macOS UA replayed
  // from Windows (or missing hints) is a risk-control signal.
  #[cfg(target_os = "windows")]
  {
    h.insert("sec-ch-ua", HeaderValue::from_static("\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\""));
    h.insert("sec-ch-ua-mobile", HeaderValue::from_static("?0"));
    h.insert("sec-ch-ua-platform", HeaderValue::from_static("\"Windows\""));
  }
  #[cfg(not(target_os = "windows"))]
  {
    h.insert("sec-ch-ua", HeaderValue::from_static("\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\""));
    h.insert("sec-ch-ua-mobile", HeaderValue::from_static("?0"));
    h.insert("sec-ch-ua-platform", HeaderValue::from_static("\"macOS\""));
  }
  h.insert(
    ACCEPT,
    HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
  );
  h.insert(
    ACCEPT_LANGUAGE,
    HeaderValue::from_static("zh-CN,zh;q=0.9,en;q=0.8"),
  );
  if let Ok(v) = HeaderValue::from_str(referer) {
    h.insert(REFERER, v);
  }
  if let Ok(v) = HeaderValue::from_str(cookie_header) {
    h.insert(COOKIE, v);
  }
  h
}

pub fn extract_str_token(html: &str, key: &str) -> Option<String> {
  for quote_pair in [
    (format!("\"{key}\":\""), "\""),
    (format!("\"{key}\" : \""), "\""),
    (format!("\"{key}\": \""), "\""),
    (format!("\\\"{key}\\\":\\\""), "\\\""),
    (format!("'{key}':'"), "'"),
  ] {
    if let Some(idx) = html.find(&quote_pair.0) {
      let rest = &html[idx + quote_pair.0.len()..];
      if let Some(end) = rest.find(quote_pair.1) {
        let val = rest[..end].trim();
        if !val.is_empty() && val.len() < 512 {
          return Some(val.to_string());
        }
      }
    }
  }
  None
}

pub fn extract_avatar_url(html: &str) -> Option<String> {
  let marker = "https://lh3.googleusercontent.com/";
  let mut offset = 0usize;
  while let Some(pos) = html[offset..].find(marker) {
    let start = offset + pos;
    let slice = &html[start..];
    let end = slice
      .find(|c: char| matches!(c, '"' | '\'' | '\\' | '<' | '>' | ' ' | '\n' | '\r' | ','))
      .unwrap_or(slice.len());
    let candidate = slice[..end].trim();
    if candidate.len() > marker.len() + 6 && candidate.len() < 400 {
      return Some(candidate.to_string());
    }
    offset = start + marker.len();
  }
  None
}

pub async fn rotate_cookies_detailed(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> GeminiRotateOutcome {
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return GeminiRotateOutcome::TransientError(e),
  };
  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(CHROME_UA));
  #[cfg(target_os = "windows")]
  h.insert("sec-ch-ua-platform", HeaderValue::from_static("\"Windows\""));
  #[cfg(not(target_os = "windows"))]
  h.insert("sec-ch-ua-platform", HeaderValue::from_static("\"macOS\""));
  h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
  h.insert(
    ORIGIN,
    HeaderValue::from_static("https://accounts.google.com"),
  );
  h.insert(
    REFERER,
    HeaderValue::from_static("https://accounts.google.com/"),
  );
  if let Ok(v) = HeaderValue::from_str(cookie_header) {
    h.insert(COOKIE, v);
  }
  let resp = match client
    .post(GEMINI_ROTATE_URL)
    .headers(h)
    .body("[000,\"-0000000000000000000\"]")
    .send()
    .await
  {
    Ok(r) => r,
    Err(err) => return GeminiRotateOutcome::TransientError(format_reqwest_error(&err)),
  };
  let status = resp.status().as_u16();
  if status == 401 || status == 403 {
    eprintln!("[gemini] RotateCookies step rejected: HTTP {status} (auxiliary, downgraded; /app decides)");
    return GeminiRotateOutcome::AuthFailed(
      "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录".to_string(),
    );
  }
  if status == 429 {
    return GeminiRotateOutcome::RateLimited;
  }
  if !(200..300).contains(&status) {
    return GeminiRotateOutcome::TransientError(format!("RotateCookies HTTP {status}"));
  }
  for val in resp.headers().get_all(SET_COOKIE) {
    if let Ok(raw) = val.to_str() {
      let first = raw.split(';').next().unwrap_or("").trim();
      if let Some((k, v)) = first.split_once('=') {
        if k.trim() == "__Secure-1PSIDTS" {
          let clean = v.trim();
          if !clean.is_empty() {
            return GeminiRotateOutcome::Rotated(clean.to_string());
          }
        }
      }
    }
  }
  GeminiRotateOutcome::Unchanged
}

pub async fn keepalive_rotate_once(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  raw_cookie_header: &str,
) -> GeminiRotateOutcome {
  if !has_gemini_auth_cookie(raw_cookie_header) {
    invalidate_account_caches(account_uuid);
    set_keepalive_pause(account_uuid, u64::MAX);
    return GeminiRotateOutcome::AuthFailed(
      "缺少 __Secure-1PSID，停止自动保活".to_string(),
    );
  }
  let fp = cookie_fingerprint(raw_cookie_header);
  let mem_rotated = sessions_map().lock().ok().and_then(|g| {
    g.get(account_uuid)
      .filter(|entry| entry.cookie_fingerprint == fp)
      .and_then(|entry| entry.rotated_1psidts.clone())
  });
  let effective_cookie = if let Some(ref mem_ts) = mem_rotated {
    merge_rotated_cookie_header(raw_cookie_header, mem_ts)
  } else {
    effective_cookie_header(profile_dir, raw_cookie_header)
  };
  let now_ms = now_ms_u64();
  let mut outcome = rotate_cookies_detailed(proxy_url, &effective_cookie).await;
  if matches!(outcome, GeminiRotateOutcome::AuthFailed(_))
    && effective_cookie != raw_cookie_header
  {
    // The persisted rotated TS may be stale while the WebView cookie
    // is fine (web re-login/rotation never updates the shadow file).
    // Retry rotation once with the raw cookie before backing off.
    match rotate_cookies_detailed(proxy_url, raw_cookie_header).await {
      GeminiRotateOutcome::Rotated(new_ts) => {
        outcome = GeminiRotateOutcome::Rotated(new_ts);
      }
      GeminiRotateOutcome::Unchanged => {
        reconcile_rotated_cookie_after_raw_success(profile_dir, raw_cookie_header);
        outcome = GeminiRotateOutcome::Unchanged;
      }
      _ => {}
    }
  }
  match &outcome {
    GeminiRotateOutcome::Rotated(new_ts) => {
      save_persisted_rotated_1psidts(profile_dir, raw_cookie_header, new_ts);
      let next_cookie = merge_rotated_cookie_header(raw_cookie_header, new_ts);
      if let Ok(mut guard) = sessions_map().lock() {
        if let Some(cur) = guard.get_mut(account_uuid) {
          cur.rotated_1psidts = Some(new_ts.clone());
          cur.last_rotate_ms = now_ms;
          cur.info.cookie_header = next_cookie;
        }
      }
    }
    GeminiRotateOutcome::Unchanged => {
      if let Ok(mut guard) = sessions_map().lock() {
        if let Some(cur) = guard.get_mut(account_uuid) {
          cur.last_rotate_ms = now_ms;
        }
      }
    }
    GeminiRotateOutcome::AuthFailed(_) => {
      // RotateCookies is an auxiliary refresh: a 401/403 there must not
      // veto a session the /app page would accept. Back off briefly
      // instead of pausing keepalive forever / invalidating the session.
      set_keepalive_pause(account_uuid, now_ms.saturating_add(GEMINI_429_BACKOFF_MS));
    }
    GeminiRotateOutcome::RateLimited => {
      set_keepalive_pause(account_uuid, now_ms.saturating_add(GEMINI_429_BACKOFF_MS));
    }
    GeminiRotateOutcome::TransientError(_) => {}
  }
  outcome
}

#[allow(dead_code)]
pub async fn resolve_session_info(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  force_refresh: bool,
) -> ProtocolOutcome<GeminiSessionInfo> {
  resolve_session_info_with_identity(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    force_refresh,
    None,
    None,
  )
  .await
}

#[derive(Default)]
struct GeminiSlotProbe {
  found: Option<(String, Option<u32>)>,
  found_emails: Vec<String>,
  saw_mismatch: bool,
  saw_fallback: Option<String>,
  /// 403/429/network/HTTP fallback evidence: a raw-cookie re-scan
  /// must not override a block/rate-limit verdict.
  saw_hard_fallback: bool,
  needs_auth_slots: usize,
  last_diag: String,
  last_status: u16,
  last_host: String,
  last_slot: Option<u32>,
}

impl GeminiSlotProbe {
  /// Every candidate slot conclusively signed out, with no competing
  /// evidence (identity mismatch, block, rate limit, network error,
  /// token-less 200). Only this shape may become NeedsAuth — and
  /// only after the raw-cookie fallback below has had its chance.
  fn is_conclusive_needs_auth(&self) -> bool {
    self.found.is_none()
      && !self.saw_mismatch
      && self.saw_fallback.is_none()
      && self.needs_auth_slots > 0
      && self.last_diag.is_empty()
  }

  /// Raw-cookie re-scan gate for a possibly stale rotated TS.
  /// Covers the mixed shape too: some slots conclusively signed
  /// out (401/accounts) while others returned a token-less 200 —
  /// the shadow TS is still the prime suspect. A 403/429 (or
  /// network/HTTP) fallback mixed in blocks the re-scan: that
  /// evidence outranks the signed-out slots and must not be
  /// retried away.
  fn should_retry_with_raw_cookie(&self) -> bool {
    self.found.is_none()
      && !self.saw_mismatch
      && !self.saw_hard_fallback
      && self.needs_auth_slots > 0
  }
}

/// Probe /app across candidate slots with one cookie header.
async fn probe_gemini_slots(
  client: &reqwest::Client,
  cookie_header: &str,
  candidates: &[u32],
  bound_email: Option<&str>,
  proxy_url: Option<&url::Url>,
) -> GeminiSlotProbe {
  let mut probe = GeminiSlotProbe::default();
  for &cand_slot in candidates {
    let cand = Some(cand_slot);
    let app_url = gemini_app_url(cand);
    let first_attempt = client
      .get(&app_url)
      .headers(base_headers(cookie_header, &app_url))
      .send()
      .await;
    let resp = match first_attempt {
      Ok(r) => r,
      Err(first_err) => {
        let retry = match build_fresh_protocol_http_client_http1(proxy_url, 25) {
          Ok(fresh) => {
            fresh
              .get(&app_url)
              .headers(base_headers(cookie_header, &app_url))
              .send()
              .await
          }
          Err(_) => Err(first_err),
        };
        match retry {
          Ok(r) => r,
          Err(err) => {
            let route = if proxy_url.is_some() {
              "账号代理"
            } else {
              "直连（系统 VPN/TUN）"
            };
            probe.saw_hard_fallback = true;
            probe.saw_fallback = Some(format!(
              "连接 Gemini 失败（出口：{route}，已自动重试一次）: {}",
              format_reqwest_error(&err)
            ));
            continue;
          }
        }
      }
    };
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let final_host = resp
      .url()
      .host_str()
      .map(|h| h.to_ascii_lowercase())
      .unwrap_or_default();
    probe.last_status = status;
    probe.last_host = final_host.clone();
    probe.last_slot = cand;
    match classify_gemini_app_response(status, &final_host) {
      GeminiAppResponseClass::NeedsAuth => {
        // One slot 401/accounts redirect is not conclusive: the
        // bound account may live in another /u/N slot. Keep scanning;
        // NeedsAuth only when every slot is conclusively signed out.
        probe.needs_auth_slots += 1;
        continue;
      }
      GeminiAppResponseClass::FallbackBlocked => {
        probe.saw_hard_fallback = true;
        probe.saw_fallback = Some(format!(
          "Gemini 校验在访问 /app 页面时被 Google 安全验证拦截（HTTP {status}，{final_host}），Cookie 已导入保留，请稍后重试校验，仍无法登录再重新导入 Cookie"
        ));
        continue;
      }
      GeminiAppResponseClass::FallbackRateLimited => {
        probe.saw_hard_fallback = true;
        probe.saw_fallback = Some(
          "Gemini 当前触发频控 (HTTP 429)，已熔断请求，请稍后再试或检查固定代理 IP".to_string(),
        );
        continue;
      }
      GeminiAppResponseClass::FallbackHttp => {
        probe.saw_hard_fallback = true;
        probe.saw_fallback = Some(format!("访问 Gemini 页面失败 (HTTP {status})"));
        continue;
      }
      GeminiAppResponseClass::ProbeBody => {}
    }
    let html = match resp.text().await {
      Ok(t) => t,
      Err(err) => {
        probe.saw_hard_fallback = true;
        probe.saw_fallback = Some(format!("读取 Gemini 页面响应失败: {err}"));
        continue;
      }
    };
    if classify_gemini_app_body(extract_str_token(&html, "SNlM0e").is_some())
      == GeminiAppBodyClass::Found
    {
      let slot_email = extract_str_token(&html, "oPEP7c").filter(|e| e.contains('@'));
      match classify_gemini_slot_identity(bound_email, slot_email.as_deref()) {
        GeminiSlotIdentity::Match => {
          if let Some(e) = normalize_identity_email(slot_email.as_deref()) {
            if !probe.found_emails.contains(&e) {
              probe.found_emails.push(e);
            }
          }
          if bound_email.is_some() {
            probe.found = Some((html, cand));
            break;
          }
          // No binding yet: keep scanning so a multi-account cookie
          // with several usable identities is not silently bound to
          // the default slot. Single identity binds below.
          if probe.found.is_none() {
            probe.found = Some((html, cand));
          }
          continue;
        }
        GeminiSlotIdentity::Mismatch => {
          probe.saw_mismatch = true;
          continue;
        }
        GeminiSlotIdentity::Unconfirmed => {
          probe.saw_fallback = Some(
            "Gemini 页面可用但未能确认账号身份，已保留原登录态，请重新导入目标账号 Cookie 确认".to_string(),
          );
          continue;
        }
      }
    }
    // Diagnostics only: final host/url path + page markers, never
    // cookie values.
    let markers = [
      ("WIZ_global_data", html.contains("WIZ_global_data")),
      ("consent", html.contains("consent.google.com")),
      ("sorry", html.contains("sorry.google.com")),
      ("signin", html.contains("accounts.google.com/ServiceLogin") || html.contains(">Sign in<")),
      ("region", html.contains("not available in your country") || html.contains("isn't available") || html.contains("所在地区")),
      ("oPEP7c", html.contains("oPEP7c")),
    ]
    .iter()
    .filter(|(_, on)| *on)
    .map(|(name, _)| *name)
    .collect::<Vec<_>>()
    .join(",");
    probe.last_diag = format!(
      "slot={cand:?} status={status} final={final_url} html_len={} markers=[{markers}]",
      html.len()
    );
    eprintln!("[gemini] /app 200 without SNlM0e: {}", probe.last_diag);
  }
  probe
}

/// Probe with the effective (possibly rotated-shadow) cookie first.
/// If every slot is conclusively signed out and the raw WebView
/// cookie differs, the shadow TS is the prime suspect — web
/// re-login/rotation never updates it, and with an unchanged PSID it
/// would poison protocol mode forever while the web page stays
/// green. Retry the whole slot scan once with the raw cookie.
/// Returns (probe, cookie actually used, retried_with_raw).
async fn probe_with_stale_ts_fallback<F, Fut>(
  effective_cookie: String,
  raw_cookie: String,
  mut probe: F,
) -> (GeminiSlotProbe, String, bool)
where
  F: FnMut(String) -> Fut,
  Fut: Future<Output = GeminiSlotProbe>,
{
  let first = probe(effective_cookie.clone()).await;
  if first.should_retry_with_raw_cookie() && effective_cookie != raw_cookie {
    let second = probe(raw_cookie.clone()).await;
    return (second, raw_cookie, true);
  }
  (first, effective_cookie, false)
}

pub async fn resolve_session_info_with_identity(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  force_refresh: bool,
  bound_email: Option<&str>,
  bound_auth_user: Option<u32>,
) -> ProtocolOutcome<GeminiSessionInfo> {
  let bound_email = normalize_identity_email(bound_email);
  if !has_gemini_auth_cookie(cookie_header) {
    return ProtocolOutcome::NeedsAuth(
      "缺少 Gemini 登录 Cookie（需包含 __Secure-1PSID），请按说明导入 Cookie 登录".to_string(),
    );
  }
  let sanitized = sanitize_gemini_cookie_header(cookie_header);
  let cookie_header: &str = &sanitized;
  if force_refresh {
    reset_keepalive_backoff(account_uuid);
  }

  let fp = cookie_fingerprint(cookie_header);
  let proxy_key = proxy_url.map(|u| u.as_str().to_string()).unwrap_or_default();
  let auth_user = load_persisted_auth_user(profile_dir, cookie_header);
  let now_ms = now_ms_u64();

  let cached = if !force_refresh {
    sessions_map()
      .lock()
      .ok()
      .and_then(|g| g.get(account_uuid).cloned())
  } else {
    None
  };

  if let Some(mut entry) = cached {
    match cached_session_decision(
      &entry,
      &fp,
      &proxy_key,
      auth_user,
      bound_email.as_deref(),
      bound_auth_user,
    ) {
      CachedSessionDecision::Use => {
        let mut effective_cookie = if let Some(ref ts) = entry.rotated_1psidts {
          merge_rotated_cookie_header(cookie_header, ts)
        } else {
          effective_cookie_header(profile_dir, cookie_header)
        };
        if now_secs_u64().saturating_sub(entry.last_rotate_ms / 1000)
          >= GEMINI_ROTATE_INTERVAL_SECS
        {
          match rotate_cookies_detailed(proxy_url, &effective_cookie).await {
            GeminiRotateOutcome::Rotated(new_ts) => {
              save_persisted_rotated_1psidts(profile_dir, cookie_header, &new_ts);
              effective_cookie = merge_rotated_cookie_header(cookie_header, &new_ts);
              if let Ok(mut guard) = sessions_map().lock() {
                if let Some(cur) = guard.get_mut(account_uuid) {
                  cur.rotated_1psidts = Some(new_ts);
                  cur.last_rotate_ms = now_ms;
                  cur.info.cookie_header = effective_cookie.clone();
                  cur.info.ts_source = "rotated";
                }
              }
            }
            GeminiRotateOutcome::AuthFailed(_) => {
              // Auxiliary rotate rejected. If the rejected cookie
              // carried the shadow TS, retry rotation once with the
              // raw WebView cookie before pausing keepalive.
              let mut recovered = false;
              if effective_cookie != cookie_header {
                match rotate_cookies_detailed(proxy_url, cookie_header).await {
                  GeminiRotateOutcome::Rotated(new_ts) => {
                    save_persisted_rotated_1psidts(profile_dir, cookie_header, &new_ts);
                    effective_cookie = merge_rotated_cookie_header(cookie_header, &new_ts);
                    if let Ok(mut guard) = sessions_map().lock() {
                      if let Some(cur) = guard.get_mut(account_uuid) {
                        cur.rotated_1psidts = Some(new_ts);
                        cur.last_rotate_ms = now_ms;
                        cur.info.cookie_header = effective_cookie.clone();
                        cur.info.ts_source = "rotated";
                      }
                    }
                    recovered = true;
                  }
                  GeminiRotateOutcome::Unchanged => {
                    reconcile_rotated_cookie_after_raw_success(profile_dir, cookie_header);
                    effective_cookie = cookie_header.to_string();
                    recovered = true;
                  }
                  _ => {}
                }
              }
              if recovered {
                reset_keepalive_backoff(account_uuid);
              } else {
                // Keep the cached session; /app (or the
                // StreamGenerate retry) is the authority.
                set_keepalive_pause(account_uuid, now_ms.saturating_add(GEMINI_429_BACKOFF_MS));
              }
            }
            GeminiRotateOutcome::RateLimited => {
              set_keepalive_pause(account_uuid, now_ms.saturating_add(GEMINI_429_BACKOFF_MS));
            }
            GeminiRotateOutcome::Unchanged | GeminiRotateOutcome::TransientError(_) => {
              if let Ok(mut guard) = sessions_map().lock() {
                if let Some(cur) = guard.get_mut(account_uuid) {
                  cur.last_rotate_ms = now_ms;
                }
              }
            }
          }
        }
        entry.info.ts_source = ts_source_for(&effective_cookie, cookie_header);
        entry.info.cookie_header = effective_cookie;
        reset_keepalive_backoff(account_uuid);
        return ProtocolOutcome::Ok(entry.info);
      }
      CachedSessionDecision::Rescan => {
        // Identity mismatch/unconfirmed or binding changed: the
        // cached verdict may be stale (re-login in the web page, a
        // sync-merged binding, another slot becoming usable). Drop
        // it and re-scan slots below before reporting anything;
        // anti-串号 is preserved because the fresh scan re-checks
        // identity per slot.
        eprintln!("[gemini] cached session identity/binding stale; invalidating and re-scanning slots");
        invalidate_account_caches(account_uuid);
      }
      CachedSessionDecision::Miss => {}
    }
  }

  let mut effective_cookie = effective_cookie_header(profile_dir, cookie_header);
  match rotate_cookies_detailed(proxy_url, &effective_cookie).await {
    GeminiRotateOutcome::Rotated(new_ts) => {
      save_persisted_rotated_1psidts(profile_dir, cookie_header, &new_ts);
      effective_cookie = merge_rotated_cookie_header(cookie_header, &new_ts);
    }
    GeminiRotateOutcome::AuthFailed(_) => {
      // Do not veto on the auxiliary RotateCookies call. If the
      // rejected cookie carried the shadow TS, retry rotation once
      // with the raw WebView cookie; otherwise let GET /app decide
      // (with its own raw-cookie fallback).
      let mut recovered = false;
      if effective_cookie != cookie_header {
        match rotate_cookies_detailed(proxy_url, cookie_header).await {
          GeminiRotateOutcome::Rotated(new_ts) => {
            save_persisted_rotated_1psidts(profile_dir, cookie_header, &new_ts);
            effective_cookie = merge_rotated_cookie_header(cookie_header, &new_ts);
            recovered = true;
          }
          GeminiRotateOutcome::Unchanged => {
            reconcile_rotated_cookie_after_raw_success(profile_dir, cookie_header);
            effective_cookie = cookie_header.to_string();
            recovered = true;
          }
          _ => {}
        }
      }
      if !recovered {
        set_keepalive_pause(account_uuid, now_ms_u64().saturating_add(GEMINI_429_BACKOFF_MS));
      }
    }
    GeminiRotateOutcome::RateLimited => {
      set_keepalive_pause(account_uuid, now_ms.saturating_add(GEMINI_429_BACKOFF_MS));
    }
    GeminiRotateOutcome::Unchanged | GeminiRotateOutcome::TransientError(_) => {}
  }

  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(err) => return ProtocolOutcome::FallbackWebView(err),
  };

  if HeaderValue::from_str(&effective_cookie).is_err() {
    return ProtocolOutcome::FallbackWebView(
      "Gemini Cookie 内容含非法字符，无法构造请求头，请重新从浏览器导出完整 Cookie 后导入".to_string(),
    );
  }
  // Probe multi-account slots: a cookie exported while account /u/1
  // (etc.) was active returns a logged-out landing page (200, no
  // SNlM0e) at the default /app. Try the persisted slot first, then
  // /u/1../u/3, before concluding anything about the cookie.
  let candidates = gemini_slot_candidates(bound_auth_user, auth_user);
  let raw_cookie = cookie_header.to_string();
  let (probe, cookie_used, retried_with_raw) = probe_with_stale_ts_fallback(
    effective_cookie,
    raw_cookie.clone(),
    |cookie: String| {
      let client = &client;
      let candidates = &candidates;
      let bound = bound_email.as_deref();
      async move { probe_gemini_slots(client, &cookie, candidates, bound, proxy_url).await }
    },
  )
  .await;
  let GeminiSlotProbe {
    found,
    found_emails,
    saw_mismatch,
    saw_fallback,
    saw_hard_fallback: _,
    needs_auth_slots,
    last_diag,
    last_status,
    last_host,
    last_slot,
  } = probe;
  if retried_with_raw && found.is_some() {
    // The shadow TS was stale; the WebView cookie is authoritative.
    eprintln!(
      "[gemini] stale rotated TS recovered via raw WebView cookie stage=app slot={last_slot:?} retried=true ts_source=webview"
    );
    reconcile_rotated_cookie_after_raw_success(profile_dir, &raw_cookie);
    reset_keepalive_backoff(account_uuid);
  }
  if bound_email.is_none() && found_emails.len() > 1 {
    return ProtocolOutcome::FallbackWebView(format!(
      "{GEMINI_IDENTITY_MISMATCH_PREFIX}检测到多个可用的 Google 账号，尚未绑定目标账号；请只导入目标账号的 Cookie，避免串号"
    ));
  }
  let Some((html, probed_auth_user)) = found else {
    if saw_mismatch {
      return ProtocolOutcome::FallbackWebView(format!(
        "{GEMINI_IDENTITY_MISMATCH_PREFIX}当前登录的是其他 Google 账号，与该账号绑定的目标账号不同；已保留原登录态，未标记登出，请重新导入目标账号 Cookie"
      ));
    }
    if let Some(fallback) = saw_fallback {
      return ProtocolOutcome::FallbackWebView(fallback);
    }
    if needs_auth_slots > 0 && last_diag.is_empty() {
      log_gemini_needs_auth(
        "app",
        last_status,
        &last_host,
        last_slot,
        retried_with_raw,
        ts_source_for(&cookie_used, &raw_cookie),
      );
      invalidate_account_caches(account_uuid);
      return ProtocolOutcome::NeedsAuth(
        "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录".to_string(),
      );
    }
    // 200 without SNlM0e on every slot: consent/region/logged-out
    // landing or page-format change. Retain cookie as
    // pending-verification; never mark (and sync) logged-out here.
    return ProtocolOutcome::FallbackWebView(format!(
      "Gemini 页面未返回会话令牌 (SNlM0e)，可能触发地区/同意页或多账号槽位不匹配；Cookie 已导入保留，暂无法确认登录态，请确认浏览器中 Gemini 已登录后重试校验。诊断：{last_diag}"
    ));
  };
  let auth_user = probed_auth_user;
  if let Some(psid) = extract_cookie_value(&cookie_used, "__Secure-1PSID") {
    save_persisted_auth_user_for_psid(profile_dir, &psid, auth_user);
  }
  let snlm0e = extract_str_token(&html, "SNlM0e").unwrap_or_default();

  let bl = extract_str_token(&html, "cfb2h").unwrap_or_else(|| GEMINI_DEFAULT_BL.to_string());
  let fsid = extract_str_token(&html, "FdrFJe").unwrap_or_default();
  let email = extract_str_token(&html, "oPEP7c").filter(|e| e.contains('@'));
  let display_name = email
    .as_deref()
    .and_then(|e| e.split('@').next())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let avatar_url = extract_avatar_url(&html);

  let rotated_1psidts = extract_cookie_value(&cookie_used, "__Secure-1PSIDTS");
  let info = GeminiSessionInfo {
    snlm0e,
    bl,
    fsid,
    email,
    display_name,
    avatar_url,
    ts_source: ts_source_for(&cookie_used, &raw_cookie),
    cookie_header: cookie_used,
    auth_user,
  };

  if should_cache_gemini_session(bound_email.as_deref(), info.email.as_deref()) {
    if let Ok(mut guard) = sessions_map().lock() {
      guard.insert(
        account_uuid.to_string(),
        CachedGeminiSession {
          cookie_fingerprint: fp,
          proxy_key,
          auth_user,
          bound_email: bound_email.clone(),
          bound_auth_user,
          info: info.clone(),
          rotated_1psidts,
          last_rotate_ms: now_ms,
          fetched_at: Instant::now(),
        },
      );
    }
  }

  reset_keepalive_backoff(account_uuid);
  ProtocolOutcome::Ok(info)
}

pub fn parse_thread_state(thread_url: Option<&str>) -> (String, String, String) {
  let Some(raw) = thread_url.map(str::trim).filter(|s| !s.is_empty()) else {
    return (String::new(), String::new(), String::new());
  };
  let Some(rest) = raw.strip_prefix("gemini://") else {
    return (String::new(), String::new(), String::new());
  };
  let mut parts = rest.splitn(3, '/');
  let cid = parts.next().unwrap_or("").trim().to_string();
  let rid = parts.next().unwrap_or("").trim().to_string();
  let rcid = parts.next().unwrap_or("").trim().to_string();
  (cid, rid, rcid)
}

pub fn format_thread_state(cid: &str, rid: &str, rcid: &str) -> Option<String> {
  let c = cid.trim();
  let r = rid.trim();
  let rc = rcid.trim();
  if c.is_empty() && r.is_empty() && rc.is_empty() {
    return None;
  }
  Some(format!("gemini://{c}/{r}/{rc}"))
}

fn read_attachment_bytes(att: &DirectUploadAttachment) -> Result<Vec<u8>, String> {
  if !att.data_base64.trim().is_empty() {
    let raw_b64 = att
      .data_base64
      .trim()
      .split_once(',')
      .map(|(_, b)| b)
      .unwrap_or(att.data_base64.trim());
    let bytes = base64::engine::general_purpose::STANDARD
      .decode(raw_b64)
      .map_err(|e| format!("解码附件「{}」失败: {e}", att.name))?;
    if bytes.len() > GEMINI_MAX_UPLOAD_BYTES {
      return Err(format!("附件「{}」超过 25MB 上传限制", att.name));
    }
    return Ok(bytes);
  }
  if let Some(ref lp) = att.local_path {
    let bytes = std::fs::read(lp).map_err(|e| format!("读取附件「{}」失败: {e}", att.name))?;
    if bytes.len() > GEMINI_MAX_UPLOAD_BYTES {
      return Err(format!("附件「{}」超过 25MB 上传限制", att.name));
    }
    return Ok(bytes);
  }
  Err(format!("附件「{}」缺少二进制内容", att.name))
}

enum GeminiUploadError {
  /// HTTP 401: the session cookie is stale; caller force-refreshes
  /// the session once and retries the upload.
  AuthExpired,
  Other(String),
}

async fn upload_attachment(
  client: &reqwest::Client,
  cookie_header: &str,
  att: &DirectUploadAttachment,
) -> Result<(String, String), GeminiUploadError> {
  let bytes = read_attachment_bytes(att).map_err(GeminiUploadError::Other)?;
  let boundary = format!("----DiehaoGeminiUpload{}", Uuid::new_v4().simple());
  let safe_name = att
    .name
    .replace('"', "_")
    .replace(['\r', '\n'], " ");
  let mime = if att.mime_type.trim().is_empty() {
    "application/octet-stream"
  } else {
    att.mime_type.trim()
  };

  let mut body = Vec::with_capacity(bytes.len() + 256);
  body.extend_from_slice(
    format!(
      "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_name}\"\r\nContent-Type: {mime}\r\n\r\n"
    )
    .as_bytes(),
  );
  body.extend_from_slice(&bytes);
  body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(CHROME_UA));
  h.insert(
    HeaderName::from_static("push-id"),
    HeaderValue::from_static("feeds/mcudyrk2a4khkz"),
  );
  if let Ok(v) = HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}")) {
    h.insert(CONTENT_TYPE, v);
  }
  if let Ok(v) = HeaderValue::from_str(cookie_header) {
    h.insert(COOKIE, v);
  }

  let resp = client
    .post(GEMINI_UPLOAD_URL)
    .headers(h)
    .body(body)
    .send()
    .await
    .map_err(|e| {
      GeminiUploadError::Other(format!(
        "上传附件「{}」到 Gemini 失败: {}",
        att.name,
        format_reqwest_error(&e)
      ))
    })?;
  let status = resp.status().as_u16();
  let txt = resp
    .text()
    .await
    .map_err(|e| GeminiUploadError::Other(format!("读取 Gemini 上传回执失败: {e}")))?;
  if status == 401 {
    return Err(GeminiUploadError::AuthExpired);
  }
  if !(200..300).contains(&status) {
    return Err(GeminiUploadError::Other(format!(
      "Gemini 附件上传失败 (HTTP {status})"
    )));
  }
  let file_id = txt.trim().to_string();
  if file_id.is_empty() {
    return Err(GeminiUploadError::Other(format!(
      "Gemini 未返回附件「{}」的文件凭证",
      att.name
    )));
  }
  Ok((file_id, att.name.clone()))
}

fn clean_gemini_reply_text(raw: &str) -> String {
  let mut out = Vec::new();
  for line in raw.lines() {
    let trimmed = line.trim();
    if trimmed.starts_with("http://googleusercontent.com/image_collection/")
      || trimmed.starts_with("https://googleusercontent.com/image_collection/")
    {
      continue;
    }
    out.push(line);
  }
  out.join("\n").trim().to_string()
}

pub fn parse_stream_generate_frames(raw: &str) -> GeminiParsedFrame {
  let mut parsed = GeminiParsedFrame::default();
  let stripped = raw.trim_start();
  let body = stripped.strip_prefix(")]}'").unwrap_or(stripped);

  for line in body.lines() {
    let t = line.trim();
    if !t.starts_with('[') {
      continue;
    }
    let Ok(val) = serde_json::from_str::<Value>(t) else {
      continue;
    };
    let Some(items) = val.as_array() else {
      continue;
    };
    for item in items {
      let Some(arr) = item.as_array() else {
        continue;
      };
      let tag = arr.first().and_then(Value::as_str).unwrap_or("");
      if tag == "er" || tag == "err" {
        if let Some(code) = arr.get(4).and_then(Value::as_i64) {
          parsed.rpc_error_code = Some(code);
          if matches!(code, 1013 | 1037 | 1050 | 1052) {
            parsed.auth_error = true;
          } else if code == 429 || code == 1060 {
            parsed.rate_limited = true;
          }
        }
        continue;
      }
      if tag != "wrb.fr" {
        continue;
      }
      if let Some(code) = arr
        .get(5)
        .and_then(|v| v.as_array())
        .and_then(|codes| codes.first())
        .and_then(Value::as_i64)
      {
        parsed.rpc_error_code = Some(code);
        if matches!(code, 1013 | 1037 | 1050 | 1052) {
          parsed.auth_error = true;
        } else if code == 429 || code == 1060 {
          parsed.rate_limited = true;
        }
      }
      let Some(inner_str) = arr.get(2).and_then(Value::as_str) else {
        continue;
      };
      let Ok(inner) = serde_json::from_str::<Value>(inner_str) else {
        continue;
      };
      if let Some(meta_arr) = inner.get(1).and_then(Value::as_array) {
        if let Some(cid) = meta_arr.first().and_then(Value::as_str).filter(|s| !s.is_empty()) {
          parsed.cid = Some(cid.to_string());
        }
        if let Some(rid) = meta_arr.get(1).and_then(Value::as_str).filter(|s| !s.is_empty()) {
          parsed.rid = Some(rid.to_string());
        }
      }
      let Some(cand) = inner
        .get(4)
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(Value::as_array)
      else {
        continue;
      };
      if let Some(rcid) = cand.first().and_then(Value::as_str).filter(|s| !s.is_empty()) {
        parsed.rcid = Some(rcid.to_string());
      }
      if let Some(raw_txt) = cand
        .get(1)
        .and_then(Value::as_array)
        .and_then(|t_arr| t_arr.first())
        .and_then(Value::as_str)
      {
        let cleaned = clean_gemini_reply_text(raw_txt);
        if !cleaned.is_empty() {
          parsed.text = Some(cleaned);
        }
      }
      if let Some(thought) = cand
        .get(37)
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        parsed.thought = Some(thought.to_string());
      }
      if let Some(media_slot) = cand.get(12).and_then(Value::as_array) {
        if let Some(gen_imgs) = media_slot
          .get(7)
          .and_then(Value::as_array)
          .and_then(|a| a.first())
          .and_then(Value::as_array)
        {
          for img in gen_imgs {
            let url = img
              .get(0)
              .and_then(Value::as_array)
              .and_then(|a| a.get(3))
              .and_then(Value::as_array)
              .and_then(|a| a.get(3))
              .and_then(Value::as_str)
              .map(str::trim)
              .filter(|u| u.starts_with("https://"));
            if let Some(u) = url {
              if !parsed.media.iter().any(|m| m.url == u) {
                parsed.media.push(GroupMediaAttachment {
                  kind: "image".to_string(),
                  url: u.to_string(),
                  mime_type: Some("image/png".to_string()),
                  name: None,
                  local_path: None,
                  text_preview: None,
                  size_bytes: None,
                  sync_blob_sha256: None,
                });
              }
            }
          }
        }
        if let Some(web_imgs) = media_slot.get(1).and_then(Value::as_array) {
          for img in web_imgs {
            let url = img
              .get(0)
              .and_then(Value::as_array)
              .and_then(|a| a.first())
              .and_then(Value::as_str)
              .map(str::trim)
              .filter(|u| u.starts_with("https://"));
            if let Some(u) = url {
              if !parsed.media.iter().any(|m| m.url == u) {
                parsed.media.push(GroupMediaAttachment {
                  kind: "image".to_string(),
                  url: u.to_string(),
                  mime_type: None,
                  name: None,
                  local_path: None,
                  text_preview: None,
                  size_bytes: None,
                  sync_blob_sha256: None,
                });
              }
            }
          }
        }
      }
    }
  }
  parsed
}

#[allow(dead_code)]
pub async fn send_and_stream_reply(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_with_identity(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    bound_thread_url,
    progress_tx,
    None,
    None,
  )
  .await
}

enum GeminiStreamAttempt {
  Done(ProtocolOutcome<ProtocolReply>),
  /// Auth failure before any streamed content was received/emitted:
  /// safe to force-refresh the session and retry the send once.
  AuthFailedNoContent { status: u16, host: String },
}

/// Run a StreamGenerate attempt; on an auth failure with no content
/// emitted, refresh the session once (force-refresh re-resolve,
/// which includes the stale-TS raw-cookie fallback) and retry once.
/// A second auth failure, or any failure after content, is final —
/// the send is never duplicated after partial output.
async fn run_stream_with_auth_retry<A, AFut, R, RFut>(
  initial: GeminiSessionInfo,
  mut attempt: A,
  mut refresh: R,
) -> ProtocolOutcome<ProtocolReply>
where
  A: FnMut(GeminiSessionInfo, bool) -> AFut,
  AFut: Future<Output = GeminiStreamAttempt>,
  R: FnMut() -> RFut,
  RFut: Future<Output = ProtocolOutcome<GeminiSessionInfo>>,
{
  let first_slot = initial.auth_user;
  let first_ts_source = initial.ts_source;
  match attempt(initial, false).await {
    GeminiStreamAttempt::Done(outcome) => outcome,
    GeminiStreamAttempt::AuthFailedNoContent { status, host } => {
      log_gemini_needs_auth("stream", status, &host, first_slot, false, first_ts_source);
      let refreshed = match refresh().await {
        ProtocolOutcome::Ok(s) => s,
        ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
        ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
        ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => {
          return ProtocolOutcome::NeedsApproval {
            partial_text,
            thread_url,
            approval,
          };
        }
      };
      let retry_slot = refreshed.auth_user;
      let retry_ts_source = refreshed.ts_source;
      match attempt(refreshed, true).await {
        GeminiStreamAttempt::Done(outcome) => outcome,
        GeminiStreamAttempt::AuthFailedNoContent { status, host } => {
          log_gemini_needs_auth("stream", status, &host, retry_slot, true, retry_ts_source);
          ProtocolOutcome::NeedsAuth(
            "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录".to_string(),
          )
        }
      }
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn attempt_stream_generate(
  client: &reqwest::Client,
  account_uuid: &str,
  session: &GeminiSessionInfo,
  inner_payload: &str,
  cid: &str,
  rid: &str,
  rcid: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  is_retry: bool,
) -> GeminiStreamAttempt {
  let f_req = json!([null, inner_payload]).to_string();
  let req_id = GEMINI_REQ_COUNTER.fetch_add(100_000, Ordering::Relaxed) % 9_000_000 + 100_000;
  let generate_url = gemini_generate_url(session.auth_user);
  let mut url = match url::Url::parse(&generate_url) {
    Ok(u) => u,
    Err(e) => {
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
        "Gemini 接口地址无效: {e}"
      )));
    }
  };
  {
    let mut qp = url.query_pairs_mut();
    qp.append_pair("bl", &session.bl);
    if !session.fsid.is_empty() {
      qp.append_pair("f.sid", &session.fsid);
    }
    qp.append_pair("_reqid", &req_id.to_string());
    qp.append_pair("rt", "c");
  }

  let form_body = url::form_urlencoded::Serializer::new(String::new())
    .append_pair("at", &session.snlm0e)
    .append_pair("f.req", &f_req)
    .finish();

  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(CHROME_UA));
  h.insert(
    CONTENT_TYPE,
    HeaderValue::from_static("application/x-www-form-urlencoded;charset=UTF-8"),
  );
  h.insert(
    ORIGIN,
    HeaderValue::from_static("https://gemini.google.com"),
  );
  h.insert(REFERER, HeaderValue::from_static("https://gemini.google.com/"));
  h.insert(
    HeaderName::from_static("x-same-domain"),
    HeaderValue::from_static("1"),
  );
  if let Ok(v) = HeaderValue::from_str(&session.cookie_header) {
    h.insert(COOKIE, v);
  }

  let mut resp = match client.post(url).headers(h).body(form_body).send().await {
    Ok(r) => r,
    Err(err) => {
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
        "发送 Gemini 请求失败: {}",
        format_reqwest_error(&err)
      )));
    }
  };

  let status = resp.status().as_u16();
  let final_host = resp
    .url()
    .host_str()
    .map(|x| x.to_ascii_lowercase())
    .unwrap_or_default();
  match classify_gemini_stream_response(status, &final_host) {
    GeminiStreamResponseClass::Blocked => {
      // A 403 is a risk/interstitial block, not proof of logout:
      // keep the session as pending-verification.
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(
        "Gemini 请求被 Google 安全验证拦截（HTTP 403），登录态已保留，请稍后重试，仍无法登录再重新导入 Cookie".to_string(),
      ));
    }
    GeminiStreamResponseClass::NeedsAuth => {
      if should_retry_stream_auth(
        GeminiStreamResponseClass::NeedsAuth,
        false,
        is_retry,
      ) {
        return GeminiStreamAttempt::AuthFailedNoContent {
          status,
          host: final_host,
        };
      }
      invalidate_account_caches(account_uuid);
      log_gemini_needs_auth(
        "stream",
        status,
        &final_host,
        session.auth_user,
        is_retry,
        session.ts_source,
      );
      return GeminiStreamAttempt::Done(ProtocolOutcome::NeedsAuth(
        "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录".to_string(),
      ));
    }
    GeminiStreamResponseClass::RateLimited => {
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(
        "Gemini 触发限流 (HTTP 429)，已自动停止重试，请稍后再试".to_string(),
      ));
    }
    GeminiStreamResponseClass::Http => {
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
        "Gemini 接口返回异常状态 HTTP {status}"
      )));
    }
    GeminiStreamResponseClass::Ok => {}
  }

  let mut full_raw = String::new();
  let mut last_emitted = String::new();
  loop {
    let chunk = match resp.chunk().await {
      Ok(Some(c)) => c,
      Ok(None) => break,
      Err(err) => {
        return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
          "接收 Gemini 流式响应中断: {}",
          format_reqwest_error(&err)
        )));
      }
    };
    full_raw.push_str(&String::from_utf8_lossy(&chunk));
    let cur = parse_stream_generate_frames(&full_raw);
    if cur.auth_error {
      let emitted_any = frame_has_emitted_content(&cur, &last_emitted);
      if should_retry_stream_auth(
        GeminiStreamResponseClass::NeedsAuth,
        emitted_any,
        is_retry,
      ) {
        return GeminiStreamAttempt::AuthFailedNoContent {
          status,
          host: final_host,
        };
      }
      invalidate_account_caches(account_uuid);
      log_gemini_needs_auth(
        "stream",
        status,
        &final_host,
        session.auth_user,
        is_retry,
        session.ts_source,
      );
      return GeminiStreamAttempt::Done(ProtocolOutcome::NeedsAuth(
        "Gemini 返回认证异常（会话已过期），请按说明重新导入 Cookie 登录".to_string(),
      ));
    }
    if cur.rate_limited {
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(
        "Gemini 触发账号或 IP 限流，已熔断停止，请稍后再试".to_string(),
      ));
    }
    if let Some(ref txt) = cur.text {
      if txt != &last_emitted {
        last_emitted = txt.clone();
        if let Some(ref tx) = progress_tx {
          let _ = tx.send(last_emitted.clone());
        }
      }
    }
  }

  let final_parsed = parse_stream_generate_frames(&full_raw);
  if final_parsed.auth_error {
    let emitted_any = frame_has_emitted_content(&final_parsed, &last_emitted);
    if should_retry_stream_auth(GeminiStreamResponseClass::NeedsAuth, emitted_any, is_retry) {
      return GeminiStreamAttempt::AuthFailedNoContent {
        status,
        host: final_host,
      };
    }
    invalidate_account_caches(account_uuid);
    log_gemini_needs_auth(
      "stream",
      status,
      &final_host,
      session.auth_user,
      is_retry,
      session.ts_source,
    );
    return GeminiStreamAttempt::Done(ProtocolOutcome::NeedsAuth(
      "Gemini 返回认证失效，请重新导入 Cookie".to_string(),
    ));
  }
  if final_parsed.rate_limited {
    return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(
      "Gemini 当前限流中，请稍后再试".to_string(),
    ));
  }
  let final_text = final_parsed
    .text
    .or(final_parsed.thought)
    .unwrap_or_default();
  if final_text.trim().is_empty() && final_parsed.media.is_empty() {
    if let Some(code) = final_parsed.rpc_error_code {
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
        "Gemini 返回服务错误码 {code}"
      )));
    }
    return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(
      "Gemini 未返回有效内容，请检查代理或重新导入 Cookie".to_string(),
    ));
  }

  let mut media = final_parsed.media;
  let md_media = extract_markdown_media(&final_text);
  for m in md_media {
    if !media.iter().any(|existing| existing.url == m.url) {
      media.push(m);
    }
  }

  let thread_url = format_thread_state(
    final_parsed.cid.as_deref().unwrap_or(cid),
    final_parsed.rid.as_deref().unwrap_or(rid),
    final_parsed.rcid.as_deref().unwrap_or(rcid),
  );

  GeminiStreamAttempt::Done(ProtocolOutcome::Ok(ProtocolReply {
    text: final_text,
    media,
    thread_url,
  }))
}

/// Send with the account's bound Google identity threaded through
/// session resolution: a usable session for a different account (or
/// an unconfirmable one) fails safe instead of sending as the wrong
/// account. Callers that know the account record must use this.
/// Serves direct chat, group chat, IM, translation and gateway —
/// all share the stale-TS fallback and the one-shot auth retry.
#[allow(clippy::too_many_arguments)]
pub async fn send_and_stream_reply_with_identity(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  bound_identity_email: Option<&str>,
  bound_auth_user: Option<u32>,
) -> ProtocolOutcome<ProtocolReply> {
  let mut session = match resolve_session_info_with_identity(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    false,
    bound_identity_email,
    bound_auth_user,
  )
  .await
  {
    ProtocolOutcome::Ok(s) => s,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => {
      return ProtocolOutcome::NeedsApproval {
        partial_text,
        thread_url,
        approval,
      };
    }
  };

  let client = match build_protocol_http_client(proxy_url, 150) {
    Ok(c) => c,
    Err(err) => return ProtocolOutcome::FallbackWebView(err),
  };

  let mut text_blocks = Vec::new();
  let mut uploaded_files: Vec<(String, String)> = Vec::new();
  for att in attachments {
    if let Some(ref ext) = att.extracted_text {
      let clean = ext.trim();
      if !clean.is_empty() {
        text_blocks.push(format!("[附件 {} 内容]\n{}", att.name, clean));
        continue;
      }
    }
    match upload_attachment(&client, &session.cookie_header, att).await {
      Ok(pair) => uploaded_files.push(pair),
      Err(GeminiUploadError::Other(err)) => {
        return ProtocolOutcome::FallbackWebView(err)
      }
      Err(GeminiUploadError::AuthExpired) => {
        // Upload 401: session cookie is stale. Invalidate and
        // force-refresh resolve once, then retry this upload with
        // the fresh session (also used for the send below).
        invalidate_account_caches(account_uuid);
        session = match resolve_session_info_with_identity(
          profile_dir,
          account_uuid,
          proxy_url,
          cookie_header,
          true,
          bound_identity_email,
          bound_auth_user,
        )
        .await
        {
          ProtocolOutcome::Ok(s) => s,
          ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
          ProtocolOutcome::FallbackWebView(m) => {
            return ProtocolOutcome::FallbackWebView(m)
          }
          ProtocolOutcome::NeedsApproval {
            partial_text,
            thread_url,
            approval,
          } => {
            return ProtocolOutcome::NeedsApproval {
              partial_text,
              thread_url,
              approval,
            };
          }
        };
        match upload_attachment(&client, &session.cookie_header, att).await {
          Ok(pair) => uploaded_files.push(pair),
          Err(GeminiUploadError::AuthExpired) => {
            invalidate_account_caches(account_uuid);
            return ProtocolOutcome::NeedsAuth(
              "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录".to_string(),
            );
          }
          Err(GeminiUploadError::Other(err)) => {
            return ProtocolOutcome::FallbackWebView(err)
          }
        }
      }
    }
  }

  let effective_prompt = if text_blocks.is_empty() {
    prompt.to_string()
  } else if prompt.trim().is_empty() {
    text_blocks.join("\n\n")
  } else {
    format!("{}\n\n{}", prompt.trim(), text_blocks.join("\n\n"))
  };

  let (cid, rid, rcid) = parse_thread_state(bound_thread_url);
  let msg_slot = if uploaded_files.is_empty() {
    json!([effective_prompt])
  } else {
    let files_val: Vec<Value> = uploaded_files
      .iter()
      .map(|(fid, name)| json!([[fid, 1], name]))
      .collect();
    json!([effective_prompt, 0, null, files_val])
  };
  let inner_payload = json!([msg_slot, null, [cid, rid, rcid]]).to_string();

  run_stream_with_auth_retry(
    session,
    |attempt_session: GeminiSessionInfo, is_retry: bool| {
      let client = &client;
      let inner_payload = &inner_payload;
      let cid = &cid;
      let rid = &rid;
      let rcid = &rcid;
      let progress_tx = progress_tx.clone();
      async move {
        attempt_stream_generate(
          client,
          account_uuid,
          &attempt_session,
          inner_payload,
          cid,
          rid,
          rcid,
          progress_tx,
          is_retry,
        )
        .await
      }
    },
    || async move {
      // StreamGenerate said auth is gone but /app resolution was
      // cache-served: drop the session cache and force a fresh
      // resolve (rotate + slot probe + stale-TS fallback).
      invalidate_account_caches(account_uuid);
      resolve_session_info_with_identity(
        profile_dir,
        account_uuid,
        proxy_url,
        cookie_header,
        true,
        bound_identity_email,
        bound_auth_user,
      )
      .await
    },
  )
  .await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cookie_detection_and_rotation_merge_work() {
    assert!(!has_gemini_auth_cookie("SID=abc; HSID=def"));
    let base = "__Secure-1PSID=psid_123; __Secure-1PSIDTS=old_ts; NID=999";
    assert!(has_gemini_auth_cookie(base));
    let merged = merge_rotated_cookie_header(base, "new_ts_456");
    assert_eq!(
      extract_cookie_value(&merged, "__Secure-1PSIDTS").as_deref(),
      Some("new_ts_456")
    );
    assert_eq!(
      extract_cookie_value(&merged, "__Secure-1PSID").as_deref(),
      Some("psid_123")
    );
    assert_eq!(
      extract_cookie_value(&merged, "NID").as_deref(),
      Some("999")
    );
  }

  #[test]
  fn sanitize_gemini_cookie_header_keeps_only_auth_cookies() {
    let raw = "__Secure-1PSID=fake1; PREF=dark; __Secure-1PSIDTS=fake2;                CONSENT=YES+1; SID=fake3; __Secure-1PSID=dup; SEARCH_SAMESITE=Cg";
    let clean = sanitize_gemini_cookie_header(raw);
    assert_eq!(
      clean,
      "__Secure-1PSID=fake1; __Secure-1PSIDTS=fake2; CONSENT=YES+1; SID=fake3"
    );
    assert_eq!(sanitize_gemini_cookie_header("FOO=bar"), "FOO=bar");
  }

  #[test]
  fn validate_gemini_cookie_specs_requires_psid() {
    let mk = |name: &str| crate::platform::ImportedCookieSpec {
      name: name.to_string(),
      value: "fake".to_string(),
      domain: ".google.com".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: Some(3600),
    };
    assert!(validate_gemini_cookie_specs(&[mk("__Secure-1PSID")]).is_ok());
    let err = validate_gemini_cookie_specs(&[mk("SID"), mk("NID")]).unwrap_err();
    assert!(err.contains("__Secure-1PSID"), "{err}");
    assert!(err.contains("gemini.google.com"), "{err}");
  }

  #[test]
  fn html_session_token_and_email_extraction_work() {
    let html = r#"<script>window.WIZ_global_data = {"SNlM0e":"AJv123456:999","cfb2h":"boq_assistant-bard-web-server_20260101.00_p0","FdrFJe":"-1234567890","oPEP7c":"tester@gmail.com"};</script><img src="https://lh3.googleusercontent.com/a/ACg8ocAvatar123=s64-c">"#;
    assert_eq!(extract_str_token(html, "SNlM0e").as_deref(), Some("AJv123456:999"));
    assert_eq!(
      extract_str_token(html, "cfb2h").as_deref(),
      Some("boq_assistant-bard-web-server_20260101.00_p0")
    );
    assert_eq!(extract_str_token(html, "FdrFJe").as_deref(), Some("-1234567890"));
    assert_eq!(extract_str_token(html, "oPEP7c").as_deref(), Some("tester@gmail.com"));
    assert_eq!(
      extract_avatar_url(html).as_deref(),
      Some("https://lh3.googleusercontent.com/a/ACg8ocAvatar123=s64-c")
    );
  }

  #[test]
  fn thread_state_roundtrip_and_stream_frame_parsing_work() {
    let url = format_thread_state("c_abc", "r_def", "rc_ghi").unwrap();
    assert_eq!(url, "gemini://c_abc/r_def/rc_ghi");
    assert_eq!(
      parse_thread_state(Some(&url)),
      ("c_abc".to_string(), "r_def".to_string(), "rc_ghi".to_string())
    );

    let inner = json!([
      null,
      ["c_abc", "r_def"],
      null,
      null,
      [[
        "rc_ghi",
        ["你好，我是 Gemini！\nhttp://googleusercontent.com/image_collection/12345"],
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        [null, null, null, null, null, null, null, [[[[null, null, null, [null, null, null, "https://lh3.googleusercontent.com/gg/GEN123"]]]]]]
      ]]
    ])
    .to_string();
    let frame = format!(")]}}'\n123\n{}\n", json!([["wrb.fr", null, inner]]).to_string());
    let parsed = parse_stream_generate_frames(&frame);
    assert_eq!(parsed.cid.as_deref(), Some("c_abc"));
    assert_eq!(parsed.rid.as_deref(), Some("r_def"));
    assert_eq!(parsed.rcid.as_deref(), Some("rc_ghi"));
    assert_eq!(parsed.text.as_deref(), Some("你好，我是 Gemini！"));
    assert_eq!(parsed.media.len(), 1);
    assert_eq!(parsed.media[0].url, "https://lh3.googleusercontent.com/gg/GEN123");
  }

  #[test]
  fn persisted_rotated_cookie_matches_psid_and_backoff_works() {
    let dir = std::env::temp_dir().join(format!("gemini_keepalive_test_{}", Uuid::new_v4().simple()));
    let uid = "acc-gemini-test-1";
    let base = "__Secure-1PSID=psid_alpha; __Secure-1PSIDTS=old_ts_0; NID=123";
    save_persisted_rotated_1psidts(&dir, base, "rotated_ts_1");
    let restored = effective_cookie_header(&dir, base);
    assert_eq!(
      extract_cookie_value(&restored, "__Secure-1PSIDTS").as_deref(),
      Some("rotated_ts_1")
    );

    let different_login = "__Secure-1PSID=psid_beta; __Secure-1PSIDTS=fresh_ts_2";
    let not_overwritten = effective_cookie_header(&dir, different_login);
    assert_eq!(
      extract_cookie_value(&not_overwritten, "__Secure-1PSIDTS").as_deref(),
      Some("fresh_ts_2")
    );

    set_keepalive_pause(uid, u64::MAX);
    assert!(is_keepalive_paused(uid));
    clear_persisted_state(&dir, uid);
    assert!(!is_keepalive_paused(uid));
    assert!(!dir.join(GEMINI_ROTATED_COOKIE_FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
  }
  #[test]
  fn gemini_protocol_classification_rules() {
    // RotateCookies 403 (AuthFailed) is downgraded: never vetoes.
    let rotate_403 = GeminiRotateOutcome::AuthFailed("HTTP 403".to_string());
    assert!(!gemini_rotate_outcome_vetoes_session(&rotate_403));
    assert!(!gemini_rotate_outcome_vetoes_session(&GeminiRotateOutcome::RateLimited));

    // /app classification.
    assert_eq!(classify_gemini_app_response(403, "gemini.google.com"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(200, "consent.google.com"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(200, "sorry.google.com"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(401, "gemini.google.com"), GeminiAppResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_app_response(200, "accounts.google.com"), GeminiAppResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_app_response(429, "gemini.google.com"), GeminiAppResponseClass::FallbackRateLimited);
    assert_eq!(classify_gemini_app_response(500, "gemini.google.com"), GeminiAppResponseClass::FallbackHttp);
    assert_eq!(classify_gemini_app_response(200, "gemini.google.com"), GeminiAppResponseClass::ProbeBody);
    // Exact accounts host: myaccounts is not a sign-in redirect.
    assert!(is_accounts_google_host("accounts.google.com"));
    assert!(!is_accounts_google_host("myaccounts.google.com"));
    assert!(!is_accounts_google_host("accounts.google.com.evil.example"));
    assert_eq!(classify_gemini_app_response(200, "myaccounts.google.com"), GeminiAppResponseClass::ProbeBody);
    // 403/429 evidence is not swallowed by an accounts landing host.
    assert_eq!(classify_gemini_app_response(403, "accounts.google.com"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(429, "accounts.google.com"), GeminiAppResponseClass::FallbackRateLimited);
    assert_eq!(classify_gemini_app_response(401, "accounts.google.com"), GeminiAppResponseClass::NeedsAuth);
    // StreamGenerate classification follows the same priority.
    assert_eq!(classify_gemini_stream_response(401, "gemini.google.com"), GeminiStreamResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_stream_response(200, "accounts.google.com"), GeminiStreamResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_stream_response(200, "myaccounts.google.com"), GeminiStreamResponseClass::Ok);
    assert_eq!(classify_gemini_stream_response(403, "accounts.google.com"), GeminiStreamResponseClass::Blocked);
    assert_eq!(classify_gemini_stream_response(429, "accounts.google.com"), GeminiStreamResponseClass::RateLimited);
    assert_eq!(classify_gemini_stream_response(500, "gemini.google.com"), GeminiStreamResponseClass::Http);
    // Retry gate: only auth failure, no content, not already retried.
    assert!(should_retry_stream_auth(GeminiStreamResponseClass::NeedsAuth, false, false));
    assert!(!should_retry_stream_auth(GeminiStreamResponseClass::NeedsAuth, true, false));
    assert!(!should_retry_stream_auth(GeminiStreamResponseClass::NeedsAuth, false, true));
    assert!(!should_retry_stream_auth(GeminiStreamResponseClass::Blocked, false, false));

    // 200 without SNlM0e -> Fallback (pending), not NeedsAuth.
    assert_eq!(classify_gemini_app_body(false), GeminiAppBodyClass::FallbackNoToken);
    assert_eq!(classify_gemini_app_body(true), GeminiAppBodyClass::Found);
  }
  #[test]
  fn merge_rotated_ts_into_specs_replaces_or_inserts() {
    let mk = |name: &str, value: &str| crate::platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: ".google.com".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("none".to_string()),
      max_age_secs: Some(3600),
    };
    let mut specs = vec![mk("__Secure-1PSID", "fake-psid"), mk("__Secure-1PSIDTS", "old-ts")];
    merge_rotated_ts_value_into_specs(&mut specs, "new-ts");
    assert_eq!(specs.len(), 2);
    assert_eq!(specs[1].value, "new-ts");

    let mut specs = vec![mk("__Secure-1PSID", "fake-psid")];
    merge_rotated_ts_value_into_specs(&mut specs, "inserted-ts");
    assert_eq!(specs.len(), 2);
    assert_eq!(specs[1].name, "__Secure-1PSIDTS");
    assert_eq!(specs[1].value, "inserted-ts");
    assert_eq!(specs[1].domain, ".google.com");

    merge_rotated_ts_value_into_specs(&mut specs, "  ");
    assert_eq!(specs[1].value, "inserted-ts");
  }

  #[test]
  fn gemini_slot_identity_selection_rules() {
    // Bound slot first, default slot 0 is a real candidate.
    assert_eq!(gemini_slot_candidates(Some(2), Some(1)), vec![2, 1, 0, 3]);
    assert_eq!(gemini_slot_candidates(Some(0), None), vec![0, 1, 2, 3]);
    assert_eq!(gemini_slot_candidates(None, None), vec![0, 1, 2, 3]);
    // Identity classification: mismatch is distinct from NeedsAuth.
    assert_eq!(
      classify_gemini_slot_identity(Some("Target@Example.com"), Some("target@example.com")),
      GeminiSlotIdentity::Match
    );
    assert_eq!(
      classify_gemini_slot_identity(Some("target@example.com"), Some("other@example.com")),
      GeminiSlotIdentity::Mismatch
    );
    assert_eq!(
      classify_gemini_slot_identity(Some("target@example.com"), None),
      GeminiSlotIdentity::Unconfirmed
    );
    assert_eq!(
      classify_gemini_slot_identity(None, Some("first@example.com")),
      GeminiSlotIdentity::Match
    );
    assert!(is_gemini_identity_mismatch_msg("身份不一致：其他账号"));
    assert!(!is_gemini_identity_mismatch_msg("Gemini 登录态已失效"));
    // /u/0 round-trips as Some(0), distinct from unknown.
    assert_eq!(
      extract_auth_user_from_url("https://gemini.google.com/u/0/app"),
      Some(0)
    );
    assert_eq!(
      extract_auth_user_from_url("https://gemini.google.com/u/2/app"),
      Some(2)
    );
    assert_eq!(extract_auth_user_from_url("https://gemini.google.com/app"), None);
    assert_eq!(gemini_entry_url(Some(0)), "https://gemini.google.com/app");
    assert_eq!(gemini_entry_url(Some(2)), "https://gemini.google.com/u/2/app");
    assert_eq!(gemini_entry_url(None), "https://gemini.google.com/app");
  }

  fn seed_cached_gemini_session(account_uuid: &str, cookie_header: &str, email: Option<&str>) {
    seed_cached_gemini_session_bound(
      account_uuid,
      cookie_header,
      email,
      Some("target@example.com"),
      Some(2),
    );
  }

  fn seed_cached_gemini_session_bound(
    account_uuid: &str,
    cookie_header: &str,
    email: Option<&str>,
    bound_email: Option<&str>,
    bound_auth_user: Option<u32>,
  ) {
    let info = GeminiSessionInfo {
      snlm0e: "token".to_string(),
      bl: GEMINI_DEFAULT_BL.to_string(),
      fsid: String::new(),
      email: email.map(str::to_string),
      display_name: None,
      avatar_url: None,
      cookie_header: cookie_header.to_string(),
      auth_user: None,
      ts_source: "webview",
    };
    sessions_map().lock().unwrap().insert(
      account_uuid.to_string(),
      CachedGeminiSession {
        cookie_fingerprint: cookie_fingerprint(cookie_header),
        proxy_key: String::new(),
        auth_user: None,
        bound_email: normalize_identity_email(bound_email),
        bound_auth_user,
        info,
        rotated_1psidts: None,
        last_rotate_ms: now_ms_u64(),
        fetched_at: Instant::now(),
      },
    );
  }

  fn fake_session(email: Option<&str>) -> GeminiSessionInfo {
    GeminiSessionInfo {
      snlm0e: "token".to_string(),
      bl: GEMINI_DEFAULT_BL.to_string(),
      fsid: String::new(),
      email: email.map(str::to_string),
      display_name: None,
      avatar_url: None,
      cookie_header: "__Secure-1PSID=fake-psid; __Secure-1PSIDTS=fake-ts".to_string(),
      auth_user: Some(0),
      ts_source: "webview",
    }
  }

  #[test]
  fn cached_identity_mismatch_unconfirmed_and_binding_change_rescan() {
    let cookie = "__Secure-1PSID=fake-psid; __Secure-1PSIDTS=fake-ts";
    let fp = cookie_fingerprint(cookie);
    let decide = |uuid: &str, bound: Option<&str>, slot: Option<u32>| {
      let entry = sessions_map().lock().unwrap().get(uuid).cloned().unwrap();
      cached_session_decision(&entry, &fp, "", None, bound, slot)
    };

    // Mismatch / unconfirmed cached identity: never used, re-scan.
    let mismatch_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session(&mismatch_uuid, cookie, Some("other@example.com"));
    assert_eq!(
      decide(&mismatch_uuid, Some("target@example.com"), Some(2)),
      CachedSessionDecision::Rescan
    );
    let unconfirmed_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session(&unconfirmed_uuid, cookie, None);
    assert_eq!(
      decide(&unconfirmed_uuid, Some("target@example.com"), Some(2)),
      CachedSessionDecision::Rescan
    );
    // Binding changed since caching (e.g. sync merge): re-scan even
    // when the cached identity itself looks fine.
    let rebound_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session_bound(
      &rebound_uuid,
      cookie,
      Some("target@example.com"),
      None,
      None,
    );
    assert_eq!(
      decide(&rebound_uuid, Some("target@example.com"), Some(2)),
      CachedSessionDecision::Rescan
    );
    // Matching identity + binding: cache is usable (anti-串号 kept).
    let match_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session(&match_uuid, cookie, Some("Target@Example.com"));
    assert_eq!(
      decide(&match_uuid, Some("target@example.com"), Some(2)),
      CachedSessionDecision::Use
    );
    for uuid in [&mismatch_uuid, &unconfirmed_uuid, &rebound_uuid, &match_uuid] {
      sessions_map().lock().unwrap().remove(uuid);
    }
    // Identity-less sessions are not cached under a binding.
    assert!(!should_cache_gemini_session(Some("target@example.com"), None));
    assert!(should_cache_gemini_session(Some("target@example.com"), Some("target@example.com")));
    assert!(should_cache_gemini_session(None, None));
  }

  #[tokio::test]
  async fn identity_bound_matching_cached_session_resolves() {
    let dir = std::env::temp_dir().join(format!("gemini_identity_test_{}", Uuid::new_v4().simple()));
    let cookie = "__Secure-1PSID=fake-psid; __Secure-1PSIDTS=fake-ts";
    let match_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session(&match_uuid, cookie, Some("Target@Example.com"));
    match resolve_session_info_with_identity(
      &dir,
      &match_uuid,
      None,
      cookie,
      false,
      Some("target@example.com"),
      Some(2),
    )
    .await
    {
      ProtocolOutcome::Ok(info) => {
        assert_eq!(info.email.as_deref(), Some("Target@Example.com"));
      }
      _ => panic!("matching identity should resolve"),
    }
    sessions_map().lock().unwrap().remove(&match_uuid);
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[tokio::test]
  async fn stale_rotated_ts_falls_back_to_raw_webview_cookie() {
    use std::sync::atomic::AtomicUsize;
    let raw = "__Secure-1PSID=fake-psid; __Secure-1PSIDTS=webview-ts".to_string();
    let effective = "__Secure-1PSID=fake-psid; __Secure-1PSIDTS=stale-rotated-ts".to_string();
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let calls_probe = std::sync::Arc::clone(&calls);
    let (probe, cookie_used, retried) =
      probe_with_stale_ts_fallback(effective.clone(), raw.clone(), move |cookie: String| {
        let calls = std::sync::Arc::clone(&calls_probe);
        async move {
          calls.fetch_add(1, Ordering::Relaxed);
          if cookie.contains("stale-rotated-ts") {
            GeminiSlotProbe {
              needs_auth_slots: 4,
              last_status: 401,
              last_host: "accounts.google.com".to_string(),
              last_slot: Some(3),
              ..Default::default()
            }
          } else {
            GeminiSlotProbe {
              found: Some(("<html>ok</html>".to_string(), Some(0))),
              ..Default::default()
            }
          }
        }
      })
      .await;
    assert!(retried);
    assert_eq!(cookie_used, raw);
    assert!(probe.found.is_some());
    assert_eq!(calls.load(Ordering::Relaxed), 2);

    // No fallback when effective == raw (nothing stale to bypass),
    // and no fallback when the first probe found a session.
    let calls2 = std::sync::Arc::new(AtomicUsize::new(0));
    let calls2_probe = std::sync::Arc::clone(&calls2);
    let (_, _, retried2) =
      probe_with_stale_ts_fallback(raw.clone(), raw.clone(), move |_cookie: String| {
        let calls = std::sync::Arc::clone(&calls2_probe);
        async move {
          calls.fetch_add(1, Ordering::Relaxed);
          GeminiSlotProbe {
            needs_auth_slots: 4,
            ..Default::default()
          }
        }
      })
      .await;
    assert!(!retried2);
    assert_eq!(calls2.load(Ordering::Relaxed), 1);

    // Raw success reconciles the shadow store to the WebView TS;
    // a web-probe success clears it outright.
    let dir = std::env::temp_dir().join(format!("gemini_stale_ts_test_{}", Uuid::new_v4().simple()));
    save_persisted_rotated_1psidts(&dir, &raw, "stale-rotated-ts");
    assert_eq!(
      extract_cookie_value(&effective_cookie_header(&dir, &raw), "__Secure-1PSIDTS").as_deref(),
      Some("stale-rotated-ts")
    );
    reconcile_rotated_cookie_after_raw_success(&dir, &raw);
    assert_eq!(
      extract_cookie_value(&effective_cookie_header(&dir, &raw), "__Secure-1PSIDTS").as_deref(),
      Some("webview-ts")
    );
    on_web_probe_authenticated(&dir, "acc-web-probe-test");
    assert!(!dir.join(GEMINI_ROTATED_COOKIE_FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[tokio::test]
  async fn stream_auth_failure_retries_once_after_refresh() {
    use std::sync::atomic::AtomicUsize;
    // First attempt 401 (no content), refresh ok, retry succeeds.
    let attempts = std::sync::Arc::new(AtomicUsize::new(0));
    let refreshes = std::sync::Arc::new(AtomicUsize::new(0));
    let attempts_a = std::sync::Arc::clone(&attempts);
    let refreshes_r = std::sync::Arc::clone(&refreshes);
    let outcome = run_stream_with_auth_retry(
      fake_session(Some("target@example.com")),
      move |_session: GeminiSessionInfo, is_retry: bool| {
        let attempts = std::sync::Arc::clone(&attempts_a);
        async move {
          attempts.fetch_add(1, Ordering::Relaxed);
          if is_retry {
            GeminiStreamAttempt::Done(ProtocolOutcome::Ok(ProtocolReply {
              text: "hello".to_string(),
              media: Vec::new(),
              thread_url: None,
            }))
          } else {
            GeminiStreamAttempt::AuthFailedNoContent {
              status: 401,
              host: "accounts.google.com".to_string(),
            }
          }
        }
      },
      move || {
        let refreshes = std::sync::Arc::clone(&refreshes_r);
        async move {
          refreshes.fetch_add(1, Ordering::Relaxed);
          ProtocolOutcome::Ok(fake_session(Some("target@example.com")))
        }
      },
    )
    .await;
    match outcome {
      ProtocolOutcome::Ok(reply) => assert_eq!(reply.text, "hello"),
      _ => panic!("retry after refresh should succeed"),
    }
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(refreshes.load(Ordering::Relaxed), 1);

    // Second auth failure is final: NeedsAuth, exactly two attempts.
    let attempts2 = std::sync::Arc::new(AtomicUsize::new(0));
    let attempts2_a = std::sync::Arc::clone(&attempts2);
    let outcome2 = run_stream_with_auth_retry(
      fake_session(Some("target@example.com")),
      move |_session: GeminiSessionInfo, _is_retry: bool| {
        let attempts = std::sync::Arc::clone(&attempts2_a);
        async move {
          attempts.fetch_add(1, Ordering::Relaxed);
          GeminiStreamAttempt::AuthFailedNoContent {
            status: 401,
            host: "gemini.google.com".to_string(),
          }
        }
      },
      || async { ProtocolOutcome::Ok(fake_session(Some("target@example.com"))) },
    )
    .await;
    match outcome2 {
      ProtocolOutcome::NeedsAuth(msg) => assert!(msg.contains("登录态已失效"), "{msg}"),
      _ => panic!("second auth failure must report NeedsAuth"),
    }
    assert_eq!(attempts2.load(Ordering::Relaxed), 2);

    // A final outcome (e.g. auth error after content emitted) never
    // refreshes or retries: no duplicate send.
    let refreshes3 = std::sync::Arc::new(AtomicUsize::new(0));
    let refreshes3_r = std::sync::Arc::clone(&refreshes3);
    let outcome3 = run_stream_with_auth_retry(
      fake_session(Some("target@example.com")),
      |_session: GeminiSessionInfo, _is_retry: bool| async {
        GeminiStreamAttempt::Done(ProtocolOutcome::NeedsAuth(
          "Gemini 返回认证异常（会话已过期），请按说明重新导入 Cookie 登录".to_string(),
        ))
      },
      move || {
        let refreshes = std::sync::Arc::clone(&refreshes3_r);
        async move {
          refreshes.fetch_add(1, Ordering::Relaxed);
          ProtocolOutcome::Ok(fake_session(Some("target@example.com")))
        }
      },
    )
    .await;
    assert!(matches!(outcome3, ProtocolOutcome::NeedsAuth(_)));
    assert_eq!(refreshes3.load(Ordering::Relaxed), 0);
  }

  #[test]
  fn frame_emitted_content_covers_thought_media_and_ids() {
    // P1-4: any of text/thought/media/cid/rid counts as emitted,
    // so an auth_error after any of them must not resend.
    let empty = GeminiParsedFrame::default();
    assert!(!frame_has_emitted_content(&empty, ""));
    assert!(frame_has_emitted_content(&empty, "partial"));
    for frame in [
      GeminiParsedFrame {
        text: Some("hi".to_string()),
        ..Default::default()
      },
      GeminiParsedFrame {
        thought: Some("thinking".to_string()),
        ..Default::default()
      },
      GeminiParsedFrame {
        cid: Some("c_1".to_string()),
        ..Default::default()
      },
      GeminiParsedFrame {
        rid: Some("r_1".to_string()),
        ..Default::default()
      },
      GeminiParsedFrame {
        media: vec![GroupMediaAttachment {
          kind: "image".to_string(),
          url: "https://example.invalid/x.png".to_string(),
          mime_type: None,
          name: None,
          local_path: None,
          text_preview: None,
          size_bytes: None,
          sync_blob_sha256: None,
        }],
        ..Default::default()
      },
    ] {
      assert!(frame_has_emitted_content(&frame, ""));
    }
  }

  #[test]
  fn stale_ts_raw_retry_covers_mixed_slot_outcomes() {
    // Pure conclusive NeedsAuth: raw retry.
    let mut probe = GeminiSlotProbe {
      needs_auth_slots: 2,
      ..Default::default()
    };
    assert!(probe.should_retry_with_raw_cookie());
    // Mixed token-less 200 (diag only) + NeedsAuth: raw retry.
    probe.last_diag = "slot 0: 200 no token".to_string();
    probe.needs_auth_slots = 1;
    assert!(probe.should_retry_with_raw_cookie());
    // 403/429 hard fallback mixed in: no raw retry.
    probe.saw_hard_fallback = true;
    assert!(!probe.should_retry_with_raw_cookie());
    // Identity mismatch: no raw retry.
    probe.saw_hard_fallback = false;
    probe.saw_mismatch = true;
    assert!(!probe.should_retry_with_raw_cookie());
    // No NeedsAuth evidence: no raw retry.
    probe.saw_mismatch = false;
    probe.needs_auth_slots = 0;
    assert!(!probe.should_retry_with_raw_cookie());
  }

}
