use crate::protocol_client::{
  build_fresh_protocol_http_client_http1, build_fresh_protocol_http_client_http1_no_redirect,
  build_protocol_http_client, build_protocol_http_client_no_redirect, extract_markdown_media,
  format_reqwest_error, DirectUploadAttachment, ProtocolOutcome, ProtocolReply,
  SubmissionCheckpoint,
};
use crate::storage::{GeminiReceipt, GroupMediaAttachment};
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
/// Persisted rotated-TS shadow lifetime. Older than this the shadow
/// is dropped instead of overriding the profile cookie forever.
const GEMINI_SHADOW_TTL_MS: u64 = 24 * 3600 * 1000;
/// Single source for the Chrome major version replayed by Gemini
/// protocol requests: UA and sec-ch-ua are both built from it.
pub const GEMINI_CHROME_MAJOR: u32 = 136;
/// Marker prefix for a 403 risk/interstitial block. Callers use it
/// to fall back to web mode (pending confirmation) instead of
/// judging logout; 429/network fallbacks must not carry it.
pub const GEMINI_BLOCKED_PREFIX: &str = "Gemini 请求被 Google 安全验证拦截（HTTP 403）";

pub fn is_gemini_blocked_msg(msg: &str) -> bool {
  msg.starts_with(GEMINI_BLOCKED_PREFIX)
}

/// Google auth cookies Gemini protocol replay needs. OSID /
/// __Secure-OSID are part of the set: exports taken on
/// gemini.google.com carry them and dropping them can make the
/// replay look like a different (partial) session to Google.
pub const GEMINI_AUTH_COOKIE_NAMES: &[&str] = &[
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
  "OSID",
  "__Secure-OSID",
  "__Host-GAPS",
  "__Host-1PLSID",
  "__Host-3PLSID",
  "CONSENT",
  "SOCS",
];

pub fn is_gemini_auth_cookie_name(name: &str) -> bool {
  GEMINI_AUTH_COOKIE_NAMES.contains(&name.trim())
}

static GEMINI_REQ_COUNTER: AtomicU64 = AtomicU64::new(100_000);
static GEMINI_SESSIONS: OnceLock<Mutex<HashMap<String, CachedGeminiSession>>> = OnceLock::new();
static GEMINI_KEEPALIVE_BACKOFF: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
/// Last RotateCookies attempt per account (ms), for the unified
/// 480s rotation throttle across resolve / keepalive / refresh.
static GEMINI_LAST_ROTATE_ATTEMPT: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
/// Set-Cookie rotations captured from rotate / /app / stream
/// responses, drained by the session manager into the profile.
/// Merged newest-wins per (name, domain, path).
struct PendingGeminiSetCookies {
  psid_hash: Option<String>,
  generation: u64,
  specs: Vec<crate::platform::ImportedCookieSpec>,
}
static GEMINI_PENDING_SET_COOKIES: OnceLock<
  Mutex<HashMap<String, PendingGeminiSetCookies>>,
> = OnceLock::new();
static GEMINI_COOKIE_GENERATION: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
static GEMINI_ROTATE_INFLIGHT: OnceLock<Mutex<std::collections::HashSet<String>>> =
  OnceLock::new();
/// Route-level HTTP/1.1 downgrade memory: proxy key ("" = direct)
/// -> downgraded-until ms. Set only when an h2 transport failure
/// was followed by a successful HTTP/1.1 retry on the same route,
/// so every Gemini leg (rotate / /app probe / upload / stream)
/// then goes straight over HTTP/1.1 instead of each re-proving
/// the reset. TTL-bounded so a route change re-tests h2.
static GEMINI_HTTP1_DOWNGRADE_UNTIL: OnceLock<Mutex<HashMap<String, u64>>> =
  OnceLock::new();
const GEMINI_HTTP1_DOWNGRADE_TTL_MS: u64 = 30 * 60 * 1000;
/// One backoff before a single HTTP/1.1 transport retry, so a
/// just-reset connection is not immediately re-hit.
const GEMINI_TRANSPORT_RETRY_BACKOFF: Duration = Duration::from_millis(1000);

fn gemini_route_key(proxy_url: Option<&url::Url>) -> String {
  proxy_url.map(|u| u.as_str().to_string()).unwrap_or_default()
}

fn gemini_downgrade_active(until_ms: u64, now_ms: u64) -> bool {
  now_ms < until_ms
}

fn gemini_http1_downgraded(proxy_url: Option<&url::Url>) -> bool {
  let key = gemini_route_key(proxy_url);
  GEMINI_HTTP1_DOWNGRADE_UNTIL
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
    .ok()
    .and_then(|g| g.get(&key).copied())
    .is_some_and(|until| gemini_downgrade_active(until, now_ms_u64()))
}

fn mark_gemini_http1_downgraded(proxy_url: Option<&url::Url>) {
  let key = gemini_route_key(proxy_url);
  if let Ok(mut g) = GEMINI_HTTP1_DOWNGRADE_UNTIL
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
  {
    g.insert(
      key,
      now_ms_u64().saturating_add(GEMINI_HTTP1_DOWNGRADE_TTL_MS),
    );
  }
}

/// Gemini protocol client honoring the route downgrade memory:
/// fresh true-HTTP/1.1 client while downgraded, otherwise the
/// usual (cached) h2-capable client. Same proxy/DNS/timeouts
/// either way; only ALPN differs.
fn build_gemini_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
  no_redirect: bool,
) -> Result<reqwest::Client, String> {
  if gemini_http1_downgraded(proxy_url) {
    if no_redirect {
      build_fresh_protocol_http_client_http1_no_redirect(proxy_url, timeout_secs)
    } else {
      build_fresh_protocol_http_client_http1(proxy_url, timeout_secs)
    }
  } else if no_redirect {
    build_protocol_http_client_no_redirect(proxy_url, timeout_secs)
  } else {
    build_protocol_http_client(proxy_url, timeout_secs)
  }
}

fn gemini_cookie_generation(account_uuid: &str) -> u64 {
  GEMINI_COOKIE_GENERATION
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
    .ok()
    .and_then(|g| g.get(account_uuid).copied())
    .unwrap_or(0)
}

/// Drop queued Set-Cookie rotations and bump the generation.
/// Called on import / sync replace / state clear so a rotation
/// captured from the old login can never overwrite a new import.
pub fn clear_gemini_pending_set_cookies(account_uuid: &str) {
  if account_uuid.trim().is_empty() {
    return;
  }
  if let Ok(mut g) = GEMINI_COOKIE_GENERATION
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
  {
    *g.entry(account_uuid.to_string()).or_insert(0) += 1;
  }
  if let Ok(mut g) = pending_set_cookies_map().lock() {
    g.remove(account_uuid);
  }
}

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
/// RotateCookies rejection wording: 403 is a block, never a logout
/// verdict; only the /app probe may conclude expiry.
pub fn gemini_rotate_rejected_message(status: u16) -> String {
  if status == 403 {
    "Gemini RotateCookies 被拦截（HTTP 403），未判定登录过期".to_string()
  } else {
    "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录".to_string()
  }
}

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

/// Only a sign-in path on accounts.google.com proves logout.
/// /CheckCookie, /CookieMismatch and unknown accounts paths are
/// cookie-check interstitials: keep the cookie, pending check.
pub fn is_google_signin_path(path: &str) -> bool {
  let p = path.trim();
  p == "/ServiceLogin"
    || p.starts_with("/ServiceLogin/")
    || p == "/signin"
    || p.starts_with("/signin/")
    || p == "/v3/signin"
    || p.starts_with("/v3/signin/")
    || p.starts_with("/v3/signin?")
}

pub fn classify_gemini_app_response(
  status: u16,
  final_host: &str,
  final_path: &str,
) -> GeminiAppResponseClass {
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
  } else if status == 401
    || (is_accounts_google_host(final_host) && is_google_signin_path(final_path))
  {
    GeminiAppResponseClass::NeedsAuth
  } else if !(200..300).contains(&status) || is_accounts_google_host(final_host) {
    // Non-2xx, or an accounts.google.com landing that is not a
    // sign-in page (/CheckCookie etc.): retain cookie as pending.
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

pub fn classify_gemini_stream_response(
  status: u16,
  final_host: &str,
  final_path: &str,
) -> GeminiStreamResponseClass {
  if status == 429 {
    GeminiStreamResponseClass::RateLimited
  } else if status == 403
    || is_exact_google_host(final_host, "consent.google.com")
    || is_exact_google_host(final_host, "sorry.google.com")
  {
    GeminiStreamResponseClass::Blocked
  } else if status == 401
    || (is_accounts_google_host(final_host) && is_google_signin_path(final_path))
  {
    GeminiStreamResponseClass::NeedsAuth
  } else if !(200..300).contains(&status) || is_accounts_google_host(final_host) {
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

/// Cookie names present in a header (names only, never values),
/// restricted to the Gemini auth set, for diagnostics.
pub fn gemini_cookie_names_present(cookie_header: &str) -> Vec<&'static str> {
  GEMINI_AUTH_COOKIE_NAMES
    .iter()
    .copied()
    .filter(|name| extract_cookie_value(cookie_header, name).is_some())
    .collect()
}

/// One-line Gemini diagnostic for auth-events.log. Carries stage /
/// class / status / host / path / slot / retried / TS source /
/// OSID presence / SAPISIDHASH presence / cookie names only —
/// never cookie values, email, or query strings. <=200 chars.
#[allow(clippy::too_many_arguments)]
pub fn gemini_diag_reason(
  stage: &str,
  class: &str,
  status: u16,
  host: &str,
  path: &str,
  slot: Option<u32>,
  retried: bool,
  ts_source: &str,
  cookie_header: &str,
) -> String {
  let clean_path: String = path
    .split(['?', '#'])
    .next()
    .unwrap_or("")
    .chars()
    .filter(|c| !c.is_control() && *c != ' ')
    .take(48)
    .collect();
  let osid = extract_cookie_value(cookie_header, "OSID").is_some()
    || extract_cookie_value(cookie_header, "__Secure-OSID").is_some();
  let sapisid_hash = extract_cookie_value(cookie_header, "SAPISID").is_some();
  let names = gemini_cookie_names_present(cookie_header).join(",");
  let reason = format!(
    "stage={stage} class={class} status={status} host={host} path={clean_path} slot={slot:?} retried={} ts={ts_source} osid={} sapisid_hash={} cookies=[{names}]",
    u8::from(retried),
    u8::from(osid),
    u8::from(sapisid_hash),
  );
  reason.chars().take(200).collect()
}

/// Append a Gemini diagnostic line to auth-events.log (shared
/// writer in platform). profile_dir is <app_data>/profiles/<uuid>;
/// the import identity-check throwaway dir is skipped.
#[allow(clippy::too_many_arguments)]
pub fn log_gemini_diag(
  profile_dir: &Path,
  account_uuid: &str,
  stage: &str,
  class: &str,
  status: u16,
  host: &str,
  path: &str,
  slot: Option<u32>,
  retried: bool,
  ts_source: &str,
  cookie_header: &str,
) {
  if profile_dir.file_name().is_some_and(|n| n == ".identity-check") {
    return;
  }
  let Some(app_data_dir) = profile_dir.parent().and_then(|p| p.parent()) else {
    return;
  };
  let reason = gemini_diag_reason(
    stage, class, status, host, path, slot, retried, ts_source, cookie_header,
  );
  crate::platform::append_auth_event_log(
    app_data_dir,
    "gemini",
    account_uuid,
    "gemini_diag",
    &reason,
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

pub fn gemini_shadow_is_fresh(updated_at_ms: u64, now_ms: u64) -> bool {
  updated_at_ms > 0 && now_ms.saturating_sub(updated_at_ms) < GEMINI_SHADOW_TTL_MS
}

fn load_persisted_rotated_1psidts(profile_dir: &Path, cookie_header: &str) -> Option<String> {
  let expected_hash = psid_hash(cookie_header)?;
  let raw = std::fs::read_to_string(profile_dir.join(GEMINI_ROTATED_COOKIE_FILE)).ok()?;
  let parsed: PersistedGeminiRotatedCookie = serde_json::from_str(&raw).ok()?;
  if parsed.psid_hash != expected_hash || parsed.secure_1psidts.trim().is_empty() {
    return None;
  }
  if !gemini_shadow_is_fresh(parsed.updated_at_ms, now_ms_u64()) {
    // Expired shadow: clear it so the profile cookie is
    // authoritative again instead of being overridden forever.
    eprintln!("[gemini] rotated TS shadow expired (>{}h); cleared", GEMINI_SHADOW_TTL_MS / 3_600_000);
    clear_rotated_cookie_file(profile_dir);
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
  // Newest value wins over every same-name scope copy: keep one
  // spec (the .google.com one when present) with the new value and
  // drop the rest, so no stale TS copy can be read back first.
  let ts_positions: Vec<usize> = specs
    .iter()
    .enumerate()
    .filter(|(_, c)| c.name == "__Secure-1PSIDTS")
    .map(|(i, _)| i)
    .collect();
  if !ts_positions.is_empty() {
    let keep = ts_positions
      .iter()
      .copied()
      .max_by_key(|&i| (gemini_domain_rank(&specs[i].domain), i))
      .unwrap();
    specs[keep].value = clean.to_string();
    specs[keep].domain = ".google.com".to_string();
    let mut idx = 0usize;
    specs.retain(|c| {
      let cur = idx;
      idx += 1;
      c.name != "__Secure-1PSIDTS" || cur == keep
    });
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
  clear_gemini_pending_set_cookies(account_uuid);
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
  clear_gemini_pending_set_cookies(account_uuid);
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

/// Last occurrence wins: headers assembled from multiple scopes /
/// sources append newer copies later, and a stale first copy must
/// never shadow the newest value.
pub fn extract_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
  let mut found: Option<String> = None;
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    if let Some((k, v)) = trimmed.split_once('=') {
      if k.trim() == name {
        let val = v.trim().trim_matches('"').trim();
        if !val.is_empty() {
          found = Some(val.to_string());
        }
      }
    }
  }
  found
}

/// Domain-scope priority for same-name Gemini auth cookies:
/// .google.com > google.com (host) > other google subdomains.
pub fn gemini_domain_rank(domain: &str) -> u8 {
  let d = domain.trim().to_ascii_lowercase();
  if d == ".google.com" {
    3
  } else if d == "google.com" {
    2
  } else if d.trim_start_matches('.').ends_with(".google.com") {
    1
  } else {
    0
  }
}

/// Normalize an imported Gemini cookie list so each auth name
/// survives exactly once. A newer import as a whole replaces old
/// profile copies (callers clear all google scopes before
/// writing); within the list the later copy is newer and wins
/// regardless of domain rank. __Host-* and host-scoped OSID/LSID
/// are kept per domain. Dropped copies log name+domain only.
pub fn normalize_gemini_cookie_specs(
  specs: Vec<crate::platform::ImportedCookieSpec>,
) -> Vec<crate::platform::ImportedCookieSpec> {
  normalize_gemini_specs_inner(specs, false)
}

/// Export/read normalization: profile enumeration order is scope
/// order, not recency, so an old accounts/gemini-scope copy listed
/// last must not win. Domain rank decides (.google.com >
/// google.com > subdomain), later copy wins at equal rank.
/// Auth domains unify to .google.com except __Host-* and
/// host-scoped OSID/LSID, whose winner domain is kept as read.
/// OSID/LSID also collapse to the single rank winner here: a
/// header/sync snapshot can carry only one value per name, and
/// Android visibility across google hosts otherwise rebuilds
/// the same cookie under three fabricated scopes. (Import
/// normalization keeps OSID/LSID per domain; the read path then
/// picks this same deterministic winner.)
pub fn normalize_gemini_export_specs(
  specs: Vec<crate::platform::ImportedCookieSpec>,
) -> Vec<crate::platform::ImportedCookieSpec> {
  // Rank on the original exported domain first, then unify the
  // winner's domain; unifying first would erase the rank signal.
  let mut out = normalize_gemini_specs_inner(specs, true);
  for c in &mut out {
    if is_gemini_auth_cookie_name(&c.name)
      && !c.name.starts_with("__Host-")
      && !is_host_scoped_gemini_cookie(&c.name)
    {
      c.domain = ".google.com".to_string();
    }
  }
  out
}

/// Build a Cookie header from profile specs. Gemini specs are
/// export-normalized first (domain-rank winner per auth name,
/// OSID/LSID included), so a stale scope copy enumerated after
/// the .google.com copy can never win by position. Every read
/// path (protocol send, keepalive, status verification) funnels
/// through here via read_multi_host_cookie_header /
/// read_protocol_cookie_header_for_key.
pub fn cookie_header_from_specs(
  specs: Vec<crate::platform::ImportedCookieSpec>,
  gemini: bool,
) -> String {
  let specs = if gemini {
    normalize_gemini_export_specs(specs)
  } else {
    specs
  };
  specs
    .into_iter()
    .filter(|c| !c.name.trim().is_empty() && (!gemini || !c.value.is_empty()))
    .map(|c| format!("{}={}", c.name.trim(), c.value))
    .collect::<Vec<_>>()
    .join("; ")
}

/// Expand captured Set-Cookie rotations for profile write-back:
/// normalize (rank winner, auth unified to .google.com except
/// __Host-*/OSID/LSID) and expire same-name copies in every
/// other google scope and common path, OSID/LSID included, so
/// no stale scope copy survives to be read back later. A
/// deletion never targets the live winner's exact
/// (name, domain, path).
pub fn expand_gemini_rotation_writeback(
  specs: Vec<crate::platform::ImportedCookieSpec>,
) -> Vec<crate::platform::ImportedCookieSpec> {
  let specs = normalize_gemini_export_specs(specs);
  let mut expanded = specs.clone();
  for spec in &specs {
    if spec.name.starts_with("__Host-")
      || !is_gemini_auth_cookie_name(&spec.name)
      || spec.value.trim().is_empty()
      || spec.max_age_secs.is_some_and(|n| n <= 0)
    {
      continue;
    }
    let mut paths: Vec<&str> = vec!["/", "/app", "/accounts"];
    if !paths.contains(&spec.path.as_str()) {
      paths.push(spec.path.as_str());
    }
    for domain in [
      ".google.com",
      "google.com",
      ".gemini.google.com",
      "gemini.google.com",
      ".accounts.google.com",
      "accounts.google.com",
      ".www.google.com",
      "www.google.com",
    ] {
      for path in &paths {
        if domain.eq_ignore_ascii_case(&spec.domain) && *path == spec.path {
          continue;
        }
        let mut deletion = spec.clone();
        deletion.value = String::new();
        deletion.domain = domain.to_string();
        deletion.path = path.to_string();
        deletion.max_age_secs = Some(0);
        expanded.push(deletion);
      }
    }
  }
  expanded
}

fn normalize_gemini_specs_inner(
  specs: Vec<crate::platform::ImportedCookieSpec>,
  domain_rank_decides: bool,
) -> Vec<crate::platform::ImportedCookieSpec> {
  let mut out: Vec<crate::platform::ImportedCookieSpec> = Vec::new();
  for spec in specs {
    let name = spec.name.trim().to_string();
    if name.is_empty() {
      continue;
    }
    let mut spec = spec;
    spec.name = name;
    let is_auth = is_gemini_auth_cookie_name(&spec.name);
    let per_domain = spec.name.starts_with("__Host-")
      || (is_host_scoped_gemini_cookie(&spec.name) && !domain_rank_decides);
    let existing = out.iter().position(|c: &crate::platform::ImportedCookieSpec| {
      if is_auth && !per_domain {
        c.name == spec.name
      } else {
        c.name == spec.name
          && c.domain.eq_ignore_ascii_case(&spec.domain)
          && c.path == spec.path
      }
    });
    match existing {
      None => out.push(spec),
      Some(pos) => {
        let keep_new = if domain_rank_decides && is_auth && !per_domain {
          gemini_domain_rank(&spec.domain) >= gemini_domain_rank(&out[pos].domain)
        } else {
          true
        };
        if keep_new {
          eprintln!(
            "[gemini] cookie dedupe drop name={} domain={} (kept domain={})",
            out[pos].name, out[pos].domain, spec.domain
          );
          out[pos] = spec;
        } else {
          eprintln!(
            "[gemini] cookie dedupe drop name={} domain={} (kept domain={})",
            spec.name, spec.domain, out[pos].domain
          );
        }
      }
    }
  }
  out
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
  let has_osid = has("OSID") || has("__Secure-OSID");
  if !has("SAPISID") || !has("__Secure-1PSIDTS") || !has_osid {
    eprintln!(
      "[gemini] pasted cookie missing key cookies: SAPISID={} __Secure-1PSIDTS={} OSID={} (export may be incomplete; export the full JSON on the gemini.google.com page; verification may hit risk control)",
      has("SAPISID"),
      has("__Secure-1PSIDTS"),
      has_osid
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
  // Newest copy wins: a later same-name segment replaces the
  // earlier value in place instead of being dropped as a dup.
  let mut order: Vec<String> = Vec::new();
  let mut values: HashMap<String, String> = HashMap::new();
  for seg in raw_cookie.split(';') {
    let t = seg.trim();
    let Some((k, v)) = t.split_once('=') else {
      continue;
    };
    let name = k.trim();
    if !GEMINI_AUTH_COOKIE_NAMES.contains(&name) || v.trim().is_empty() {
      continue;
    }
    if !values.contains_key(name) {
      order.push(name.to_string());
    }
    values.insert(name.to_string(), v.trim().to_string());
  }
  if order.is_empty() {
    raw_cookie.trim().to_string()
  } else {
    order
      .iter()
      .map(|name| format!("{name}={}", values[name]))
      .collect::<Vec<_>>()
      .join("; ")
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

/// Desktop Chrome UA replayed by Gemini protocol requests. The
/// platform segment always matches sec-ch-ua-platform; Android /
/// iOS replay a Linux desktop UA instead of a macOS one so UA and
/// client hints stay self-consistent.
pub fn gemini_user_agent() -> String {
  #[cfg(target_os = "windows")]
  let platform = "Windows NT 10.0; Win64; x64";
  #[cfg(target_os = "macos")]
  let platform = "Macintosh; Intel Mac OS X 10_15_7";
  #[cfg(not(any(target_os = "windows", target_os = "macos")))]
  let platform = "X11; Linux x86_64";
  format!(
    "Mozilla/5.0 ({platform}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{GEMINI_CHROME_MAJOR}.0.0.0 Safari/537.36"
  )
}

pub fn gemini_sec_ch_ua() -> String {
  format!(
    "\"Chromium\";v=\"{GEMINI_CHROME_MAJOR}\", \"Google Chrome\";v=\"{GEMINI_CHROME_MAJOR}\", \"Not.A/Brand\";v=\"99\""
  )
}

fn gemini_sec_ch_ua_platform() -> &'static str {
  #[cfg(target_os = "windows")]
  {
    "\"Windows\""
  }
  #[cfg(target_os = "macos")]
  {
    "\"macOS\""
  }
  #[cfg(not(any(target_os = "windows", target_os = "macos")))]
  {
    "\"Linux\""
  }
}

/// SAPISIDHASH Authorization value:
/// `SAPISIDHASH {ts}_{sha1("{ts} {SAPISID} {origin}")}`.
pub fn sapisid_hash_authorization(sapisid: &str, origin: &str, ts_secs: u64) -> String {
  let digest = sha1::Sha1::digest(format!("{ts_secs} {sapisid} {origin}").as_bytes());
  format!("SAPISIDHASH {ts_secs}_{digest:x}")
}

/// Shared browser-like headers for every Gemini protocol request
/// (rotate / /app / StreamGenerate / upload), so no single leg
/// replays a thinner fingerprint than the others.
fn browser_headers(cookie_header: &str, referer: &str, accept: &'static str) -> HeaderMap {
  let mut h = HeaderMap::new();
  if let Ok(v) = HeaderValue::from_str(&gemini_user_agent()) {
    h.insert(USER_AGENT, v);
  }
  if let Ok(v) = HeaderValue::from_str(&gemini_sec_ch_ua()) {
    h.insert("sec-ch-ua", v);
  }
  h.insert("sec-ch-ua-mobile", HeaderValue::from_static("?0"));
  h.insert(
    "sec-ch-ua-platform",
    HeaderValue::from_static(gemini_sec_ch_ua_platform()),
  );
  h.insert(ACCEPT, HeaderValue::from_static(accept));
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

fn base_headers(cookie_header: &str, referer: &str) -> HeaderMap {
  let mut h = browser_headers(
    cookie_header,
    referer,
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  );
  h.insert("sec-fetch-dest", HeaderValue::from_static("document"));
  h.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
  h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
  h.insert("sec-fetch-user", HeaderValue::from_static("?1"));
  h.insert("upgrade-insecure-requests", HeaderValue::from_static("1"));
  h
}

/// StreamGenerate headers: full browser set + SAPISIDHASH when a
/// SAPISID cookie is present (omitted entirely when missing).
fn stream_headers(session: &GeminiSessionInfo) -> HeaderMap {
  let referer = gemini_app_url(session.auth_user);
  let mut h = browser_headers(&session.cookie_header, &referer, "*/*");
  h.insert(
    CONTENT_TYPE,
    HeaderValue::from_static("application/x-www-form-urlencoded;charset=UTF-8"),
  );
  h.insert(
    ORIGIN,
    HeaderValue::from_static("https://gemini.google.com"),
  );
  h.insert(
    HeaderName::from_static("x-same-domain"),
    HeaderValue::from_static("1"),
  );
  h.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
  h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
  h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
  if let Some(sapisid) = extract_cookie_value(&session.cookie_header, "SAPISID") {
    let auth = sapisid_hash_authorization(
      &sapisid,
      "https://gemini.google.com",
      now_secs_u64(),
    );
    if let Ok(v) = HeaderValue::from_str(&auth) {
      h.insert(reqwest::header::AUTHORIZATION, v);
    }
  }
  h
}

/// Parse an HTTP-date (RFC 1123) to unix seconds. Small local
/// parser; no chrono dependency for one header.
fn parse_http_date_secs(raw: &str) -> Option<i64> {
  let months = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
  ];
  let parts: Vec<&str> = raw.split_whitespace().collect();
  // Wed, 21 Oct 2015 07:28:00 GMT
  if parts.len() < 5 {
    return None;
  }
  let day: i64 = parts[1].parse().ok()?;
  let month = months.iter().position(|m| *m == parts[2])? as i64 + 1;
  let year: i64 = parts[3].parse().ok()?;
  let mut hms = parts[4].split(':');
  let hh: i64 = hms.next()?.parse().ok()?;
  let mm: i64 = hms.next()?.parse().ok()?;
  let ss: i64 = hms.next()?.parse().ok()?;
  // days_from_civil (Howard Hinnant)
  let y = if month <= 2 { year - 1 } else { year };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let mp = (month + 9) % 12;
  let doy = (153 * mp + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146_097 + doe - 719_468;
  Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Parse Set-Cookie response headers into specs. Only Gemini auth
/// names on google domains are kept. Missing Domain means
/// host-only on `default_host`; Max-Age<=0 / past Expires / empty
/// value are deletion directives. __Secure-*/__Host-* without
/// Secure, and __Host-* with a Domain attribute or Path != /,
/// are rejected as invalid.
pub fn parse_set_cookies(
  headers: &HeaderMap,
  default_host: &str,
) -> Vec<crate::platform::ImportedCookieSpec> {
  let mut out: Vec<crate::platform::ImportedCookieSpec> = Vec::new();
  for val in headers.get_all(SET_COOKIE) {
    let Ok(raw) = val.to_str() else { continue };
    let mut parts = raw.split(';');
    let Some(first) = parts.next() else { continue };
    let Some((k, v)) = first.trim().split_once('=') else {
      continue;
    };
    let name = k.trim().to_string();
    if !is_gemini_auth_cookie_name(&name) {
      continue;
    }
    let mut spec = crate::platform::ImportedCookieSpec {
      name,
      value: v.trim().to_string(),
      domain: default_host.trim().to_ascii_lowercase(),
      path: "/".to_string(),
      secure: false,
      http_only: false,
      same_site: None,
      max_age_secs: None,
    };
    let mut saw_domain_attr = false;
    let mut expires_secs: Option<i64> = None;
    for attr in parts {
      let attr = attr.trim();
      let (ak, av) = match attr.split_once('=') {
        Some((ak, av)) => (ak.trim().to_ascii_lowercase(), av.trim().to_string()),
        None => (attr.to_ascii_lowercase(), String::new()),
      };
      match ak.as_str() {
        "domain" if !av.is_empty() => {
          saw_domain_attr = true;
          spec.domain = av.to_ascii_lowercase();
        }
        "path" if !av.is_empty() => spec.path = av,
        "max-age" => spec.max_age_secs = av.parse::<i64>().ok(),
        "expires" => expires_secs = parse_http_date_secs(&av),
        "secure" => spec.secure = true,
        "httponly" => spec.http_only = true,
        "samesite" => {
          spec.same_site = Some(av.to_ascii_lowercase());
        }
        _ => {}
      }
    }
    let domain_bare = spec.domain.trim_start_matches('.');
    if domain_bare != "google.com" && !domain_bare.ends_with(".google.com") {
      continue;
    }
    if (spec.name.starts_with("__Secure-") || spec.name.starts_with("__Host-"))
      && !spec.secure
    {
      continue;
    }
    if spec.name.starts_with("__Host-") && (saw_domain_attr || spec.path != "/") {
      continue;
    }
    if spec.max_age_secs.is_none() {
      if let Some(exp) = expires_secs {
        spec.max_age_secs = Some(exp - now_secs_u64() as i64);
      }
    }
    if spec.value.trim().is_empty() {
      spec.max_age_secs = Some(0);
    }
    // Newest wins per (name, domain, path) within one response.
    if let Some(pos) = out.iter().position(|c: &crate::platform::ImportedCookieSpec| {
      c.name == spec.name
        && c.domain.eq_ignore_ascii_case(&spec.domain)
        && c.path == spec.path
    }) {
      out[pos] = spec;
    } else {
      out.push(spec);
    }
  }
  out
}

fn pending_set_cookies_map(
) -> &'static Mutex<HashMap<String, PendingGeminiSetCookies>> {
  GEMINI_PENDING_SET_COOKIES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Queue captured Set-Cookie rotations for profile write-back by
/// the session manager (protocol layer has no profile store).
/// Tagged with the request cookie's PSID fingerprint and the
/// current generation: drain drops entries from a replaced login.
/// Newest wins per (name, domain, path).
pub fn queue_gemini_set_cookies(
  account_uuid: &str,
  request_cookie_header: &str,
  specs: Vec<crate::platform::ImportedCookieSpec>,
) {
  if specs.is_empty() || account_uuid.trim().is_empty() {
    return;
  }
  let psid = psid_hash(request_cookie_header);
  let generation = gemini_cookie_generation(account_uuid);
  if let Ok(mut guard) = pending_set_cookies_map().lock() {
    let entry = guard
      .entry(account_uuid.to_string())
      .or_insert_with(|| PendingGeminiSetCookies {
        psid_hash: psid.clone(),
        generation,
        specs: Vec::new(),
      });
    if entry.psid_hash != psid || entry.generation != generation {
      // A newer login's rotation replaces the stale queue whole.
      entry.psid_hash = psid;
      entry.generation = generation;
      entry.specs.clear();
    }
    for spec in specs {
      if let Some(pos) = entry.specs.iter().position(|c| {
        c.name == spec.name
          && c.domain.eq_ignore_ascii_case(&spec.domain)
          && c.path == spec.path
      }) {
        entry.specs[pos] = spec;
      } else {
        entry.specs.push(spec);
      }
    }
  }
}

/// Drain queued rotations, validating PSID fingerprint and
/// generation against the account's current cookie. A mismatch
/// (new import replaced the login) discards the queue.
pub fn drain_gemini_set_cookies_for(
  account_uuid: &str,
  current_cookie_header: &str,
) -> Vec<crate::platform::ImportedCookieSpec> {
  let Some(pending) = pending_set_cookies_map()
    .lock()
    .ok()
    .and_then(|mut g| g.remove(account_uuid))
  else {
    return Vec::new();
  };
  let current_psid = psid_hash(current_cookie_header);
  if pending.generation != gemini_cookie_generation(account_uuid)
    || (pending.psid_hash.is_some()
      && current_psid.is_some()
      && pending.psid_hash != current_psid)
  {
    eprintln!(
      "[gemini] dropping {} queued set-cookies from replaced login",
      pending.specs.len()
    );
    return Vec::new();
  }
  pending.specs
}

/// Merge captured Set-Cookie rotations into import specs (newest
/// wins; deletions remove the name). Used by the import identity
/// pre-check so /app rotations travel with the specs being
/// written instead of being lost with the throwaway check dir.
pub fn merge_set_cookies_into_specs(
  specs: &mut Vec<crate::platform::ImportedCookieSpec>,
  set_cookies: Vec<crate::platform::ImportedCookieSpec>,
) {
  for sc in set_cookies {
    if sc.max_age_secs.is_some_and(|n| n <= 0) || sc.value.trim().is_empty() {
      specs.retain(|c| c.name != sc.name);
      continue;
    }
    if let Some(pos) = specs.iter().position(|c| c.name == sc.name) {
      specs[pos].value = sc.value;
      if !sc.name.starts_with("__Host-") && !is_host_scoped_gemini_cookie(&sc.name) {
        specs[pos].domain = ".google.com".to_string();
      }
    } else {
      specs.push(sc);
    }
  }
  *specs = normalize_gemini_cookie_specs(std::mem::take(specs));
}

/// OSID / LSID are host-scoped in practice (accounts.google.com):
/// never blindly widen them to .google.com or collapse copies
/// across domains.
pub fn is_host_scoped_gemini_cookie(name: &str) -> bool {
  matches!(name.trim(), "OSID" | "__Secure-OSID" | "LSID")
}

/// Unified rotation gate: a 403/429 pause always blocks; within
/// 480s of the last attempt only an auth-failure retry may rotate.
pub fn gemini_should_rotate(
  last_attempt_ms: Option<u64>,
  pause_until_ms: Option<u64>,
  now_ms: u64,
  auth_retry: bool,
) -> bool {
  if pause_until_ms.is_some_and(|until| until == u64::MAX || now_ms < until) {
    return false;
  }
  match last_attempt_ms {
    None => true,
    Some(last) => {
      let elapsed = now_ms.saturating_sub(last);
      if auth_retry {
        // Auth retry bypasses the 480s window but keeps a 30s
        // floor so a failure loop cannot hammer RotateCookies.
        elapsed >= 30_000
      } else {
        elapsed >= GEMINI_ROTATE_INTERVAL_SECS.saturating_mul(1000)
      }
    }
  }
}

fn last_rotate_attempt_map() -> &'static Mutex<HashMap<String, u64>> {
  GEMINI_LAST_ROTATE_ATTEMPT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn keepalive_pause_until(account_uuid: &str) -> Option<u64> {
  keepalive_backoff_map()
    .lock()
    .ok()
    .and_then(|g| g.get(account_uuid.trim()).copied())
}

/// Rotate through the unified throttle. Returns None when the
/// rotation was skipped (paused or inside the 480s window and not
/// an auth retry). Records the attempt, applies 403/429 backoff,
/// queues Set-Cookie rotations, and logs a diagnostic line.
async fn rotate_throttled(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  auth_retry: bool,
) -> Option<GeminiRotateOutcome> {
  let now_ms = now_ms_u64();
  // Atomic claim: throttle check, attempt stamp, and in-flight
  // mark happen under the locks together so concurrent resolves
  // cannot double-rotate (each rotation can invalidate the
  // other's TS).
  let claimed = {
    let inflight = GEMINI_ROTATE_INFLIGHT
      .get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let mut inflight_guard = match inflight.lock() {
      Ok(g) => g,
      Err(_) => return None,
    };
    if inflight_guard.contains(account_uuid) {
      false
    } else {
      let mut last_guard = match last_rotate_attempt_map().lock() {
        Ok(g) => g,
        Err(_) => return None,
      };
      let last = last_guard.get(account_uuid).copied();
      if gemini_should_rotate(
        last,
        keepalive_pause_until(account_uuid),
        now_ms,
        auth_retry,
      ) {
        last_guard.insert(account_uuid.to_string(), now_ms);
        inflight_guard.insert(account_uuid.to_string());
        true
      } else {
        false
      }
    }
  };
  if !claimed {
    eprintln!(
      "[gemini] rotate skipped (throttle/pause/inflight) auth_retry={auth_retry}"
    );
    return None;
  }
  struct RotateClaim(String);
  impl Drop for RotateClaim {
    fn drop(&mut self) {
      if let Some(m) = GEMINI_ROTATE_INFLIGHT.get() {
        if let Ok(mut g) = m.lock() {
          g.remove(&self.0);
        }
      }
    }
  }
  let _claim = RotateClaim(account_uuid.to_string());
  let (outcome, set_cookies, status) =
    rotate_cookies_detailed_with_set_cookies(proxy_url, cookie_header).await;
  queue_gemini_set_cookies(account_uuid, cookie_header, set_cookies);
  match &outcome {
    GeminiRotateOutcome::AuthFailed(_) | GeminiRotateOutcome::RateLimited => {
      set_keepalive_pause(
        account_uuid,
        now_ms_u64().saturating_add(GEMINI_429_BACKOFF_MS),
      );
    }
    GeminiRotateOutcome::Rotated(_) | GeminiRotateOutcome::Unchanged => {
      // A successful rotation is the one place a pause clears
      // itself; generic resets must not erase a live backoff.
      reset_keepalive_backoff(account_uuid);
    }
    GeminiRotateOutcome::TransientError(_) => {}
  }
  let class = match &outcome {
    GeminiRotateOutcome::Rotated(_) => "rotated",
    GeminiRotateOutcome::Unchanged => "unchanged",
    GeminiRotateOutcome::AuthFailed(_) => "auth_failed",
    GeminiRotateOutcome::RateLimited => "rate_limited",
    GeminiRotateOutcome::TransientError(_) => "transient",
  };
  log_gemini_diag(
    profile_dir,
    account_uuid,
    "rotate",
    class,
    status,
    "accounts.google.com",
    "/RotateCookies",
    None,
    auth_retry,
    "unknown",
    cookie_header,
  );
  Some(outcome)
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
  rotate_cookies_detailed_with_set_cookies(proxy_url, cookie_header)
    .await
    .0
}

/// RotateCookies with full Set-Cookie capture: every auth cookie
/// Google rotates (not just __Secure-1PSIDTS) is parsed so the
/// caller can write it back to the profile.
async fn rotate_cookies_detailed_with_set_cookies(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> (
  GeminiRotateOutcome,
  Vec<crate::platform::ImportedCookieSpec>,
  u16,
) {
  let client = match build_gemini_client(proxy_url, 20, false) {
    Ok(c) => c,
    Err(e) => return (GeminiRotateOutcome::TransientError(e), Vec::new(), 0),
  };
  let mut h = browser_headers(cookie_header, "https://accounts.google.com/", "*/*");
  h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
  h.insert(
    ORIGIN,
    HeaderValue::from_static("https://accounts.google.com"),
  );
  h.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
  h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
  h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
  let send_rotate = |client: reqwest::Client, headers: HeaderMap| async move {
    client
      .post(GEMINI_ROTATE_URL)
      .headers(headers)
      .body("[000,\"-0000000000000000000\"]")
      .send()
      .await
  };
  let resp = match send_rotate(client, h.clone()).await {
    Ok(r) => r,
    Err(first_err) => {
      // Transport failure: one backoff + one true-HTTP/1.1 retry
      // on the same route/DNS, like every other Gemini leg.
      tokio::time::sleep(GEMINI_TRANSPORT_RETRY_BACKOFF).await;
      let fresh = match build_fresh_protocol_http_client_http1(proxy_url, 20) {
        Ok(c) => c,
        Err(build_err) => {
          return (
            GeminiRotateOutcome::TransientError(format!(
              "RotateCookies 连接失败，HTTP/1.1 重试客户端构造失败: {build_err}；首发错误: {}",
              format_reqwest_error(&first_err)
            )),
            Vec::new(),
            0,
          )
        }
      };
      match send_rotate(fresh, h).await {
        Ok(r) => {
          mark_gemini_http1_downgraded(proxy_url);
          r
        }
        Err(err) => {
          return (
            GeminiRotateOutcome::TransientError(format!(
              "RotateCookies 连接失败（已用 HTTP/1.1 自动重试一次）: {}",
              format_reqwest_error(&err)
            )),
            Vec::new(),
            0,
          )
        }
      }
    }
  };
  let status = resp.status().as_u16();
  let set_cookies = parse_set_cookies(resp.headers(), "accounts.google.com");
  if status == 401 || status == 403 {
    eprintln!("[gemini] RotateCookies step rejected: HTTP {status} (auxiliary, downgraded; /app decides)");
    return (
      GeminiRotateOutcome::AuthFailed(gemini_rotate_rejected_message(status)),
      set_cookies,
      status,
    );
  }
  if status == 429 {
    return (GeminiRotateOutcome::RateLimited, set_cookies, status);
  }
  if !(200..300).contains(&status) {
    return (
      GeminiRotateOutcome::TransientError(format!("RotateCookies HTTP {status}")),
      set_cookies,
      status,
    );
  }
  // Newest TS wins if the response carries several copies.
  if let Some(ts) = set_cookies
    .iter()
    .rev()
    .find(|c| c.name == "__Secure-1PSIDTS" && !c.value.trim().is_empty())
    .map(|c| c.value.trim().to_string())
  {
    return (GeminiRotateOutcome::Rotated(ts), set_cookies, status);
  }
  (GeminiRotateOutcome::Unchanged, set_cookies, status)
}

pub async fn keepalive_rotate_once(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  raw_cookie_header: &str,
) -> GeminiRotateOutcome {
  // Keepalive replays the same sanitized auth set as protocol
  // sends (OSID included, newest copy wins).
  let sanitized = sanitize_gemini_cookie_header(raw_cookie_header);
  let raw_cookie_header: &str = &sanitized;
  if !has_gemini_auth_cookie(raw_cookie_header) {
    // No PSID: nothing to rotate. Record no pause (a permanent
    // pause would survive a later cookie import in-process);
    // the next tick re-checks the profile cookie.
    invalidate_account_caches(account_uuid);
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
  let Some(mut outcome) = rotate_throttled(
    profile_dir,
    account_uuid,
    proxy_url,
    &effective_cookie,
    false,
  )
  .await
  else {
    return GeminiRotateOutcome::Unchanged;
  };
  if matches!(outcome, GeminiRotateOutcome::AuthFailed(_))
    && effective_cookie != raw_cookie_header
  {
    // The persisted rotated TS may be stale while the WebView cookie
    // is fine (web re-login/rotation never updates the shadow file).
    // Retry rotation once with the raw cookie before backing off.
    // Auth retry bypasses the 480s window but not a live pause:
    // rotate_throttled just recorded a pause for this 403, so clear
    // only that self-inflicted pause for the raw attempt. A
    // transient raw failure restores the original pause below.
    let original_pause = keepalive_pause_until(account_uuid);
    reset_keepalive_backoff(account_uuid);
    let raw_outcome = rotate_throttled(
      profile_dir,
      account_uuid,
      proxy_url,
      raw_cookie_header,
      true,
    )
    .await;
    if matches!(
      raw_outcome,
      None | Some(GeminiRotateOutcome::TransientError(_))
    ) {
      if let Some(until) = original_pause {
        set_keepalive_pause(account_uuid, until);
      }
    }
    match raw_outcome.unwrap_or(GeminiRotateOutcome::TransientError(
      "rotate skipped".to_string(),
    )) {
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
  /// 429/network/HTTP fallback evidence: a raw-cookie re-scan
  /// must not override a rate-limit/network verdict. A 403 block
  /// is tracked separately: it may be the stale shadow TS, so it
  /// allows one raw re-scan.
  saw_hard_fallback: bool,
  saw_blocked: bool,
  needs_auth_slots: usize,
  /// Transport failure stopped the scan before every candidate
  /// slot was checked. With no bound identity, a single found
  /// identity must not be silently bound: an unscanned slot may
  /// hold a second usable account (anti-串号).
  scan_incomplete: bool,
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
  /// Covers signed-out slots and a 403 block (the shadow TS can
  /// be what Google is rejecting), including mixed shapes with a
  /// token-less 200. A 429/network/HTTP fallback mixed in blocks
  /// the re-scan: that evidence must not be retried away.
  fn should_retry_with_raw_cookie(&self) -> bool {
    self.found.is_none()
      && !self.saw_mismatch
      && !self.saw_hard_fallback
      && (self.needs_auth_slots > 0 || self.saw_blocked)
  }
}

/// Probe /app across candidate slots with one cookie header.
#[allow(clippy::too_many_arguments)]
async fn probe_gemini_slots(
  client: &reqwest::Client,
  profile_dir: &Path,
  account_uuid: &str,
  cookie_header: &str,
  candidates: &[u32],
  bound_email: Option<&str>,
  proxy_url: Option<&url::Url>,
  ts_source: &'static str,
  retried_with_raw: bool,
) -> GeminiSlotProbe {
  let mut probe = GeminiSlotProbe::default();
  // Once a transport failure has proven h2 unusable on this route
  // and the HTTP/1.1 retry answered, remaining slots go straight
  // over HTTP/1.1 instead of re-hitting the h2 reset (and the
  // backoff) once per slot.
  let mut downgraded_client: Option<reqwest::Client> = None;
  'slots: for &cand_slot in candidates {
    let cand = Some(cand_slot);
    let app_url = gemini_app_url(cand);
    let mut downgrade_retried = false;
    'slot: loop {
      let attempt_client = downgraded_client
        .clone()
        .unwrap_or_else(|| client.clone());
      let resp = match attempt_client
        .get(&app_url)
        .headers(base_headers(cookie_header, &app_url))
        .send()
        .await
      {
        Ok(r) => {
          if downgrade_retried {
            mark_gemini_http1_downgraded(proxy_url);
          }
          r
        }
        Err(first_err) => {
          let route = if proxy_url.is_some() {
            "账号代理"
          } else {
            "直连（系统 VPN/TUN）"
          };
          if downgrade_retried {
            // Transport failure is a host/route property, not a
            // slot property: stop instead of repeating doomed
            // attempts against every remaining /u/N slot.
            probe.saw_hard_fallback = true;
            probe.scan_incomplete = true;
            probe.saw_fallback = Some(format!(
              "连接 Gemini 失败（出口：{route}，已用 HTTP/1.1 自动重试一次）: {}",
              format_reqwest_error(&first_err)
            ));
            break 'slots;
          }
          // One backoff + one true-HTTP/1.1 retry of this slot,
          // same DNS/proxy as the first attempt.
          downgrade_retried = true;
          tokio::time::sleep(GEMINI_TRANSPORT_RETRY_BACKOFF).await;
          match build_fresh_protocol_http_client_http1(proxy_url, 25) {
            Ok(fresh) => {
              downgraded_client = Some(fresh);
              continue 'slot;
            }
            Err(build_err) => {
              probe.saw_hard_fallback = true;
              probe.scan_incomplete = true;
              probe.saw_fallback = Some(format!(
                "连接 Gemini 失败（出口：{route}，HTTP/1.1 重试客户端构造失败）: {build_err}；首发错误: {}",
                format_reqwest_error(&first_err)
              ));
              break 'slots;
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
      let final_path = resp.url().path().to_string();
      // Capture any auth-cookie rotation on the final /app response
      // for profile write-back (newest wins in the queue).
      queue_gemini_set_cookies(
        account_uuid,
        cookie_header,
        parse_set_cookies(resp.headers(), &final_host),
      );
      probe.last_status = status;
      probe.last_host = final_host.clone();
      probe.last_slot = cand;
      let app_class = classify_gemini_app_response(status, &final_host, &final_path);
      log_gemini_diag(
        profile_dir,
        account_uuid,
        "app",
        match app_class {
          GeminiAppResponseClass::NeedsAuth => "needs_auth",
          GeminiAppResponseClass::FallbackBlocked => "blocked",
          GeminiAppResponseClass::FallbackRateLimited => "rate_limited",
          GeminiAppResponseClass::FallbackHttp => "fallback_http",
          GeminiAppResponseClass::ProbeBody => "probe_body",
        },
        status,
        &final_host,
        &final_path,
        cand,
        retried_with_raw,
        ts_source,
        cookie_header,
      );
      match app_class {
        GeminiAppResponseClass::NeedsAuth => {
          // One slot 401/accounts redirect is not conclusive: the
          // bound account may live in another /u/N slot. Keep scanning;
          // NeedsAuth only when every slot is conclusively signed out.
          probe.needs_auth_slots += 1;
          continue 'slots;
        }
        GeminiAppResponseClass::FallbackBlocked => {
          probe.saw_blocked = true;
          probe.saw_fallback = Some(format!(
            "{GEMINI_BLOCKED_PREFIX}，访问 /app 时被拦截（{final_host}），Cookie 已导入保留，请稍后重试校验，仍无法登录再重新导入 Cookie"
          ));
          continue 'slots;
        }
        GeminiAppResponseClass::FallbackRateLimited => {
          probe.saw_hard_fallback = true;
          probe.saw_fallback = Some(
            "Gemini 当前触发频控 (HTTP 429)，已熔断请求，请稍后再试或检查固定代理 IP".to_string(),
          );
          continue 'slots;
        }
        GeminiAppResponseClass::FallbackHttp => {
          probe.saw_hard_fallback = true;
          probe.saw_fallback = Some(format!("访问 Gemini 页面失败 (HTTP {status})"));
          continue 'slots;
        }
        GeminiAppResponseClass::ProbeBody => {}
      }
      let html = match resp.text().await {
        Ok(t) => t,
        Err(err) => {
          // Mid-body reset (h2 stream error after headers) gets the
          // same single HTTP/1.1 downgrade retry of this slot; only
          // a second transport failure stops the scan.
          if downgrade_retried {
            probe.saw_hard_fallback = true;
            probe.scan_incomplete = true;
            probe.saw_fallback = Some(format!(
              "读取 Gemini 页面响应失败（已用 HTTP/1.1 自动重试一次）: {err}"
            ));
            break 'slots;
          }
          downgrade_retried = true;
          tokio::time::sleep(GEMINI_TRANSPORT_RETRY_BACKOFF).await;
          match build_fresh_protocol_http_client_http1(proxy_url, 25) {
            Ok(fresh) => {
              downgraded_client = Some(fresh);
              continue 'slot;
            }
            Err(build_err) => {
              probe.saw_hard_fallback = true;
              probe.scan_incomplete = true;
              probe.saw_fallback = Some(format!(
                "读取 Gemini 页面响应失败，HTTP/1.1 重试客户端构造失败: {build_err}；首发错误: {err}"
              ));
              break 'slots;
            }
          }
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
              break 'slots;
            }
            // No binding yet: keep scanning so a multi-account cookie
            // with several usable identities is not silently bound to
            // the default slot. Single identity binds below.
            if probe.found.is_none() {
              probe.found = Some((html, cand));
            }
            continue 'slots;
          }
          GeminiSlotIdentity::Mismatch => {
            probe.saw_mismatch = true;
            continue 'slots;
          }
          GeminiSlotIdentity::Unconfirmed => {
            probe.saw_fallback = Some(
              "Gemini 页面可用但未能确认账号身份，已保留原登录态，请重新导入目标账号 Cookie 确认".to_string(),
            );
            continue 'slots;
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
      let _ = &final_url;
      probe.last_diag = format!(
        "slot={cand:?} status={status} final={final_host}{final_path} html_len={} markers=[{markers}]",
        html.len()
      );
      eprintln!("[gemini] /app 200 without SNlM0e: {}", probe.last_diag);
      break 'slot;
    }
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

#[derive(Debug, Clone, Copy, Default)]
pub struct GeminiResolveOptions {
  /// Import identity pre-check: probe /app only, never rotate.
  /// Rotating first can invalidate the pasted TS before it is
  /// even written, poisoning the import.
  pub skip_rotate: bool,
  /// This resolve follows an auth failure: rotation may bypass
  /// the 480s window (a live 403/429 pause still blocks it).
  pub auth_retry: bool,
}

/// Rotate (throttled) and reconcile a stale shadow: on rotate
/// auth-failure with a shadow-carrying cookie, retry rotation
/// once with the raw cookie. Returns the effective cookie to
/// probe with. RotateCookies never vetoes the session.
async fn rotate_and_reconcile(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  raw_cookie: &str,
  effective_cookie: String,
  options: GeminiResolveOptions,
) -> String {
  if options.skip_rotate {
    return effective_cookie;
  }
  let Some(outcome) = rotate_throttled(
    profile_dir,
    account_uuid,
    proxy_url,
    &effective_cookie,
    options.auth_retry,
  )
  .await
  else {
    return effective_cookie;
  };
  match outcome {
    GeminiRotateOutcome::Rotated(new_ts) => {
      save_persisted_rotated_1psidts(profile_dir, raw_cookie, &new_ts);
      merge_rotated_cookie_header(raw_cookie, &new_ts)
    }
    GeminiRotateOutcome::AuthFailed(_) if effective_cookie != raw_cookie => {
      // Clear only the pause this attempt just recorded, then one
      // raw-cookie rotation attempt (auth retry). A transient raw
      // failure restores the original pause instead of erasing
      // the backoff.
      let original_pause = keepalive_pause_until(account_uuid);
      reset_keepalive_backoff(account_uuid);
      match rotate_throttled(profile_dir, account_uuid, proxy_url, raw_cookie, true).await {
        Some(GeminiRotateOutcome::Rotated(new_ts)) => {
          save_persisted_rotated_1psidts(profile_dir, raw_cookie, &new_ts);
          merge_rotated_cookie_header(raw_cookie, &new_ts)
        }
        Some(GeminiRotateOutcome::Unchanged) => {
          reconcile_rotated_cookie_after_raw_success(profile_dir, raw_cookie);
          raw_cookie.to_string()
        }
        Some(GeminiRotateOutcome::AuthFailed(_))
        | Some(GeminiRotateOutcome::RateLimited) => effective_cookie,
        _ => {
          if let Some(until) = original_pause {
            set_keepalive_pause(account_uuid, until);
          }
          effective_cookie
        }
      }
    }
    _ => effective_cookie,
  }
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_session_info_with_identity(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  force_refresh: bool,
  bound_email: Option<&str>,
  bound_auth_user: Option<u32>,
) -> ProtocolOutcome<GeminiSessionInfo> {
  resolve_session_info_with_options(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    force_refresh,
    bound_email,
    bound_auth_user,
    GeminiResolveOptions::default(),
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_session_info_with_options(
  profile_dir: &Path,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  force_refresh: bool,
  bound_email: Option<&str>,
  bound_auth_user: Option<u32>,
  options: GeminiResolveOptions,
) -> ProtocolOutcome<GeminiSessionInfo> {
  let bound_email = normalize_identity_email(bound_email);
  if !has_gemini_auth_cookie(cookie_header) {
    return ProtocolOutcome::NeedsAuth(
      "缺少 Gemini 登录 Cookie（需包含 __Secure-1PSID），请按说明导入 Cookie 登录".to_string(),
    );
  }
  let sanitized = sanitize_gemini_cookie_header(cookie_header);
  let cookie_header: &str = &sanitized;
  // force_refresh must not erase a 403/429 rotation pause: the
  // throttle in rotate_throttled is the only gate, and a pause
  // clears on a successful rotation or explicit state clear.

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
        let effective_cookie = if let Some(ref ts) = entry.rotated_1psidts {
          merge_rotated_cookie_header(cookie_header, ts)
        } else {
          effective_cookie_header(profile_dir, cookie_header)
        };
        let effective_cookie = rotate_and_reconcile(
          profile_dir,
          account_uuid,
          proxy_url,
          cookie_header,
          effective_cookie,
          options,
        )
        .await;
        if let Ok(mut guard) = sessions_map().lock() {
          if let Some(cur) = guard.get_mut(account_uuid) {
            cur.rotated_1psidts =
              extract_cookie_value(&effective_cookie, "__Secure-1PSIDTS");
            cur.last_rotate_ms = now_ms;
            cur.info.cookie_header = effective_cookie.clone();
          }
        }
        entry.info.ts_source = ts_source_for(&effective_cookie, cookie_header);
        entry.info.cookie_header = effective_cookie;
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

  let effective_cookie = effective_cookie_header(profile_dir, cookie_header);
  let effective_cookie = rotate_and_reconcile(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    effective_cookie,
    options,
  )
  .await;

  let client = match build_gemini_client(proxy_url, 25, false) {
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
  let effective_for_probe = effective_cookie.clone();
  let (probe, cookie_used, retried_with_raw) = probe_with_stale_ts_fallback(
    effective_cookie,
    raw_cookie.clone(),
    |cookie: String| {
      let client = &client;
      let candidates = &candidates;
      let bound = bound_email.as_deref();
      let raw = &raw_cookie;
      let eff = &effective_for_probe;
      async move {
        let retried = cookie == *raw && eff != raw;
        probe_gemini_slots(
          client,
          profile_dir,
          account_uuid,
          &cookie,
          candidates,
          bound,
          proxy_url,
          ts_source_for(&cookie, raw),
          retried,
        )
        .await
      }
    },
  )
  .await;
  let GeminiSlotProbe {
    found,
    found_emails,
    saw_mismatch,
    saw_fallback,
    saw_hard_fallback: _,
    saw_blocked: _,
    needs_auth_slots,
    scan_incomplete,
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
  }
  if bound_email.is_none() && found_emails.len() > 1 {
    return ProtocolOutcome::FallbackWebView(format!(
      "{GEMINI_IDENTITY_MISMATCH_PREFIX}检测到多个可用的 Google 账号，尚未绑定目标账号；请只导入目标账号的 Cookie，避免串号"
    ));
  }
  if bound_email.is_none() && found.is_some() && scan_incomplete {
    // A transport failure stopped the scan early: the one found
    // identity is not proven to be the only usable account, and
    // binding it silently could 串号. Keep the login, retry later.
    return ProtocolOutcome::FallbackWebView(
      "Gemini 连接中断，账号槽位未能全部校验，已保留原登录态，未绑定账号；请稍后重试校验，避免串号"
        .to_string(),
    );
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
  proxy_url: Option<&url::Url>,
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

  // Body is rebuilt per attempt so a transport retry does not
  // need a second in-memory copy of a large attachment up front.
  let make_body = || {
    let mut body = Vec::with_capacity(bytes.len() + 256);
    body.extend_from_slice(
      format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_name}\"\r\nContent-Type: {mime}\r\n\r\n"
      )
      .as_bytes(),
    );
    body.extend_from_slice(&bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
  };

  let mut h = browser_headers(cookie_header, GEMINI_APP_URL, "*/*");
  h.insert(
    HeaderName::from_static("push-id"),
    HeaderValue::from_static("feeds/mcudyrk2a4khkz"),
  );
  if let Ok(v) = HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}")) {
    h.insert(CONTENT_TYPE, v);
  }
  h.insert(
    ORIGIN,
    HeaderValue::from_static("https://gemini.google.com"),
  );
  h.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
  h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
  h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));

  let mut attempt_client = client.clone();
  let mut downgrade_retried = false;
  loop {
    // (is_body_error, message) on transport failure, so the
    // downgrade retry covers send and receipt-body resets alike.
    let outcome: Result<(u16, String), (bool, String)> = async {
      let resp = attempt_client
        .post(GEMINI_UPLOAD_URL)
        .headers(h.clone())
        .body(make_body())
        .send()
        .await
        .map_err(|e| (false, format_reqwest_error(&e)))?;
      let status = resp.status().as_u16();
      let txt = resp
        .text()
        .await
        .map_err(|e| (true, e.to_string()))?;
      Ok((status, txt))
    }
    .await;
    let (status, txt) = match outcome {
      Ok(pair) => pair,
      Err((is_body, err_msg)) => {
        let label = if is_body {
          "读取 Gemini 上传回执失败".to_string()
        } else {
          format!("上传附件「{}」到 Gemini 失败", att.name)
        };
        if downgrade_retried {
          return Err(GeminiUploadError::Other(format!(
            "{label}（已用 HTTP/1.1 自动重试一次）: {err_msg}"
          )));
        }
        downgrade_retried = true;
        tokio::time::sleep(GEMINI_TRANSPORT_RETRY_BACKOFF).await;
        match build_fresh_protocol_http_client_http1(proxy_url, 150) {
          Ok(fresh) => {
            attempt_client = fresh;
            continue;
          }
          Err(build_err) => {
            return Err(GeminiUploadError::Other(format!(
              "{label}，HTTP/1.1 重试客户端构造失败: {build_err}；首发错误: {err_msg}"
            )))
          }
        }
      }
    };
    if downgrade_retried {
      mark_gemini_http1_downgraded(proxy_url);
    }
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
    return Ok((file_id, att.name.clone()));
  }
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
                  content_sha256: None,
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
                  content_sha256: None,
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

/// Pre-send checkpoint payload for Gemini protocol sends.
/// `unconfirmed` mirrors the other providers' checkpoint (true =
/// the StreamGenerate POST is about to go out and its outcome is
/// not yet confirmed; false = the server definitely rejected it,
/// clear the marker); `receipt` carries the conversation ids known
/// at that point so group chat can persist them together with
/// `submission_unconfirmed` and later recover read-only instead of
/// resending. Gemini has no client-generated turn id and no
/// idempotency key: for a brand-new conversation cid/rid/rcid are
/// all `None` before the POST and are filled in (via a second
/// checkpoint call, failures logged only) as soon as a streamed
/// frame echoes them; for a bound conversation they start as the
/// bound thread's ids. Receipt is `None` exactly when
/// `unconfirmed` is false.
#[derive(Debug, Clone)]
pub struct GeminiSubmission {
  pub unconfirmed: bool,
  pub receipt: Option<GeminiReceipt>,
}

pub type GeminiSubmissionCheckpoint<'a> = SubmissionCheckpoint<'a, GeminiSubmission>;

/// True only when `msg` proves the StreamGenerate request was
/// never submitted (or was definitely rejected before generation),
/// so clearing `submission_unconfirmed` / resending cannot
/// duplicate a turn the server already accepted.
///
/// Whitelist, deliberately narrow (mirrors `dot_definite_unsubmitted`):
/// - pre-submit local failures (checkpoint persistence failed
///   before the POST, invalid endpoint, identity mismatch);
/// - an explicit HTTP 4xx rejection except 408, whose server-side
///   outcome is unknown; 429 stays definite (rate-limited requests
///   are rejected before generation), as do Gemini's own auth /
///   rate-limit rejection messages and the 403 blocked prefix;
/// - connection-never-established transport failures: DNS, TLS,
///   the 网络连接失败 hint from `format_reqwest_error` (reqwest
///   `is_connect`), proxy tunnel / proxy auth failures, connection
///   refused / unreachable.
///
/// Everything ambiguous is NOT definite: timeouts, HTTP 5xx/408,
/// stream interruption, connection reset/closed/aborted, broken
/// pipe, empty replies, unknown RPC error codes, and broad
/// "proxy"/"connect" wording. Ambiguous markers win over the
/// whitelist when both appear, except the pre-submit phrases above
/// which by construction happen before any submission.
pub fn gemini_definite_unsubmitted(msg: &str) -> bool {
  // A 待确认 marker means a previous layer already judged the
  // submission possibly-accepted; never override that here.
  if msg.contains("待确认") {
    return false;
  }
  // Pre-submit: nothing was POSTed yet when these are produced.
  if msg.contains("checkpoint 落盘失败，未发送")
    || msg.contains("Gemini 接口地址无效")
    || msg.contains(GEMINI_IDENTITY_MISMATCH_PREFIX)
  {
    return true;
  }
  let low = msg.to_ascii_lowercase();
  // Possibly-submitted markers win over every whitelist entry below.
  if low.contains("timeout")
    || low.contains("timed out")
    || msg.contains("连接超时")
    || msg.contains("流式响应中断")
    || msg.contains("未返回有效内容")
    || msg.contains("空回复")
    || msg.contains("服务错误码")
    || msg.contains("风控")
    || msg.contains("验证页")
    || low.contains("connection reset")
    || low.contains("connection closed")
    || low.contains("connection aborted")
    || low.contains("reset by peer")
    || low.contains("broken pipe")
    || msg.contains("连接被重置")
  {
    return false;
  }
  // Proxy tunnel/auth hints are only produced by the transport
  // classifier (CONNECT never reached the origin), and client
  // construction failures happen before any request exists.
  if msg.contains("代理隧道")
    || msg.contains("代理认证失败")
    || msg.contains("构造协议代理失败")
    || msg.contains("初始化协议 HTTP 客户端失败")
  {
    return true;
  }
  // An explicit HTTP status decides before free-text transport
  // wording, so a 5xx body mentioning dns/tls/tunnel cannot leak in.
  if let Some(code) = gemini_extract_http_status_code(&low) {
    return (400..=499).contains(&code) && code != 408;
  }
  // Gemini's own definite rejections carry no HTTP status in the
  // message: auth-expired (401 / sign-in redirect / auth RPC code,
  // all before generation) and rate limiting (HTTP 429 or the
  // 429/1060 RPC codes).
  if msg.contains("登录态已失效")
    || msg.contains("返回认证异常")
    || msg.contains("返回认证失效")
    || msg.contains("限流")
  {
    return true;
  }
  msg.contains("网络连接失败")
    || msg.contains("连接被拒绝")
    || low.contains("dns")
    || low.contains("tls")
    || low.contains("tunnel")
    || low.contains("failed to lookup")
    || low.contains("name or service not known")
    || low.contains("connection refused")
    || low.contains("network is unreachable")
    || low.contains("no route to host")
    || low.contains("host unreachable")
}

/// First `HTTP <3 digits>` status in a lowercased error string.
/// Our error formats put the real status first
/// ("... HTTP 403 ..."), before any body text.
fn gemini_extract_http_status_code(low: &str) -> Option<u16> {
  let mut rest = low;
  while let Some(pos) = rest.find("http ") {
    let tail = &rest[pos + 5..];
    let digits: String = tail.chars().take(3).collect();
    if digits.len() == 3
      && digits.bytes().all(|b| b.is_ascii_digit())
      && !tail.chars().nth(3).is_some_and(|c| c.is_ascii_digit())
    {
      return digits.parse().ok();
    }
    rest = &rest[pos + 5..];
  }
  None
}

/// Merge server-echoed conversation ids into the receipt; only
/// non-empty, actually-changed values count. Returns whether the
/// receipt changed (and so needs re-persisting).
fn gemini_receipt_merge_ids(
  receipt: &mut GeminiReceipt,
  cid: Option<&str>,
  rid: Option<&str>,
  rcid: Option<&str>,
) -> bool {
  let mut changed = false;
  for (slot, value) in [
    (&mut receipt.cid, cid),
    (&mut receipt.rid, rid),
    (&mut receipt.rcid, rcid),
  ] {
    if let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) {
      if slot.as_deref() != Some(v) {
        *slot = Some(v.to_string());
        changed = true;
      }
    }
  }
  changed
}

/// Checkpoint state for one Gemini send. `checkpoint: None` is the
/// legacy path (direct chat / IM / notes / gateway): no marker is
/// persisted and the historical auto-retry behaviour is unchanged.
/// With a checkpoint (group chat), the marker + receipt are
/// persisted before every StreamGenerate POST, ambiguous failures
/// never auto-resend, and a definite rejection clears the marker.
struct GeminiSendGate<'a> {
  checkpoint: Option<GeminiSubmissionCheckpoint<'a>>,
  receipt: Mutex<Option<GeminiReceipt>>,
}

impl GeminiSendGate<'_> {
  fn new(checkpoint: Option<GeminiSubmissionCheckpoint<'_>>) -> GeminiSendGate<'_> {
    GeminiSendGate {
      checkpoint,
      receipt: Mutex::new(None),
    }
  }

  fn gated(&self) -> bool {
    self.checkpoint.is_some()
  }

  /// Persist `unconfirmed: true` + receipt immediately before a
  /// StreamGenerate POST. Checkpoint failure aborts the send:
  /// nothing is POSTed, so the returned error is definite.
  /// Retries (definite transport failure, auth refresh) re-fire
  /// with the same receipt, keeping the first submit time.
  async fn before_post(&self, cid: &str, rid: &str, rcid: &str) -> Result<(), String> {
    let Some(checkpoint) = self.checkpoint else {
      return Ok(());
    };
    let receipt = {
      let mut guard = self.receipt.lock().unwrap_or_else(|e| e.into_inner());
      guard
        .get_or_insert_with(|| GeminiReceipt {
          cid: Some(cid.trim().to_string()).filter(|v| !v.is_empty()),
          rid: Some(rid.trim().to_string()).filter(|v| !v.is_empty()),
          rcid: Some(rcid.trim().to_string()).filter(|v| !v.is_empty()),
          submitted_at_ms: now_ms_u64() as i64,
          extra: Default::default(),
        })
        .clone()
    };
    checkpoint(GeminiSubmission {
      unconfirmed: true,
      receipt: Some(receipt),
    })
    .await
    .map_err(|error| format!("Gemini 提交前 checkpoint 落盘失败，未发送: {error}"))
  }

  /// A streamed frame echoed conversation ids: fold them into the
  /// receipt and re-persist, so even a stream that dies right
  /// after this frame leaves a usable receipt behind. The send is
  /// already in flight, so a persistence failure only logs — the
  /// marker stays unconfirmed either way and nothing resends.
  async fn note_ids(&self, cid: Option<&str>, rid: Option<&str>, rcid: Option<&str>) {
    let Some(checkpoint) = self.checkpoint else {
      return;
    };
    let updated = {
      let mut guard = self.receipt.lock().unwrap_or_else(|e| e.into_inner());
      match guard.as_mut() {
        Some(receipt) => {
          if gemini_receipt_merge_ids(receipt, cid, rid, rcid) {
            Some(receipt.clone())
          } else {
            None
          }
        }
        None => None,
      }
    };
    if let Some(receipt) = updated {
      if let Err(error) = checkpoint(GeminiSubmission {
        unconfirmed: true,
        receipt: Some(receipt),
      })
      .await
      {
        eprintln!("[gemini] failed to persist updated receipt ids: {error}");
      }
    }
  }

  /// Clear the marker after a definite rejection. Failure only
  /// logs: a stuck marker is the safe side (sync / manual check
  /// instead of a duplicate resend).
  async fn clear_if_definite(&self, msg: &str) {
    let Some(checkpoint) = self.checkpoint else {
      return;
    };
    if !gemini_definite_unsubmitted(msg) {
      return;
    }
    if let Err(error) = checkpoint(GeminiSubmission {
      unconfirmed: false,
      receipt: None,
    })
    .await
    {
      eprintln!("[gemini] failed to clear unconfirmed marker after definite rejection: {error}");
    }
  }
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
  /// Transport failure before any streamed content was emitted:
  /// safe to retry the send once over true HTTP/1.1. After content,
  /// a transport failure is final (never duplicate the send).
  TransportFailedNoContent(String),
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
    // The downgrade wrapper converts transport failures to Done;
    // this arm is defensive exhaustiveness only.
    GeminiStreamAttempt::TransportFailedNoContent(msg) => {
      ProtocolOutcome::FallbackWebView(msg)
    }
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
        GeminiStreamAttempt::TransportFailedNoContent(msg) => {
          ProtocolOutcome::FallbackWebView(msg)
        }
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

/// (host, path) of a redirect Location, resolved against the
/// request URL. Query strings are dropped.
pub fn redirect_host_path(location: &str, base: &url::Url) -> (String, String) {
  match base.join(location.trim()) {
    Ok(u) => (
      u.host_str().map(|h| h.to_ascii_lowercase()).unwrap_or_default(),
      u.path().to_string(),
    ),
    Err(_) => (String::new(), String::new()),
  }
}

/// StreamGenerate with a single true-HTTP/1.1 downgrade retry on
/// transport failure before any content was emitted (send reset
/// or mid-stream reset with nothing shown yet). Same proxy/DNS/
/// no-redirect classification as the first attempt.
///
/// With a submission checkpoint (group chat) the retry is gated:
/// only a definite-unsubmitted failure (connection never
/// established) may resend — a timeout / reset / interrupted
/// stream may already have been accepted server-side, and Gemini
/// has no idempotency key, so the turn stays unconfirmed for
/// read-only recovery instead of duplicating the question.
/// Without a checkpoint the historical retry is unchanged.
#[allow(clippy::too_many_arguments)]
async fn attempt_stream_generate(
  client: reqwest::Client,
  proxy_url: Option<&url::Url>,
  profile_dir: &Path,
  account_uuid: &str,
  session: &GeminiSessionInfo,
  inner_payload: &str,
  cid: &str,
  rid: &str,
  rcid: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  is_retry: bool,
  gate: &GeminiSendGate<'_>,
) -> GeminiStreamAttempt {
  match attempt_stream_generate_once(
    &client,
    profile_dir,
    account_uuid,
    session,
    inner_payload,
    cid,
    rid,
    rcid,
    progress_tx.clone(),
    is_retry,
    gate,
  )
  .await
  {
    GeminiStreamAttempt::TransportFailedNoContent(first_msg)
      if gate.gated() && !gemini_definite_unsubmitted(&first_msg) =>
    {
      eprintln!(
        "[gemini] transport failure may already have been submitted; keeping unconfirmed, no auto-resend"
      );
      GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(first_msg))
    }
    GeminiStreamAttempt::TransportFailedNoContent(first_msg) => {
      tokio::time::sleep(GEMINI_TRANSPORT_RETRY_BACKOFF).await;
      match build_fresh_protocol_http_client_http1_no_redirect(proxy_url, 150) {
        Ok(fresh) => {
          match attempt_stream_generate_once(
            &fresh,
            profile_dir,
            account_uuid,
            session,
            inner_payload,
            cid,
            rid,
            rcid,
            progress_tx,
            is_retry,
            gate,
          )
          .await
          {
            GeminiStreamAttempt::TransportFailedNoContent(msg) => {
              GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
                "{msg}（已用 HTTP/1.1 自动重试一次）"
              )))
            }
            other => {
              mark_gemini_http1_downgraded(proxy_url);
              other
            }
          }
        }
        Err(build_err) => GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(
          format!("{first_msg}；HTTP/1.1 重试客户端构造失败: {build_err}"),
        )),
      }
    }
    other => other,
  }
}

#[allow(clippy::too_many_arguments)]
async fn attempt_stream_generate_once(
  client: &reqwest::Client,
  profile_dir: &Path,
  account_uuid: &str,
  session: &GeminiSessionInfo,
  inner_payload: &str,
  cid: &str,
  rid: &str,
  rcid: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  is_retry: bool,
  gate: &GeminiSendGate<'_>,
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

  let h = stream_headers(session);

  // Persist submission_unconfirmed + receipt before the POST;
  // checkpoint failure aborts here and nothing is sent.
  if let Err(error) = gate.before_post(cid, rid, rcid).await {
    return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(error));
  }

  let request_url = url.clone();
  let mut resp = match client.post(url).headers(h).body(form_body).send().await {
    Ok(r) => r,
    Err(err) => {
      return GeminiStreamAttempt::TransportFailedNoContent(format!(
        "发送 Gemini 请求失败: {}",
        format_reqwest_error(&err)
      ));
    }
  };

  let status = resp.status().as_u16();
  // No-redirect client: classify a 3xx by its Location host+path.
  let (final_host, final_path) = if (300..400).contains(&status) {
    resp
      .headers()
      .get(reqwest::header::LOCATION)
      .and_then(|v| v.to_str().ok())
      .map(|loc| redirect_host_path(loc, &request_url))
      .unwrap_or_else(|| {
        (
          resp
            .url()
            .host_str()
            .map(|x| x.to_ascii_lowercase())
            .unwrap_or_default(),
          resp.url().path().to_string(),
        )
      })
  } else {
    (
      resp
        .url()
        .host_str()
        .map(|x| x.to_ascii_lowercase())
        .unwrap_or_default(),
      resp.url().path().to_string(),
    )
  };
  queue_gemini_set_cookies(
    account_uuid,
    &session.cookie_header,
    parse_set_cookies(resp.headers(), &final_host),
  );
  let stream_class = classify_gemini_stream_response(status, &final_host, &final_path);
  log_gemini_diag(
    profile_dir,
    account_uuid,
    "stream",
    match stream_class {
      GeminiStreamResponseClass::NeedsAuth => "needs_auth",
      GeminiStreamResponseClass::Blocked => "blocked",
      GeminiStreamResponseClass::RateLimited => "rate_limited",
      GeminiStreamResponseClass::Http => "fallback_http",
      GeminiStreamResponseClass::Ok => "ok",
    },
    status,
    &final_host,
    &final_path,
    session.auth_user,
    is_retry,
    session.ts_source,
    &session.cookie_header,
  );
  match stream_class {
    GeminiStreamResponseClass::Blocked => {
      // A 403 is a risk/interstitial block, not proof of logout:
      // keep the session as pending-verification.
      return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(format!(
        "{GEMINI_BLOCKED_PREFIX}，登录态已保留，请稍后重试，仍无法登录再重新导入 Cookie"
      )));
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
        "Gemini 接口返回异常状态 HTTP {status}（{final_host}{final_path}）"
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
        let msg = format!(
          "接收 Gemini 流式响应中断: {}",
          format_reqwest_error(&err)
        );
        // Nothing emitted yet: the wrapper may retry once over
        // HTTP/1.1. With content already shown, never re-send.
        let emitted_any = frame_has_emitted_content(
          &parse_stream_generate_frames(&full_raw),
          &last_emitted,
        );
        if emitted_any {
          return GeminiStreamAttempt::Done(ProtocolOutcome::FallbackWebView(msg));
        }
        return GeminiStreamAttempt::TransportFailedNoContent(msg);
      }
    };
    full_raw.push_str(&String::from_utf8_lossy(&chunk));
    let cur = parse_stream_generate_frames(&full_raw);
    // Fold echoed conversation ids into the persisted receipt as
    // soon as they appear (log-only on failure, never interrupts).
    gate
      .note_ids(cur.cid.as_deref(), cur.rid.as_deref(), cur.rcid.as_deref())
      .await;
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
  gate
    .note_ids(
      final_parsed.cid.as_deref(),
      final_parsed.rid.as_deref(),
      final_parsed.rcid.as_deref(),
    )
    .await;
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
  send_and_stream_reply_inner(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    bound_thread_url,
    progress_tx,
    bound_identity_email,
    bound_auth_user,
    None,
  )
  .await
}

/// Group-chat send whose pre-send checkpoint also receives the
/// GeminiReceipt (bound cid/rid/rcid when known, server-echoed ids
/// folded in as frames arrive, submit time) for durable storage;
/// see GeminiSubmission. Checkpoint failure aborts before the
/// POST. Ambiguous failures keep `unconfirmed: true` and never
/// auto-resend inside the protocol layer; a definite rejection
/// fires the checkpoint with `unconfirmed: false`.
#[allow(clippy::too_many_arguments)]
pub async fn send_and_stream_reply_with_receipt(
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
  checkpoint: Option<GeminiSubmissionCheckpoint<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_inner(
    profile_dir,
    account_uuid,
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    bound_thread_url,
    progress_tx,
    bound_identity_email,
    bound_auth_user,
    checkpoint,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn send_and_stream_reply_inner(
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
  checkpoint: Option<GeminiSubmissionCheckpoint<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  let gate = GeminiSendGate::new(checkpoint);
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

  let client = match build_gemini_client(proxy_url, 150, false) {
    Ok(c) => c,
    Err(err) => return ProtocolOutcome::FallbackWebView(err),
  };
  let stream_client = match build_gemini_client(proxy_url, 150, true) {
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
    match upload_attachment(&client, proxy_url, &session.cookie_header, att).await {
      Ok(pair) => uploaded_files.push(pair),
      Err(GeminiUploadError::Other(err)) => {
        return ProtocolOutcome::FallbackWebView(err)
      }
      Err(GeminiUploadError::AuthExpired) => {
        // Upload 401: session cookie is stale. Invalidate and
        // force-refresh resolve once, then retry this upload with
        // the fresh session (also used for the send below).
        invalidate_account_caches(account_uuid);
        session = match resolve_session_info_with_options(
          profile_dir,
          account_uuid,
          proxy_url,
          cookie_header,
          true,
          bound_identity_email,
          bound_auth_user,
          GeminiResolveOptions {
            skip_rotate: false,
            auth_retry: true,
          },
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
        match upload_attachment(&client, proxy_url, &session.cookie_header, att).await {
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

  // The auth retry inside is a definite-rejection retry only:
  // AuthFailedNoContent requires an auth rejection with no frame
  // content (cid/rid in a frame already count as emitted), so the
  // first POST provably produced no turn. Ambiguous transport
  // failures are gated in attempt_stream_generate.
  let outcome = run_stream_with_auth_retry(
    session,
    |attempt_session: GeminiSessionInfo, is_retry: bool| {
      let client = stream_client.clone();
      let proxy_url = proxy_url;
      let inner_payload = &inner_payload;
      let cid = &cid;
      let rid = &rid;
      let rcid = &rcid;
      let progress_tx = progress_tx.clone();
      let gate = &gate;
      async move {
        attempt_stream_generate(
          client,
          proxy_url,
          profile_dir,
          account_uuid,
          &attempt_session,
          inner_payload,
          cid,
          rid,
          rcid,
          progress_tx,
          is_retry,
          gate,
        )
        .await
      }
    },
    || async move {
      // StreamGenerate said auth is gone but /app resolution was
      // cache-served: drop the session cache and force a fresh
      // resolve (rotate + slot probe + stale-TS fallback).
      invalidate_account_caches(account_uuid);
      resolve_session_info_with_options(
        profile_dir,
        account_uuid,
        proxy_url,
        cookie_header,
        true,
        bound_identity_email,
        bound_auth_user,
        GeminiResolveOptions {
          skip_rotate: false,
          auth_retry: true,
        },
      )
      .await
    },
  )
  .await;
  // A definite rejection (4xx/auth/rate-limit/never-connected)
  // clears the unconfirmed marker; anything ambiguous keeps it,
  // so the caller syncs read-only or asks the user instead of
  // resending. Success leaves completion to the caller, like the
  // other providers.
  match &outcome {
    ProtocolOutcome::NeedsAuth(msg) | ProtocolOutcome::FallbackWebView(msg) => {
      gate.clear_if_definite(msg).await;
    }
    _ => {}
  }
  outcome
}

/// Outcome of a read-only Gemini group-reply history sync.
/// `NotReady` means the turn is still generating and a later sync
/// may succeed; `Failed` is a real failure (auth, network, bad
/// receipt, or — currently — no calibrated history interface).
/// Callers surface NotReady with the `sync_not_ready:` prefix so
/// the frontend can auto-retry only that case.
pub enum GeminiHistorySyncOutcome {
  Completed(ProtocolReply),
  NotReady(String),
  Failed(String),
}

/// Read-only recovery of a submitted Gemini turn from history,
/// anchored on the persisted receipt. NEVER resends and never
/// falls back to the latest reply.
///
/// Currently always `Failed`: this codebase has no Gemini history
/// interface to call — the protocol layer only knows /app session
/// resolution, RotateCookies, attachment upload and StreamGenerate.
/// Gemini web history lives behind batchexecute RPCs (conversation
/// list / read-conversation) whose request payload and nested
/// response shape have never been captured or calibrated here, and
/// shipping a guessed parser could claim another turn's reply.
/// Filling this in needs a real-device capture of that RPC (request
/// + response samples for a known cid/rid/rcid) and a strict
/// id-matched parser; the signature already carries everything the
/// send path needs (profile/account/proxy/cookie/bound identity)
/// so callers will not change when it lands. Until then the
/// unconfirmed marker simply stays and the user checks the
/// original Gemini conversation — no duplicate question is sent.
#[allow(clippy::too_many_arguments)]
pub async fn sync_gemini_reply_from_history(
  _profile_dir: &Path,
  _account_uuid: &str,
  _proxy_url: Option<&url::Url>,
  cookie_header: &str,
  _bound_identity_email: Option<&str>,
  _bound_auth_user: Option<u32>,
  receipt: &GeminiReceipt,
) -> GeminiHistorySyncOutcome {
  if cookie_header.trim().is_empty() {
    return GeminiHistorySyncOutcome::Failed(
      "该成员当前未登录，请先登录后再同步回复".to_string(),
    );
  }
  if receipt
    .cid
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .is_none()
  {
    // Without the conversation id there is no strict ID match to
    // make; never fall back to the latest conversation/reply.
    return GeminiHistorySyncOutcome::Failed(
      "原请求回执缺少 Gemini 会话 ID，无法按 ID 核实回复，请前往 Gemini 原会话查看".to_string(),
    );
  }
  GeminiHistorySyncOutcome::Failed(
    "Gemini 暂不支持按回执自动补拉回复（历史接口未校准），请前往 Gemini 原会话查看；不会重发提问"
      .to_string(),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn http1_downgrade_memory_ttl_and_route_key() {
    assert!(gemini_downgrade_active(1_000, 999));
    assert!(!gemini_downgrade_active(1_000, 1_000));
    assert!(!gemini_downgrade_active(0, 0));
    assert_eq!(gemini_route_key(None), "");
    let proxy = url::Url::parse("http://127.0.0.1:7890").unwrap();
    assert_eq!(gemini_route_key(Some(&proxy)), "http://127.0.0.1:7890/");
    // Transport-stopped scans are incomplete by default-off flag.
    assert!(!GeminiSlotProbe::default().scan_incomplete);
  }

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
    // Newest copy wins: the later __Secure-1PSID replaces fake1.
    let raw = "__Secure-1PSID=fake1; PREF=dark; __Secure-1PSIDTS=fake2;                CONSENT=YES+1; SID=fake3; __Secure-1PSID=newest; SEARCH_SAMESITE=Cg; OSID=osid1; __Secure-OSID=osid2";
    let clean = sanitize_gemini_cookie_header(raw);
    assert_eq!(
      clean,
      "__Secure-1PSID=newest; __Secure-1PSIDTS=fake2; CONSENT=YES+1; SID=fake3; OSID=osid1; __Secure-OSID=osid2"
    );
    // extract also takes the newest copy.
    assert_eq!(
      extract_cookie_value("__Secure-1PSID=old; __Secure-1PSID=new", "__Secure-1PSID")
        .as_deref(),
      Some("new")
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
    assert!(gemini_rotate_rejected_message(403).contains("未判定登录过期"));
    assert!(!gemini_rotate_outcome_vetoes_session(&GeminiRotateOutcome::RateLimited));

    // /app classification.
    assert_eq!(classify_gemini_app_response(403, "gemini.google.com", "/app"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(200, "consent.google.com", "/app"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(200, "sorry.google.com", "/app"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(401, "gemini.google.com", "/app"), GeminiAppResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_app_response(200, "accounts.google.com", "/ServiceLogin"), GeminiAppResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_app_response(429, "gemini.google.com", "/app"), GeminiAppResponseClass::FallbackRateLimited);
    assert_eq!(classify_gemini_app_response(500, "gemini.google.com", "/app"), GeminiAppResponseClass::FallbackHttp);
    assert_eq!(classify_gemini_app_response(200, "gemini.google.com", "/app"), GeminiAppResponseClass::ProbeBody);
    // Exact accounts host: myaccounts is not a sign-in redirect.
    assert!(is_accounts_google_host("accounts.google.com"));
    assert!(!is_accounts_google_host("myaccounts.google.com"));
    assert!(!is_accounts_google_host("accounts.google.com.evil.example"));
    assert_eq!(classify_gemini_app_response(200, "myaccounts.google.com", "/app"), GeminiAppResponseClass::ProbeBody);
    // 403/429 evidence is not swallowed by an accounts landing host.
    assert_eq!(classify_gemini_app_response(403, "accounts.google.com", "/app"), GeminiAppResponseClass::FallbackBlocked);
    assert_eq!(classify_gemini_app_response(429, "accounts.google.com", "/app"), GeminiAppResponseClass::FallbackRateLimited);
    assert_eq!(classify_gemini_app_response(401, "accounts.google.com", "/app"), GeminiAppResponseClass::NeedsAuth);
    // StreamGenerate classification follows the same priority.
    assert_eq!(classify_gemini_stream_response(401, "gemini.google.com", "/_/StreamGenerate"), GeminiStreamResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_stream_response(302, "accounts.google.com", "/v3/signin/identifier"), GeminiStreamResponseClass::NeedsAuth);
    assert_eq!(classify_gemini_stream_response(200, "myaccounts.google.com", "/_/StreamGenerate"), GeminiStreamResponseClass::Ok);
    assert_eq!(classify_gemini_stream_response(403, "accounts.google.com", "/_/StreamGenerate"), GeminiStreamResponseClass::Blocked);
    assert_eq!(classify_gemini_stream_response(429, "accounts.google.com", "/_/StreamGenerate"), GeminiStreamResponseClass::RateLimited);
    assert_eq!(classify_gemini_stream_response(500, "gemini.google.com", "/_/StreamGenerate"), GeminiStreamResponseClass::Http);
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
          content_sha256: None,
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
    // 429/network hard fallback mixed in: no raw retry.
    probe.saw_hard_fallback = true;
    assert!(!probe.should_retry_with_raw_cookie());
    // A 403 block alone (stale shadow suspect): raw retry once.
    probe.saw_hard_fallback = false;
    probe.needs_auth_slots = 0;
    probe.saw_blocked = true;
    assert!(probe.should_retry_with_raw_cookie());
    // 403 + 429: rate limit wins, no retry.
    probe.saw_hard_fallback = true;
    assert!(!probe.should_retry_with_raw_cookie());
    probe.saw_hard_fallback = false;
    probe.saw_blocked = false;
    probe.needs_auth_slots = 1;
    // Identity mismatch: no raw retry.
    probe.saw_hard_fallback = false;
    probe.saw_mismatch = true;
    assert!(!probe.should_retry_with_raw_cookie());
    // No NeedsAuth evidence: no raw retry.
    probe.saw_mismatch = false;
    probe.needs_auth_slots = 0;
    assert!(!probe.should_retry_with_raw_cookie());
  }

  fn spec(name: &str, value: &str, domain: &str) -> crate::platform::ImportedCookieSpec {
    crate::platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: Some(3600),
    }
  }

  #[test]
  fn normalize_specs_domain_priority_and_newest_wins() {
    // Import list: later copy is newer and wins regardless of
    // domain rank (new import overrides old scope copies).
    let out = normalize_gemini_cookie_specs(vec![
      spec("SID", "root", ".google.com"),
      spec("SID", "newer-sub", ".gemini.google.com"),
    ]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].value, "newer-sub");
    // Export list: domain rank decides, an accounts-scope copy
    // enumerated last must not win.
    let out = normalize_gemini_export_specs(vec![
      spec("SID", "root", ".google.com"),
      spec("SID", "accounts", ".accounts.google.com"),
    ]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].value, "root");
    let out = normalize_gemini_export_specs(vec![
      spec("SID", "sub", ".gemini.google.com"),
      spec("SID", "root", ".google.com"),
    ]);
    assert_eq!(out[0].value, "root");
    // OSID collapses to the domain-rank winner on export/read
    // (never widened: winner domain kept), LSID likewise.
    let out = normalize_gemini_export_specs(vec![
      spec("OSID", "a", "accounts.google.com"),
      spec("OSID", "b", ".google.com"),
      spec("LSID", "l", "accounts.google.com"),
    ]);
    assert_eq!(out.len(), 2);
    let osid = out.iter().find(|c| c.name == "OSID").unwrap();
    assert_eq!(osid.value, "b");
    assert_eq!(osid.domain, ".google.com");
    assert!(out.iter().any(|c| c.name == "LSID" && c.domain == "accounts.google.com"));
    // Import normalization still keeps OSID per domain.
    let out = normalize_gemini_cookie_specs(vec![
      spec("OSID", "a", "accounts.google.com"),
      spec("OSID", "b", ".google.com"),
    ]);
    assert_eq!(out.len(), 2);
    // __Host-* kept per domain.
    let out = normalize_gemini_cookie_specs(vec![
      spec("__Host-GAPS", "a", "accounts.google.com"),
      spec("__Host-GAPS", "b", "gemini.google.com"),
    ]);
    assert_eq!(out.len(), 2);
  }

  #[test]
  fn export_specs_unify_android_double_scope() {
    // Android export double copy: .gemini.google.com + .google.com.
    let out = normalize_gemini_export_specs(vec![
      spec("__Secure-1PSID", "old", ".gemini.google.com"),
      spec("__Secure-1PSID", "new", ".google.com"),
      spec("OSID", "osid", ".gemini.google.com"),
      spec("__Host-1PLSID", "host", "gemini.google.com"),
    ]);
    assert_eq!(out.len(), 3);
    let psid = out.iter().find(|c| c.name == "__Secure-1PSID").unwrap();
    assert_eq!(psid.value, "new");
    assert_eq!(psid.domain, ".google.com");
    let osid = out.iter().find(|c| c.name == "OSID").unwrap();
    // Host-scoped: domain kept as exported, not widened.
    assert_eq!(osid.domain, ".gemini.google.com");
    let host = out.iter().find(|c| c.name == "__Host-1PLSID").unwrap();
    assert_eq!(host.domain, "gemini.google.com");
  }

  #[test]
  fn desktop_header_old_scope_enumerated_last_does_not_win() {
    // Desktop profile enumeration can list the .google.com copy
    // first and stale gemini/accounts copies after it; the
    // header must carry the domain-rank winner, not the last.
    let header = cookie_header_from_specs(
      vec![
        spec("__Secure-1PSIDTS", "new-ts", ".google.com"),
        spec("__Secure-1PSIDTS", "old-ts", ".accounts.google.com"),
        spec("__Secure-1PSIDTS", "older-ts", ".gemini.google.com"),
        spec("OSID", "osid-new", ".google.com"),
        spec("OSID", "osid-old", ".accounts.google.com"),
        spec("OSID", "osid-older", ".gemini.google.com"),
        spec("LSID", "lsid", "accounts.google.com"),
      ],
      true,
    );
    assert!(header.contains("__Secure-1PSIDTS=new-ts"), "{header}");
    assert!(!header.contains("old-ts"), "{header}");
    assert_eq!(header.matches("OSID=").count(), 1, "{header}");
    assert!(header.contains("OSID=osid-new"), "{header}");
    assert!(header.contains("LSID=lsid"), "{header}");
    // Non-Gemini headers keep spec order/duplicates untouched.
    let header = cookie_header_from_specs(
      vec![spec("a", "1", ".example.com"), spec("a", "2", ".sub.example.com")],
      false,
    );
    assert_eq!(header, "a=1; a=2");
  }

  #[test]
  fn rotation_writeback_expires_osid_lsid_other_scopes() {
    let out = expand_gemini_rotation_writeback(vec![
      spec("__Secure-1PSIDTS", "new-ts", ".google.com"),
      spec("OSID", "osid-new", "accounts.google.com"),
      spec("LSID", "lsid-new", "accounts.google.com"),
    ]);
    let live: Vec<_> = out
      .iter()
      .filter(|c| !c.value.is_empty())
      .map(|c| (c.name.as_str(), c.domain.as_str()))
      .collect();
    assert!(live.contains(&("__Secure-1PSIDTS", ".google.com")));
    assert!(live.contains(&("OSID", "accounts.google.com")));
    assert!(live.contains(&("LSID", "accounts.google.com")));
    for name in ["__Secure-1PSIDTS", "OSID", "LSID"] {
      for domain in [".gemini.google.com", "gemini.google.com", ".www.google.com"] {
        assert!(
          out.iter().any(|c| c.name == name
            && c.domain == domain
            && c.value.is_empty()
            && c.max_age_secs == Some(0)),
          "missing deletion {name} {domain}"
        );
      }
    }
    // OSID winner scope itself is never expired at its own path,
    // but the .google.com / .accounts copies are.
    assert!(!out.iter().any(|c| c.name == "OSID"
      && c.domain == "accounts.google.com"
      && c.path == "/"
      && c.value.is_empty()));
    assert!(out.iter().any(|c| c.name == "OSID"
      && c.domain == ".google.com"
      && c.value.is_empty()
      && c.max_age_secs == Some(0)));
    assert!(out.iter().any(|c| c.name == "LSID"
      && c.domain == ".accounts.google.com"
      && c.path == "/accounts"
      && c.value.is_empty()));
  }

  #[test]
  fn import_overwrite_drops_all_old_scopes() {
    // Simulates a fresh import list containing every scope copy:
    // after normalization only the newest .google.com value can
    // participate in verification; no old scope copy remains.
    let out = normalize_gemini_cookie_specs(vec![
      spec("__Secure-1PSID", "old-sub", ".gemini.google.com"),
      spec("__Secure-1PSID", "old-host", "google.com"),
      spec("__Secure-1PSID", "old-accounts", ".accounts.google.com"),
      spec("__Secure-1PSID", "new-import", ".google.com"),
      spec("__Secure-1PSIDTS", "old-ts", ".gemini.google.com"),
      spec("__Secure-1PSIDTS", "new-ts", ".google.com"),
    ]);
    assert_eq!(out.len(), 2);
    assert!(out.iter().all(|c| !c.value.starts_with("old")));
    // Rotation merge also newest-wins over duplicate TS scopes.
    let mut specs = vec![
      spec("__Secure-1PSIDTS", "old1", ".gemini.google.com"),
      spec("__Secure-1PSIDTS", "old2", ".google.com"),
    ];
    merge_rotated_ts_value_into_specs(&mut specs, "rotated-new");
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].value, "rotated-new");
    assert_eq!(specs[0].domain, ".google.com");
    // Header rotation merge replaces every old TS copy once.
    let merged = merge_rotated_cookie_header(
      "__Secure-1PSIDTS=old1; SID=x; __Secure-1PSIDTS=old2",
      "rotated-new",
    );
    assert_eq!(merged.matches("__Secure-1PSIDTS=").count(), 1);
    assert!(merged.contains("__Secure-1PSIDTS=rotated-new"));
  }

  #[test]
  fn shadow_ttl_expires_after_24h() {
    let now = 10 * GEMINI_SHADOW_TTL_MS;
    assert!(gemini_shadow_is_fresh(now - 1000, now));
    assert!(!gemini_shadow_is_fresh(now - GEMINI_SHADOW_TTL_MS, now));
    assert!(!gemini_shadow_is_fresh(0, now));
    // Expired file is cleared on load.
    let dir = std::env::temp_dir().join(format!("gemini_shadow_ttl_{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let base = "__Secure-1PSID=psid_ttl; __Secure-1PSIDTS=raw_ts";
    save_persisted_rotated_1psidts(&dir, base, "shadow_ts");
    let path = dir.join(GEMINI_ROTATED_COOKIE_FILE);
    let mut payload: PersistedGeminiRotatedCookie =
      serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    payload.updated_at_ms = now_ms_u64() - GEMINI_SHADOW_TTL_MS - 1000;
    std::fs::write(&path, serde_json::to_string(&payload).unwrap()).unwrap();
    assert_eq!(effective_cookie_header(&dir, base), base);
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn sapisid_hash_vector_and_header_set() {
    assert_eq!(
      sapisid_hash_authorization("fake-sapisid", "https://gemini.google.com", 1_700_000_000),
      "SAPISIDHASH 1700000000_2789cd22a1656c1bb14d3d13f709d25b4415b564"
    );
    let session = GeminiSessionInfo {
      snlm0e: "tok".to_string(),
      bl: "bl".to_string(),
      fsid: String::new(),
      email: None,
      display_name: None,
      avatar_url: None,
      cookie_header: "__Secure-1PSID=p; SAPISID=fake-sapisid; OSID=o".to_string(),
      auth_user: Some(2),
      ts_source: "webview",
    };
    let h = stream_headers(&session);
    for name in [
      "user-agent",
      "sec-ch-ua",
      "sec-ch-ua-mobile",
      "sec-ch-ua-platform",
      "accept",
      "accept-language",
      "sec-fetch-dest",
      "sec-fetch-mode",
      "sec-fetch-site",
      "referer",
      "authorization",
      "x-same-domain",
      "origin",
      "cookie",
    ] {
      assert!(h.contains_key(name), "missing header {name}");
    }
    assert_eq!(h.get("accept").unwrap(), "*/*");
    assert_eq!(
      h.get("referer").unwrap(),
      "https://gemini.google.com/u/2/app"
    );
    let ua = h.get("user-agent").unwrap().to_str().unwrap();
    assert!(ua.contains(&format!("Chrome/{GEMINI_CHROME_MAJOR}.")));
    assert!(h
      .get("sec-ch-ua")
      .unwrap()
      .to_str()
      .unwrap()
      .contains(&GEMINI_CHROME_MAJOR.to_string()));
    // No SAPISID -> no Authorization header at all.
    let mut bare = session.clone();
    bare.cookie_header = "__Secure-1PSID=p".to_string();
    assert!(!stream_headers(&bare).contains_key("authorization"));
  }

  #[test]
  fn redirect_path_classification_matrix() {
    use GeminiAppResponseClass as A;
    use GeminiStreamResponseClass as S;
    // Sign-in paths on accounts: NeedsAuth.
    for path in ["/ServiceLogin", "/signin", "/v3/signin", "/v3/signin/identifier"] {
      assert_eq!(classify_gemini_app_response(302, "accounts.google.com", path), A::NeedsAuth, "{path}");
      assert_eq!(classify_gemini_stream_response(302, "accounts.google.com", path), S::NeedsAuth, "{path}");
    }
    // Cookie-check / unknown accounts paths: fallback, keep cookie.
    for path in ["/CheckCookie", "/CookieMismatch", "/unknown", "/"] {
      assert_eq!(classify_gemini_app_response(302, "accounts.google.com", path), A::FallbackHttp, "{path}");
      assert_eq!(classify_gemini_stream_response(302, "accounts.google.com", path), S::Http, "{path}");
    }
    // 403/429 keep priority over sign-in landing.
    assert_eq!(classify_gemini_app_response(403, "accounts.google.com", "/ServiceLogin"), A::FallbackBlocked);
    assert_eq!(classify_gemini_stream_response(429, "accounts.google.com", "/ServiceLogin"), S::RateLimited);
    let base = url::Url::parse("https://gemini.google.com/app").unwrap();
    assert_eq!(
      redirect_host_path("https://accounts.google.com/CheckCookie?x=1", &base),
      ("accounts.google.com".to_string(), "/CheckCookie".to_string())
    );
  }

  #[test]
  fn rotate_throttle_and_pause_rules() {
    let now = 10_000_000u64;
    assert!(gemini_should_rotate(None, None, now, false));
    // Inside 480s: non-auth retry skipped; auth retry needs 30s.
    assert!(!gemini_should_rotate(Some(now - 1000), None, now, false));
    assert!(!gemini_should_rotate(Some(now - 1000), None, now, true));
    assert!(gemini_should_rotate(Some(now - 31_000), None, now, true));
    // After 480s: allowed.
    assert!(gemini_should_rotate(
      Some(now - GEMINI_ROTATE_INTERVAL_SECS * 1000),
      None,
      now,
      false
    ));
    // Live pause blocks even auth retry; expired pause does not.
    assert!(!gemini_should_rotate(None, Some(now + 60_000), now, true));
    assert!(gemini_should_rotate(None, Some(now - 1), now, false));
    assert!(!gemini_should_rotate(None, Some(u64::MAX), now, true));
  }

  #[test]
  fn parse_set_cookies_full_capture_newest_wins() {
    let mut h = HeaderMap::new();
    h.append(SET_COOKIE, HeaderValue::from_static("__Secure-1PSIDTS=old; Domain=.google.com; Path=/; Secure; HttpOnly"));
    h.append(SET_COOKIE, HeaderValue::from_static("OSID=osid-new; Domain=.google.com; Path=/; Secure"));
    h.append(SET_COOKIE, HeaderValue::from_static("__Secure-1PSIDTS=new; Domain=.google.com; Path=/; Secure; HttpOnly; SameSite=None"));
    h.append(SET_COOKIE, HeaderValue::from_static("PREF=dark; Domain=.google.com; Path=/"));
    h.append(SET_COOKIE, HeaderValue::from_static("SID=; Domain=.google.com; Path=/; Max-Age=0"));
    let specs = parse_set_cookies(&h, "accounts.google.com");
    assert_eq!(specs.len(), 3);
    let ts = specs.iter().find(|c| c.name == "__Secure-1PSIDTS").unwrap();
    assert_eq!(ts.value, "new");
    assert!(specs.iter().any(|c| c.name == "OSID" && c.value == "osid-new"));
    let sid = specs.iter().find(|c| c.name == "SID").unwrap();
    assert_eq!(sid.max_age_secs, Some(0));
    // Validation: non-google domain, __Secure- without Secure,
    // __Host- with Domain, past Expires, empty value.
    let mut h = HeaderMap::new();
    h.append(SET_COOKIE, HeaderValue::from_static("SID=x; Domain=.evil.example; Path=/"));
    h.append(SET_COOKIE, HeaderValue::from_static("__Secure-1PSID=x; Domain=.google.com; Path=/"));
    h.append(SET_COOKIE, HeaderValue::from_static("__Host-GAPS=x; Domain=.google.com; Path=/; Secure"));
    h.append(SET_COOKIE, HeaderValue::from_static("NID=x; Domain=.google.com; Path=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT"));
    h.append(SET_COOKIE, HeaderValue::from_static("AEC=; Domain=.google.com; Path=/"));
    let specs = parse_set_cookies(&h, "gemini.google.com");
    assert_eq!(specs.len(), 2);
    let nid = specs.iter().find(|c| c.name == "NID").unwrap();
    assert!(nid.max_age_secs.is_some_and(|n| n <= 0));
    let aec = specs.iter().find(|c| c.name == "AEC").unwrap();
    assert_eq!(aec.max_age_secs, Some(0));
  }

  #[test]
  fn set_cookie_queue_psid_and_generation_guard() {
    let uid = format!("acc-queue-{}", Uuid::new_v4().simple());
    let header_a = "__Secure-1PSID=psid-a; SID=1";
    let header_b = "__Secure-1PSID=psid-b; SID=2";
    queue_gemini_set_cookies(&uid, header_a, vec![spec("SID", "rotated", ".google.com")]);
    // Same login drains.
    assert_eq!(drain_gemini_set_cookies_for(&uid, header_a).len(), 1);
    // Replaced login discards.
    queue_gemini_set_cookies(&uid, header_a, vec![spec("SID", "rotated", ".google.com")]);
    assert!(drain_gemini_set_cookies_for(&uid, header_b).is_empty());
    // Generation bump (import/clear) discards.
    queue_gemini_set_cookies(&uid, header_a, vec![spec("SID", "rotated", ".google.com")]);
    clear_gemini_pending_set_cookies(&uid);
    assert!(drain_gemini_set_cookies_for(&uid, header_a).is_empty());
    // Pre-check merge into import specs, newest wins.
    let mut specs = vec![spec("__Secure-1PSID", "p", ".google.com"), spec("SID", "old", ".google.com")];
    merge_set_cookies_into_specs(&mut specs, vec![spec("SID", "new", ".accounts.google.com")]);
    assert_eq!(specs.iter().find(|c| c.name == "SID").unwrap().value, "new");
  }

  #[test]
  fn diag_reason_has_no_values_or_query() {
    let reason = gemini_diag_reason(
      "app",
      "blocked",
      403,
      "gemini.google.com",
      "/app?secret=1",
      Some(0),
      true,
      "rotated",
      "__Secure-1PSID=secret-value; OSID=osid-value; SAPISID=sap-value",
    );
    assert!(reason.len() <= 200);
    assert!(reason.contains("osid=1"));
    assert!(reason.contains("sapisid_hash=1"));
    assert!(reason.contains("path=/app"));
    assert!(!reason.contains("secret"));
    assert!(!reason.contains("osid-value"));
    assert!(!reason.contains("sap-value"));
  }

  #[test]
  fn gemini_definite_unsubmitted_whitelist() {
    let definite = [
      // Explicit 4xx rejections (408 excluded); 429 is definite:
      // rate-limited requests are rejected before generation.
      "Gemini 请求被 Google 安全验证拦截（HTTP 403），登录态已保留，请稍后重试",
      "Gemini 触发限流 (HTTP 429)，已自动停止重试，请稍后再试",
      "Gemini 接口返回异常状态 HTTP 400（gemini.google.com/x）",
      "Gemini 接口返回异常状态 HTTP 401（gemini.google.com/x）",
      "Gemini 接口返回异常状态 HTTP 404（gemini.google.com/x）",
      "Gemini 接口返回异常状态 HTTP 422（gemini.google.com/x）",
      // Gemini's own auth / rate-limit rejection messages.
      "Gemini 登录态已失效，请按说明重新导入最新 Cookie 登录",
      "Gemini 返回认证异常（会话已过期），请按说明重新导入 Cookie 登录",
      "Gemini 返回认证失效，请重新导入 Cookie",
      "Gemini 触发账号或 IP 限流，已熔断停止，请稍后再试",
      "Gemini 当前限流中，请稍后再试",
      // Connection never established.
      "发送 Gemini 请求失败: 网络连接失败，请检查代理或网络 (error sending request: client error (Connect): dns error: failed to lookup address information)",
      "发送 Gemini 请求失败: error sending request: client error (Connect): tcp connect error: Connection refused (os error 111)",
      "发送 Gemini 请求失败: tls handshake eof",
      "发送 Gemini 请求失败: 代理隧道不可用，请检查账号代理或系统代理节点 (tunnel error)",
      "发送 Gemini 请求失败: 代理认证失败 (HTTP 407)",
      // Pre-submit local failures.
      "Gemini 提交前 checkpoint 落盘失败，未发送: disk full",
      "Gemini 接口地址无效: relative URL without a base",
      "身份不一致：当前登录账号与绑定账号不同",
    ];
    for msg in definite {
      assert!(gemini_definite_unsubmitted(msg), "expected definite: {msg}");
    }
    let ambiguous = [
      // 408 / 5xx: server-side outcome unknown.
      "Gemini 接口返回异常状态 HTTP 408（gemini.google.com/x）",
      "Gemini 接口返回异常状态 HTTP 500（gemini.google.com/x）",
      "Gemini 接口返回异常状态 HTTP 502（gemini.google.com/x）",
      "Gemini 接口返回异常状态 HTTP 503（gemini.google.com/x）",
      // Timeout / reset / interrupted stream: may be accepted.
      "发送 Gemini 请求失败: 连接超时 (error sending request: operation timed out)",
      "发送 Gemini 请求失败: 请求发送失败（连接被重置），请确认 VPN/代理节点可访问目标站点后重试 (error sending request: connection reset by peer)",
      "接收 Gemini 流式响应中断: error decoding response body: connection closed",
      // Ambiguous markers win even when a definite hint is present.
      "接收 Gemini 流式响应中断: dns error",
      "发送 Gemini 请求失败: 连接超时 (HTTP 400)",
      // Empty reply / unknown RPC error after a 200 stream.
      "Gemini 未返回有效内容，请检查代理或重新导入 Cookie",
      "Gemini 返回服务错误码 1234",
      // A previous layer already judged it possibly-accepted.
      "Gemini 回复待确认，请同步回复",
      // Unknown wording is never definite.
      "Gemini 请求失败",
      "",
    ];
    for msg in ambiguous {
      assert!(!gemini_definite_unsubmitted(msg), "expected ambiguous: {msg}");
    }
  }

  #[test]
  fn gemini_receipt_merge_ids_only_fills_changed() {
    let mut receipt = GeminiReceipt {
      cid: None,
      rid: Some("r-old".to_string()),
      rcid: None,
      submitted_at_ms: 42,
      extra: Default::default(),
    };
    assert!(gemini_receipt_merge_ids(
      &mut receipt,
      Some("c-1"),
      Some("r-old"),
      Some("  ")
    ));
    assert_eq!(receipt.cid.as_deref(), Some("c-1"));
    assert_eq!(receipt.rcid, None);
    assert!(!gemini_receipt_merge_ids(
      &mut receipt,
      Some("c-1"),
      None,
      None
    ));
    assert!(gemini_receipt_merge_ids(
      &mut receipt,
      None,
      Some("r-new"),
      Some("rc-1")
    ));
    assert_eq!(receipt.rid.as_deref(), Some("r-new"));
    assert_eq!(receipt.rcid.as_deref(), Some("rc-1"));
    assert_eq!(receipt.submitted_at_ms, 42);
  }

  #[tokio::test]
  async fn gemini_gate_checkpoint_lifecycle() {
    use std::sync::Arc;
    let recorded: Arc<Mutex<Vec<GeminiSubmission>>> = Arc::new(Mutex::new(Vec::new()));
    let checkpoint = |submission: GeminiSubmission| -> futures_util::future::BoxFuture<
      '_,
      Result<(), String>,
    > {
      let recorded = recorded.clone();
      Box::pin(async move {
        recorded.lock().unwrap().push(submission);
        Ok(())
      })
    };
    let gate = GeminiSendGate::new(Some(&checkpoint));
    assert!(gate.gated());
    // Pre-POST: unconfirmed + bound ids persisted.
    gate.before_post("c-bound", "r-bound", "").await.unwrap();
    // Streamed frame echoes fresh ids: re-persisted once.
    gate.note_ids(Some("c-bound"), Some("r-new"), Some("rc-new")).await;
    gate.note_ids(Some("c-bound"), Some("r-new"), Some("rc-new")).await;
    // Ambiguous failure keeps the marker; definite clears it.
    gate.clear_if_definite("接收 Gemini 流式响应中断: connection closed").await;
    gate.clear_if_definite("Gemini 触发限流 (HTTP 429)").await;
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(recorded[0].unconfirmed);
    let first = recorded[0].receipt.as_ref().unwrap();
    assert_eq!(first.cid.as_deref(), Some("c-bound"));
    assert_eq!(first.rid.as_deref(), Some("r-bound"));
    assert_eq!(first.rcid, None);
    assert!(first.submitted_at_ms > 0);
    assert!(recorded[1].unconfirmed);
    let second = recorded[1].receipt.as_ref().unwrap();
    assert_eq!(second.rid.as_deref(), Some("r-new"));
    assert_eq!(second.rcid.as_deref(), Some("rc-new"));
    assert_eq!(second.submitted_at_ms, first.submitted_at_ms);
    assert!(!recorded[2].unconfirmed);
    assert!(recorded[2].receipt.is_none());
  }

  #[tokio::test]
  async fn gemini_gate_checkpoint_failure_aborts_before_post() {
    let checkpoint = |_submission: GeminiSubmission| -> futures_util::future::BoxFuture<
      '_,
      Result<(), String>,
    > { Box::pin(async move { Err("disk full".to_string()) }) };
    let gate = GeminiSendGate::new(Some(&checkpoint));
    let err = gate.before_post("", "", "").await.unwrap_err();
    assert!(err.contains("未发送"), "{err}");
    // The abort error itself is definite: nothing was POSTed.
    assert!(gemini_definite_unsubmitted(&err));
    // Legacy path: no checkpoint, no-op.
    let legacy = GeminiSendGate::new(None);
    assert!(!legacy.gated());
    legacy.before_post("c", "r", "rc").await.unwrap();
    legacy.note_ids(Some("c2"), None, None).await;
    legacy.clear_if_definite("Gemini 触发限流 (HTTP 429)").await;
  }

  #[tokio::test]
  async fn gemini_history_sync_never_resends() {
    let receipt = GeminiReceipt {
      cid: Some("c-1".to_string()),
      rid: Some("r-1".to_string()),
      rcid: Some("rc-1".to_string()),
      submitted_at_ms: 42,
      extra: Default::default(),
    };
    // No calibrated history interface yet: Failed (not NotReady,
    // so no auto-retry loop), and the copy says it never resends.
    match sync_gemini_reply_from_history(
      Path::new("/tmp"),
      "acc",
      None,
      "SID=x",
      None,
      None,
      &receipt,
    )
    .await
    {
      GeminiHistorySyncOutcome::Failed(msg) => assert!(msg.contains("不会重发"), "{msg}"),
      _ => panic!("expected Failed"),
    }
    let no_cid = GeminiReceipt { cid: None, ..receipt };
    match sync_gemini_reply_from_history(
      Path::new("/tmp"),
      "acc",
      None,
      "SID=x",
      None,
      None,
      &no_cid,
    )
    .await
    {
      GeminiHistorySyncOutcome::Failed(msg) => assert!(msg.contains("缺少"), "{msg}"),
      _ => panic!("expected Failed"),
    }
  }
}
