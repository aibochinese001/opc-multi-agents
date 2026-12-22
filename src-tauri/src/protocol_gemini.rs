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

pub fn classify_gemini_app_response(status: u16, final_host: &str) -> GeminiAppResponseClass {
  let host = final_host.to_ascii_lowercase();
  if status == 401 || host.contains("accounts.google.com") {
    GeminiAppResponseClass::NeedsAuth
  } else if status == 403 || host.contains("consent.google.com") || host.contains("sorry.google.com") {
    GeminiAppResponseClass::FallbackBlocked
  } else if status == 429 {
    GeminiAppResponseClass::FallbackRateLimited
  } else if !(200..300).contains(&status) {
    GeminiAppResponseClass::FallbackHttp
  } else {
    GeminiAppResponseClass::ProbeBody
  }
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
}

#[derive(Debug, Clone)]
struct CachedGeminiSession {
  cookie_fingerprint: String,
  proxy_key: String,
  auth_user: Option<u32>,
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
  let _ = std::fs::remove_file(profile_dir.join(GEMINI_ROTATED_COOKIE_FILE));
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
      "Gemini 登录态已失效，请在应用内网页重新登录，或按说明导入最新 Cookie".to_string(),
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
  let outcome = rotate_cookies_detailed(proxy_url, &effective_cookie).await;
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
      "缺少 Gemini 登录 Cookie（需包含 __Secure-1PSID），请在应用内网页登录，或按说明导入 Cookie".to_string(),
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
    sessions_map().lock().ok().and_then(|g| {
      g.get(account_uuid)
        .filter(|entry| {
          entry.cookie_fingerprint == fp
            && entry.proxy_key == proxy_key
            && entry.auth_user == auth_user
            && entry.fetched_at.elapsed() < GEMINI_SESSION_TTL
        })
        .cloned()
    })
  } else {
    None
  };

  if let Some(mut entry) = cached {
    let mut effective_cookie = if let Some(ref ts) = entry.rotated_1psidts {
      merge_rotated_cookie_header(cookie_header, ts)
    } else {
      effective_cookie_header(profile_dir, cookie_header)
    };
    if now_secs_u64().saturating_sub(entry.last_rotate_ms / 1000) >= GEMINI_ROTATE_INTERVAL_SECS {
      match rotate_cookies_detailed(proxy_url, &effective_cookie).await {
        GeminiRotateOutcome::Rotated(new_ts) => {
          save_persisted_rotated_1psidts(profile_dir, cookie_header, &new_ts);
          effective_cookie = merge_rotated_cookie_header(cookie_header, &new_ts);
          if let Ok(mut guard) = sessions_map().lock() {
            if let Some(cur) = guard.get_mut(account_uuid) {
              cur.rotated_1psidts = Some(new_ts);
              cur.last_rotate_ms = now_ms;
              cur.info.cookie_header = effective_cookie.clone();
            }
          }
        }
        GeminiRotateOutcome::AuthFailed(_) => {
          // Auxiliary rotate rejected: keep the cached session, /app is
          // the authority on login state.
          set_keepalive_pause(account_uuid, now_ms.saturating_add(GEMINI_429_BACKOFF_MS));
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
    match classify_gemini_slot_identity(bound_email.as_deref(), entry.info.email.as_deref()) {
      GeminiSlotIdentity::Match => {}
      GeminiSlotIdentity::Mismatch => {
        return ProtocolOutcome::FallbackWebView(format!(
          "{GEMINI_IDENTITY_MISMATCH_PREFIX}当前登录的是其他 Google 账号，与该账号绑定的目标账号不同；已保留原登录态，未标记登出，请切换到目标账号或重新导入目标账号 Cookie"
        ));
      }
      GeminiSlotIdentity::Unconfirmed => {
        // A bound identity exists but the cached session carries no
        // readable identity: never send on an unconfirmed slot.
        return ProtocolOutcome::FallbackWebView(
          "Gemini 页面可用但未能确认账号身份，已保留原登录态，请在应用内打开 Gemini 页面确认".to_string(),
        );
      }
    }
    entry.info.cookie_header = effective_cookie;
    return ProtocolOutcome::Ok(entry.info);
  }

  let mut effective_cookie = effective_cookie_header(profile_dir, cookie_header);
  match rotate_cookies_detailed(proxy_url, &effective_cookie).await {
    GeminiRotateOutcome::Rotated(new_ts) => {
      save_persisted_rotated_1psidts(profile_dir, cookie_header, &new_ts);
      effective_cookie = merge_rotated_cookie_header(cookie_header, &new_ts);
    }
    GeminiRotateOutcome::AuthFailed(_) => {
      // Do not veto the import on the auxiliary RotateCookies call;
      // fall through and let GET /app decide.
      set_keepalive_pause(account_uuid, now_ms_u64().saturating_add(GEMINI_429_BACKOFF_MS));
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
  let mut found: Option<(String, Option<u32>)> = None;
  let mut found_emails: Vec<String> = Vec::new();
  let mut saw_mismatch = false;
  let mut saw_fallback: Option<String> = None;
  let mut needs_auth_slots = 0usize;
  let mut last_diag = String::new();
  for cand_slot in candidates {
    let cand = Some(cand_slot);
    let app_url = gemini_app_url(cand);
    let first_attempt = client
      .get(&app_url)
      .headers(base_headers(&effective_cookie, &app_url))
      .send()
      .await;
    let resp = match first_attempt {
      Ok(r) => r,
      Err(first_err) => {
        let retry = match build_fresh_protocol_http_client_http1(proxy_url, 25) {
          Ok(fresh) => {
            fresh
              .get(&app_url)
              .headers(base_headers(&effective_cookie, &app_url))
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
            saw_fallback = Some(format!(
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
    match classify_gemini_app_response(status, &final_host) {
      GeminiAppResponseClass::NeedsAuth => {
        // One slot 401/accounts redirect is not conclusive: the
        // bound account may live in another /u/N slot. Keep scanning;
        // NeedsAuth only when every slot is conclusively signed out.
        needs_auth_slots += 1;
        continue;
      }
      GeminiAppResponseClass::FallbackBlocked => {
        saw_fallback = Some(format!(
          "Gemini 校验在访问 /app 页面时被 Google 安全验证拦截（HTTP {status}，{final_host}），Cookie 已导入保留，请稍后重试校验或在应用内打开 Gemini 完成验证后再试"
        ));
        continue;
      }
      GeminiAppResponseClass::FallbackRateLimited => {
        saw_fallback = Some(
          "Gemini 当前触发频控 (HTTP 429)，已熔断请求，请稍后再试或检查固定代理 IP".to_string(),
        );
        continue;
      }
      GeminiAppResponseClass::FallbackHttp => {
        saw_fallback = Some(format!("访问 Gemini 页面失败 (HTTP {status})"));
        continue;
      }
      GeminiAppResponseClass::ProbeBody => {}
    }
    let html = match resp.text().await {
      Ok(t) => t,
      Err(err) => {
        saw_fallback = Some(format!("读取 Gemini 页面响应失败: {err}"));
        continue;
      }
    };
    if classify_gemini_app_body(extract_str_token(&html, "SNlM0e").is_some())
      == GeminiAppBodyClass::Found
    {
      let slot_email = extract_str_token(&html, "oPEP7c").filter(|e| e.contains('@'));
      match classify_gemini_slot_identity(bound_email.as_deref(), slot_email.as_deref()) {
        GeminiSlotIdentity::Match => {
          if let Some(e) = normalize_identity_email(slot_email.as_deref()) {
            if !found_emails.contains(&e) {
              found_emails.push(e);
            }
          }
          if bound_email.is_some() {
            found = Some((html, cand));
            break;
          }
          // No binding yet: keep scanning so a multi-account cookie
          // with several usable identities is not silently bound to
          // the default slot. Single identity binds below.
          if found.is_none() {
            found = Some((html, cand));
          }
          continue;
        }
        GeminiSlotIdentity::Mismatch => {
          saw_mismatch = true;
          continue;
        }
        GeminiSlotIdentity::Unconfirmed => {
          saw_fallback = Some(
            "Gemini 页面可用但未能确认账号身份，已保留原登录态，请在应用内打开 Gemini 页面确认".to_string(),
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
    last_diag = format!(
      "slot={cand:?} status={status} final={final_url} html_len={} markers=[{markers}]",
      html.len()
    );
    eprintln!("[gemini] /app 200 without SNlM0e: {last_diag}");
  }
  if bound_email.is_none() && found_emails.len() > 1 {
    return ProtocolOutcome::FallbackWebView(format!(
      "{GEMINI_IDENTITY_MISMATCH_PREFIX}检测到多个可用的 Google 账号，尚未绑定目标账号；请先在应用内打开目标账号页面确认身份，避免串号"
    ));
  }
  let Some((html, probed_auth_user)) = found else {
    if saw_mismatch {
      return ProtocolOutcome::FallbackWebView(format!(
        "{GEMINI_IDENTITY_MISMATCH_PREFIX}当前登录的是其他 Google 账号，与该账号绑定的目标账号不同；已保留原登录态，未标记登出，请切换到目标账号或重新导入目标账号 Cookie"
      ));
    }
    if let Some(fallback) = saw_fallback {
      return ProtocolOutcome::FallbackWebView(fallback);
    }
    if needs_auth_slots > 0 && last_diag.is_empty() {
      invalidate_account_caches(account_uuid);
      return ProtocolOutcome::NeedsAuth(
        "Gemini 登录态已失效，请在应用内网页重新登录，或按说明导入最新 Cookie".to_string(),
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
  if let Some(psid) = extract_cookie_value(&effective_cookie, "__Secure-1PSID") {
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

  let rotated_1psidts = extract_cookie_value(&effective_cookie, "__Secure-1PSIDTS");
  let info = GeminiSessionInfo {
    snlm0e,
    bl,
    fsid,
    email,
    display_name,
    avatar_url,
    cookie_header: effective_cookie,
    auth_user,
  };

  if let Ok(mut guard) = sessions_map().lock() {
    guard.insert(
      account_uuid.to_string(),
      CachedGeminiSession {
        cookie_fingerprint: fp,
        proxy_key,
        auth_user,
        info: info.clone(),
        rotated_1psidts,
        last_rotate_ms: now_ms,
        fetched_at: Instant::now(),
      },
    );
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

async fn upload_attachment(
  client: &reqwest::Client,
  cookie_header: &str,
  att: &DirectUploadAttachment,
) -> Result<(String, String), String> {
  let bytes = read_attachment_bytes(att)?;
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
    .map_err(|e| format!("上传附件「{}」到 Gemini 失败: {}", att.name, format_reqwest_error(&e)))?;
  let status = resp.status().as_u16();
  let txt = resp
    .text()
    .await
    .map_err(|e| format!("读取 Gemini 上传回执失败: {e}"))?;
  if !(200..300).contains(&status) {
    return Err(format!("Gemini 附件上传失败 (HTTP {status})"));
  }
  let file_id = txt.trim().to_string();
  if file_id.is_empty() {
    return Err(format!("Gemini 未返回附件「{}」的文件凭证", att.name));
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

/// Send with the account's bound Google identity threaded through
/// session resolution: a usable session for a different account (or
/// an unconfirmable one) fails safe instead of sending as the wrong
/// account. Callers that know the account record must use this.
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
  let session = match resolve_session_info_with_identity(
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
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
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
  let f_req = json!([null, inner_payload]).to_string();

  let req_id = GEMINI_REQ_COUNTER.fetch_add(100_000, Ordering::Relaxed) % 9_000_000 + 100_000;
  let generate_url = gemini_generate_url(session.auth_user);
  let mut url = match url::Url::parse(&generate_url) {
    Ok(u) => u,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Gemini 接口地址无效: {e}")),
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
      return ProtocolOutcome::FallbackWebView(format!(
        "发送 Gemini 请求失败: {}",
        format_reqwest_error(&err)
      ));
    }
  };

  let status = resp.status().as_u16();
  let final_host = resp
    .url()
    .host_str()
    .map(|x| x.to_ascii_lowercase())
    .unwrap_or_default();
  if status == 403 {
    // A 403 is a risk/interstitial block, not proof of logout: keep
    // the session as pending-verification, never mark logged out.
    return ProtocolOutcome::FallbackWebView(
      "Gemini 请求被 Google 安全验证拦截（HTTP 403），登录态已保留，请稍后重试或在应用内打开 Gemini 完成验证".to_string(),
    );
  }
  if status == 401 || final_host.contains("accounts.google.com") {
    invalidate_account_caches(account_uuid);
    return ProtocolOutcome::NeedsAuth(
      "Gemini 登录态已失效，请在应用内网页重新登录，或按说明导入最新 Cookie".to_string(),
    );
  }
  if status == 429 {
    return ProtocolOutcome::FallbackWebView(
      "Gemini 触发限流 (HTTP 429)，已自动停止重试，请稍后再试".to_string(),
    );
  }
  if !(200..300).contains(&status) {
    return ProtocolOutcome::FallbackWebView(format!("Gemini 接口返回异常状态 HTTP {status}"));
  }

  let mut full_raw = String::new();
  let mut last_emitted = String::new();
  loop {
    let chunk = match resp.chunk().await {
      Ok(Some(c)) => c,
      Ok(None) => break,
      Err(err) => {
        return ProtocolOutcome::FallbackWebView(format!(
          "接收 Gemini 流式响应中断: {}",
          format_reqwest_error(&err)
        ));
      }
    };
    full_raw.push_str(&String::from_utf8_lossy(&chunk));
    let cur = parse_stream_generate_frames(&full_raw);
    if cur.auth_error {
      invalidate_account_caches(account_uuid);
      return ProtocolOutcome::NeedsAuth(
        "Gemini 返回认证异常（会话已过期），请在应用内网页重新登录，或按说明重新导入 Cookie".to_string(),
      );
    }
    if cur.rate_limited {
      return ProtocolOutcome::FallbackWebView(
        "Gemini 触发账号或 IP 限流，已熔断停止，请稍后再试".to_string(),
      );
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
    invalidate_account_caches(account_uuid);
    return ProtocolOutcome::NeedsAuth(
      "Gemini 返回认证失效，请重新导入 Cookie".to_string(),
    );
  }
  if final_parsed.rate_limited {
    return ProtocolOutcome::FallbackWebView(
      "Gemini 当前限流中，请稍后再试".to_string(),
    );
  }
  let final_text = final_parsed
    .text
    .or(final_parsed.thought)
    .unwrap_or_default();
  if final_text.trim().is_empty() && final_parsed.media.is_empty() {
    if let Some(code) = final_parsed.rpc_error_code {
      return ProtocolOutcome::FallbackWebView(format!("Gemini 返回服务错误码 {code}"));
    }
    return ProtocolOutcome::FallbackWebView(
      "Gemini 未返回有效内容，请检查代理或重新导入 Cookie".to_string(),
    );
  }

  let mut media = final_parsed.media;
  let md_media = extract_markdown_media(&final_text);
  for m in md_media {
    if !media.iter().any(|existing| existing.url == m.url) {
      media.push(m);
    }
  }

  let thread_url = format_thread_state(
    final_parsed.cid.as_deref().unwrap_or(&cid),
    final_parsed.rid.as_deref().unwrap_or(&rid),
    final_parsed.rcid.as_deref().unwrap_or(&rcid),
  );

  ProtocolOutcome::Ok(ProtocolReply {
    text: final_text,
    media,
    thread_url,
  })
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
    let info = GeminiSessionInfo {
      snlm0e: "token".to_string(),
      bl: GEMINI_DEFAULT_BL.to_string(),
      fsid: String::new(),
      email: email.map(str::to_string),
      display_name: None,
      avatar_url: None,
      cookie_header: cookie_header.to_string(),
      auth_user: None,
    };
    sessions_map().lock().unwrap().insert(
      account_uuid.to_string(),
      CachedGeminiSession {
        cookie_fingerprint: cookie_fingerprint(cookie_header),
        proxy_key: String::new(),
        auth_user: None,
        info,
        rotated_1psidts: None,
        last_rotate_ms: now_ms_u64(),
        fetched_at: Instant::now(),
      },
    );
  }

  #[tokio::test]
  async fn identity_bound_send_session_rejects_mismatch_and_unconfirmed() {
    let dir = std::env::temp_dir().join(format!("gemini_identity_test_{}", Uuid::new_v4().simple()));
    let cookie = "__Secure-1PSID=fake-psid; __Secure-1PSIDTS=fake-ts";

    // Cached session belongs to a different Google account than the
    // binding: fail safe, never send as the wrong account.
    let mismatch_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session(&mismatch_uuid, cookie, Some("other@example.com"));
    match resolve_session_info_with_identity(
      &dir,
      &mismatch_uuid,
      None,
      cookie,
      false,
      Some("target@example.com"),
      Some(2),
    )
    .await
    {
      ProtocolOutcome::FallbackWebView(msg) => {
        assert!(is_gemini_identity_mismatch_msg(&msg), "{msg}");
      }
      _ => panic!("mismatched identity must not resolve a send session"),
    }
    // The identity-bound send entry surfaces the same safe error.
    match send_and_stream_reply_with_identity(
      &dir,
      &mismatch_uuid,
      None,
      cookie,
      "hello",
      &[],
      None,
      None,
      Some("target@example.com"),
      Some(2),
    )
    .await
    {
      ProtocolOutcome::FallbackWebView(msg) => {
        assert!(is_gemini_identity_mismatch_msg(&msg), "{msg}");
      }
      _ => panic!("mismatched identity must not send"),
    }

    // Bound identity but cached session identity unreadable:
    // unconfirmed slots must not send either.
    let unconfirmed_uuid = format!("acc-{}", Uuid::new_v4().simple());
    seed_cached_gemini_session(&unconfirmed_uuid, cookie, None);
    match resolve_session_info_with_identity(
      &dir,
      &unconfirmed_uuid,
      None,
      cookie,
      false,
      Some("target@example.com"),
      Some(2),
    )
    .await
    {
      ProtocolOutcome::FallbackWebView(msg) => {
        assert!(msg.contains("未能确认账号身份"), "{msg}");
      }
      _ => panic!("unconfirmed identity must not resolve a send session"),
    }

    // Matching identity resolves normally.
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

    for uuid in [&mismatch_uuid, &unconfirmed_uuid, &match_uuid] {
      sessions_map().lock().unwrap().remove(uuid);
    }
    let _ = std::fs::remove_dir_all(&dir);
  }
}
