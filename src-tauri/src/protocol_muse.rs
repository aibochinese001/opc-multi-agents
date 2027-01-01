use crate::protocol_client::{
  build_fresh_protocol_http_client, build_protocol_http_client, classify_media_kind,
  evict_protocol_http_client, fetch_media_as_data_url, format_reqwest_error,
  DirectUploadAttachment, ProtocolOutcome, ProtocolReply, SubmissionCheckpoint,
};
use crate::storage::{
  DirectApprovalOption, DirectApprovalRequest, GroupMediaAttachment, MuseReceipt, QuotaDetail,
};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

const MUSE_ORIGIN: &str = "https://muse.ai";
const DEFAULT_MUSE_NOISE_WS: &str = "wss://hatch.metaaivm.com/v1/noise";
const DEFAULT_MUSE_SUB_ACTION_ID: &str = "40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63";
const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const MAX_NOISE_CHUNK: usize = 60_000;
const MUSE_FS_CHUNK_BYTES: usize = 262_144;
const MUSE_INLINE_SINGLE_IMAGE_MAX: usize = 2 * 1024 * 1024;
const MUSE_INLINE_TOTAL_IMAGE_MAX: usize = 3 * 1024 * 1024;
const MUSE_SINGLE_WRITE_FALLBACK_MAX: usize = 8 * 1024 * 1024;
#[cfg_attr(not(desktop), allow(dead_code))]
const MUSE_MAX_LOCAL_STREAM_BYTES: u64 = 200 * 1024 * 1024;
const CREDS_CACHE_TTL: Duration = Duration::from_secs(900);
const SERVICE_DAEMON: u64 = 0;
const SERVICE_SENTINEL: u64 = 1;

static MUSE_CREDS_CACHE: OnceLock<Mutex<HashMap<String, (MuseGatewayCreds, Instant)>>> = OnceLock::new();
/// Last vmType that successfully leased, keyed by the creds cache key
/// (hash of cookie + proxy), so repeat leases try one type instead of both.
static MUSE_VM_TYPE_PREF: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
/// Per-key async locks so concurrent callers for the same account share one
/// lease attempt (singleflight) instead of stampeding lease-vm.
static MUSE_CREDS_INFLIGHT: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
  OnceLock::new();
/// Desktop-only gate: at most 3 concurrent Muse VM leases, so a group chat
/// with many Muse members cannot burst lease-vm/wake requests. Mobile is
/// unchanged (no gate).
#[cfg(desktop)]
static MUSE_LEASE_GATE: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
static MUSE_SUB_ACTION_ID: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static MUSE_SIDE_CHAT_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn side_chat_cache() -> &'static Mutex<HashMap<String, String>> {
  MUSE_SIDE_CHAT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn muse_history_path_with_limit(session_id: Option<&str>, limit: usize) -> String {
  let limit_str = limit.max(1).to_string();
  match session_id.map(str::trim).filter(|s| !s.is_empty()) {
    Some(sid) => {
      let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("limit", &limit_str)
        .append_pair("session_id", sid)
        .finish();
      format!("/chat/history?{encoded}")
    }
    None => format!("/chat/history?limit={limit_str}"),
  }
}

fn muse_history_path(session_id: Option<&str>) -> String {
  muse_history_path_with_limit(session_id, 15)
}

fn unwrap_muse_api_result(val: &Value) -> Result<&Value, String> {
  if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
    let err = format_muse_fs_error_detail(val);
    return Err(if err.is_empty() {
      "Muse API 返回 ok=false".to_string()
    } else {
      err
    });
  }
  Ok(val.get("result").unwrap_or(val))
}

fn extract_muse_session_id(val: &Value) -> Option<String> {
  let candidates = [
    Some(val),
    val.get("result"),
    val.get("data"),
    val.get("session"),
    val.get("result").and_then(|r| r.get("session")),
    val.get("result").and_then(|r| r.get("data")),
  ];
  for obj in candidates.into_iter().flatten() {
    if let Some(sid) = obj
      .get("session_id")
      .or_else(|| obj.get("id"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      return Some(sid.to_string());
    }
  }
  None
}

async fn ensure_side_chat_session(
  conn: &mut MuseNoiseConn,
  account_uuid: &str,
  title: &str,
) -> Result<String, String> {
  let clean_uuid = account_uuid.trim().to_ascii_lowercase();
  let clean_title = title.trim();
  let cache_key = format!("{clean_uuid}::{clean_title}");
  if let Ok(map) = side_chat_cache().lock() {
    if let Some(sid) = map.get(&cache_key) {
      if !sid.is_empty() {
        return Ok(sid.clone());
      }
    }
  }

  if let Ok((st, list_val)) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(12))
    .await
  {
    if (200..300).contains(&st) {
      if let Ok(root) = unwrap_muse_api_result(&list_val) {
        let rows = root
          .get("sessions")
          .or_else(|| root.get("data").and_then(|d| d.get("sessions")))
          .and_then(|v| v.as_array())
          .or_else(|| root.as_array());
        if let Some(items) = rows {
          if let Some(found) = items.iter().find(|row| {
            let is_archived = row.get("archived").and_then(|v| v.as_bool()) == Some(true);
            let is_deleted = row.get("deleted").and_then(|v| v.as_bool()) == Some(true);
            !is_archived
              && !is_deleted
              && row
                .get("title")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.trim() == clean_title)
          }) {
            if let Some(sid) = extract_muse_session_id(found) {
              if let Ok(mut map) = side_chat_cache().lock() {
                map.insert(cache_key, sid.clone());
              }
              return Ok(sid);
            }
          }
        }
      }
    }
  }

  let start_body = serde_json::json!({
    "method": "/api/session/start",
    "params": {
      "origin": "fresh",
      "lifecycle": "persistent"
    }
  })
  .to_string();
  let (st, start_val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/session/start",
      start_body.as_bytes(),
      Duration::from_secs(15),
    )
    .await?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&start_val);
    return Err(if detail.is_empty() {
      format!("创建 Muse 旁聊会话失败 (HTTP {st})")
    } else {
      format!("创建 Muse 旁聊会话失败 (HTTP {st}): {detail}")
    });
  }
  let _ = unwrap_muse_api_result(&start_val)
    .map_err(|detail| format!("创建 Muse 旁聊会话失败: {detail}"))?;
  let sid = extract_muse_session_id(&start_val).ok_or_else(|| {
    let snippet: String = start_val.to_string().chars().take(200).collect();
    format!("Muse /session/start 未返回 session_id: {snippet}")
  })?;

  if !clean_title.is_empty() {
    let rename_body = serde_json::json!({
      "session_id": sid,
      "title": clean_title,
    })
    .to_string();
    let _ = conn
      .unary_json(
        SERVICE_DAEMON,
        "POST",
        "/session/rename",
        rename_body.as_bytes(),
        Duration::from_secs(8),
      )
      .await;
  }

  if let Ok(mut map) = side_chat_cache().lock() {
    map.insert(cache_key, sid.clone());
  }
  Ok(sid)
}

#[derive(Debug, Clone)]
pub struct MuseAccountStatus {
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

#[derive(Debug, Clone)]
pub struct MuseGatewayCreds {
  pub vm_id: String,
  pub vm_name: String,
  pub gateway_url: String,
  pub auth_token: String,
  pub notary_token: Option<String>,
}

fn muse_creds_cache_key(cookie_header: &str, proxy_url: Option<&url::Url>) -> String {
  let mut hasher = Sha256::new();
  hasher.update(cookie_header.as_bytes());
  hasher.update(b"|");
  hasher.update(proxy_url.map(|u| u.as_str()).unwrap_or("").as_bytes());
  let digest = hasher.finalize();
  digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn resolve_noise_ws_url(gateway_url: &str) -> url::Url {
  let trimmed = gateway_url.trim();
  if !trimmed.is_empty() {
    let normalized = if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
      trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
      format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
      format!("ws://{rest}")
    } else if trimmed.contains('.') {
      format!("wss://{trimmed}")
    } else {
      String::new()
    };
    if let Ok(mut parsed) = url::Url::parse(&normalized) {
      if let Some(host) = parsed.host_str() {
        // Normalise: a trailing root dot or stray case is fine for DNS,
        // but empty labels / underscores make getaddrinfo fail with
        // "No address associated with hostname" on Android, so such a
        // gateway value must fall back to the default host instead of
        // being dialled verbatim.
        let low = host.trim_end_matches('.').to_ascii_lowercase();
        let labels_ok = !low.is_empty()
          && low
            .split('.')
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        let is_public_gateway = labels_ok
          && (low == "hatch.metaaivm.com"
            || low.ends_with(".metaaivm.com")
            || low.ends_with(".muse.ai")
            || low.ends_with(".meta.ai"));
        if is_public_gateway {
          let _ = parsed.set_host(Some(&low));
          let _ = parsed.set_username("");
          let _ = parsed.set_password(None);
          parsed.set_fragment(None);
          let cur_path = parsed.path().trim_end_matches('/');
          if cur_path.is_empty() || !cur_path.ends_with("/v1/noise") {
            parsed.set_path("/v1/noise");
          }
          parsed.set_query(None);
          return parsed;
        }
      }
    }
  }
  url::Url::parse(DEFAULT_MUSE_NOISE_WS).unwrap()
}


/// A Muse session cookie name: the protocol client only talks to
/// muse.ai, so a header/spec set with no session-like cookie is
/// incomplete (sync/read dropped it), not proof of expiry.
pub fn is_muse_key_cookie_name(name: &str) -> bool {
  let n = name.trim().to_ascii_lowercase();
  !n.is_empty()
    && (n.contains("session")
      || n.contains("auth")
      || n.contains("token")
      || n.starts_with("__secure-")
      || n.starts_with("__host-"))
}

pub fn has_muse_key_cookie(cookie_header: &str) -> bool {
  cookie_header.split(';').any(|seg| {
    seg.trim().split_once('=').is_some_and(|(k, v)| {
      is_muse_key_cookie_name(k) && !v.trim().is_empty()
    })
  })
}

fn muse_domain_ok(domain: &str) -> bool {
  let d = domain.trim().trim_start_matches('.').to_ascii_lowercase();
  d.is_empty() || d == "muse.ai" || d.ends_with(".muse.ai")
}

/// Specs -> muse.ai-only, same-name deduped like Gemini: domain
/// rank wins (host-only muse.ai > .muse.ai > blank > subdomain),
/// because enumeration order is scope order and a stale copy listed
/// last must not win; within one rank the newest (last) wins. This
/// is the mobile same-name dedupe path too.
pub fn normalize_muse_cookie_specs(
  specs: Vec<crate::platform::ImportedCookieSpec>,
) -> Vec<crate::platform::ImportedCookieSpec> {
  fn rank(domain: &str) -> u8 {
    let raw = domain.trim().to_ascii_lowercase();
    let d = raw.trim_start_matches('.');
    if d == "muse.ai" && !raw.starts_with('.') {
      3
    } else if d == "muse.ai" {
      2
    } else if d.is_empty() {
      1
    } else {
      0
    }
  }
  let mut out: Vec<crate::platform::ImportedCookieSpec> = Vec::new();
  for c in specs {
    if c.name.trim().is_empty() || c.value.trim().is_empty() || !muse_domain_ok(&c.domain) {
      continue;
    }
    if let Some(existing) = out.iter_mut().find(|x| x.name == c.name.trim()) {
      if rank(&c.domain) >= rank(&existing.domain) {
        *existing = c;
      }
    } else {
      out.push(c);
    }
  }
  out
}

pub fn muse_specs_have_key_cookie(specs: &[crate::platform::ImportedCookieSpec]) -> bool {
  specs.iter().any(|c| {
    muse_domain_ok(&c.domain)
      && is_muse_key_cookie_name(&c.name)
      && !c.value.trim().is_empty()
  })
}

/// Header cleaning: drop empties/malformed, same-name newest wins.
/// Domain filtering happens at spec level (normalize_muse_cookie_specs
/// / muse.ai-only reads); a bare header carries no domains.
pub fn sanitize_muse_cookie_header(raw: &str) -> String {
  let mut order: Vec<String> = Vec::new();
  let mut values: HashMap<String, String> = HashMap::new();
  for seg in raw.split(';') {
    let Some((k, v)) = seg.trim().split_once('=') else { continue };
    let name = k.trim();
    if name.is_empty()
      || v.trim().is_empty()
      || !name.chars().all(|c| c.is_ascii_graphic() && c != '=' && c != ';')
    {
      continue;
    }
    if !values.contains_key(name) {
      order.push(name.to_string());
    }
    values.insert(name.to_string(), v.trim().to_string());
  }
  order
    .iter()
    .map(|n| format!("{n}={}", values[n]))
    .collect::<Vec<_>>()
    .join("; ")
}

/// 403 is a block/challenge, never proof the login expired; only a
/// conclusive 401 (or explicit ok=false from auth/check) is NeedsAuth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MuseAuthClass {
  Ok,
  NeedsAuth,
  Blocked,
}

pub fn classify_muse_auth_http(status: u16, ok_flag: Option<bool>) -> MuseAuthClass {
  match status {
    401 => MuseAuthClass::NeedsAuth,
    403 => MuseAuthClass::Blocked,
    200..=299 => match ok_flag {
      Some(true) => MuseAuthClass::Ok,
      Some(false) => MuseAuthClass::NeedsAuth,
      None => MuseAuthClass::Blocked,
    },
    _ => MuseAuthClass::Blocked,
  }
}

fn muse_headers(cookie_header: &str) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if let Ok(v) = reqwest::header::HeaderValue::from_str(&sanitize_muse_cookie_header(cookie_header)) {
    h.insert(reqwest::header::COOKIE, v);
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static(MUSE_ORIGIN),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://muse.ai/"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua"),
    reqwest::header::HeaderValue::from_static("\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\""),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua-mobile"),
    reqwest::header::HeaderValue::from_static("?0"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua-platform"),
    reqwest::header::HeaderValue::from_static("\"macOS\""),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-site"),
    reqwest::header::HeaderValue::from_static("same-origin"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-mode"),
    reqwest::header::HeaderValue::from_static("cors"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-dest"),
    reqwest::header::HeaderValue::from_static("empty"),
  );
  h
}

/// Parse one Set-Cookie response header into an importable spec.
/// Only muse.ai-scoped cookies are accepted (the protocol client
/// only talks to muse.ai). Deletion directives (Max-Age<=0 or an
/// Expires in the past) are preserved as max_age_secs=Some(0) so the
/// writeback path expires the local cookie instead of resurrecting
/// it. Returns None for foreign domains / malformed lines.
pub fn parse_muse_set_cookie(
  raw: &str,
  now_secs: i64,
) -> Option<crate::platform::ImportedCookieSpec> {
  let mut parts = raw.split(';');
  let first = parts.next()?.trim();
  let (name_raw, val_raw) = first.split_once('=')?;
  let name = name_raw.trim().to_string();
  let value = val_raw.trim().to_string();
  if name.is_empty() {
    return None;
  }
  let mut domain = "muse.ai".to_string();
  let mut path = "/".to_string();
  let mut secure = false;
  let mut http_only = false;
  let mut same_site = None;
  let mut max_age_secs: Option<i64> = None;
  for attr in parts {
    let a = attr.trim();
    if a.is_empty() {
      continue;
    }
    if let Some((k, v)) = a.split_once('=') {
      let val = v.trim();
      match k.trim().to_ascii_lowercase().as_str() {
        "domain" => {
          let clean = val.trim_start_matches('.').to_ascii_lowercase();
          if clean == "muse.ai" || clean.ends_with(".muse.ai") {
            domain = if val.starts_with('.') {
              format!(".{clean}")
            } else {
              clean
            };
          } else {
            return None;
          }
        }
        "path" => {
          if !val.is_empty() {
            path = val.to_string();
          }
        }
        "max-age" => {
          if let Ok(n) = val.parse::<i64>() {
            max_age_secs = Some(n.max(0));
          }
        }
        "expires" => {
          if max_age_secs.is_none() {
            if let Some(exp) = crate::platform::parse_http_cookie_expires_utc_secs(val) {
              max_age_secs = Some((exp - now_secs).max(0));
            }
          }
        }
        "samesite" => {
          same_site = match val.to_ascii_lowercase().as_str() {
            "lax" => Some("lax".to_string()),
            "strict" => Some("strict".to_string()),
            "none" => Some("none".to_string()),
            _ => None,
          };
        }
        _ => {}
      }
    } else {
      match a.to_ascii_lowercase().as_str() {
        "secure" => secure = true,
        "httponly" => http_only = true,
        _ => {}
      }
    }
  }
  Some(crate::platform::ImportedCookieSpec {
    name,
    value,
    domain,
    path,
    secure,
    http_only,
    same_site,
    max_age_secs,
  })
}

fn collect_muse_set_cookies(
  headers: &reqwest::header::HeaderMap,
  out: &mut Vec<crate::platform::ImportedCookieSpec>,
) {
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  for val in headers.get_all(reqwest::header::SET_COOKIE) {
    if let Ok(raw) = val.to_str() {
      if let Some(spec) = parse_muse_set_cookie(raw, now_secs) {
        // Last write wins per (name, domain, path).
        out.retain(|c| !(c.name == spec.name && c.domain == spec.domain && c.path == spec.path));
        out.push(spec);
      }
    }
  }
}

pub async fn auth_check(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<bool> {
  auth_check_with_set_cookies(proxy_url, cookie_header).await.0
}

/// auth_check plus any Set-Cookie rotations the server sent back and
/// the HTTP status (for auth-event logging). The protocol client has
/// no cookie jar, so without this the rotated session cookie would
/// be discarded and the old one used until the server rejects it.
pub async fn auth_check_with_set_cookies(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> (
  ProtocolOutcome<bool>,
  Vec<crate::platform::ImportedCookieSpec>,
  Option<u16>,
) {
  if cookie_header.trim().is_empty() {
    return (
      ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string()),
      Vec::new(),
      None,
    );
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return (
      ProtocolOutcome::FallbackWebView("初始化 Muse 协议客户端失败".to_string()),
      Vec::new(),
      None,
    );
  };
  let resp = match client
    .post(format!("{MUSE_ORIGIN}/api/auth/check"))
    .headers(muse_headers(cookie_header))
    .json(&serde_json::json!({}))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => {
      return (
        ProtocolOutcome::FallbackWebView(format!("Muse 鉴权请求失败: {e}")),
        Vec::new(),
        None,
      )
    }
  };
  let status = resp.status().as_u16();
  let mut set_cookies = Vec::new();
  collect_muse_set_cookies(resp.headers(), &mut set_cookies);
  let body_text = resp.text().await.unwrap_or_default();
  let ok_flag = serde_json::from_str::<Value>(&body_text)
    .ok()
    .and_then(|v| v.get("ok").and_then(|b| b.as_bool()));
  match classify_muse_auth_http(status, ok_flag) {
    MuseAuthClass::Ok => return (ProtocolOutcome::Ok(true), set_cookies, Some(status)),
    MuseAuthClass::NeedsAuth => {
      return (
        ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string()),
        set_cookies,
        Some(status),
      )
    }
    MuseAuthClass::Blocked => {
      return (
        ProtocolOutcome::FallbackWebView(format!(
          "Muse 鉴权请求被拦截或无法确认（HTTP {status}），未判定登录过期"
        )),
        set_cookies,
        Some(status),
      )
    }
  }
  (
    ProtocolOutcome::FallbackWebView("Muse 鉴权响应解析失败".to_string()),
    set_cookies,
    Some(status),
  )
}

fn format_muse_reset_epoch(raw_ts: f64) -> Option<String> {
  if raw_ts <= 1_000_000_000.0 {
    return None;
  }
  let secs = if raw_ts > 100_000_000_000.0 {
    (raw_ts / 1000.0).round() as i64
  } else {
    raw_ts.round() as i64
  };
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  let diff = secs - now_secs;
  if diff <= 60 {
    return Some("即将重置".to_string());
  }
  let mins = (diff + 59) / 60;
  if mins < 60 {
    return Some(format!("约 {mins} 分钟后重置"));
  }
  let hours = mins / 60;
  if hours < 24 {
    return Some(format!("约 {hours} 小时后重置"));
  }
  let days = (hours + 11) / 24;
  Some(format!("约 {days} 天后重置"))
}

fn map_muse_subscription_value(node: &Value) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let s = if node.get("subscription").and_then(|sub| sub.get("usage")).is_some() {
    node.get("subscription")?
  } else {
    node
  };
  let u = s.get("usage")?.as_object()?;
  let has_usage_keys = ["state", "percentUsed", "percent_used", "quotaStatus", "quota_status"]
    .iter()
    .any(|k| u.contains_key(*k));
  if !has_usage_keys {
    return None;
  }
  let sub_type = s
    .get("subscriptionType")
    .or_else(|| s.get("subscription_type"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let tier_name = s
    .get("tier")
    .and_then(|t| t.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty());
  let plan_label = s
    .get("usageRowLabel")
    .or_else(|| s.get("usage_row_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .or(tier_name)
    .unwrap_or(match sub_type {
      "PAID" => "订阅版",
      "COMPLIMENTARY" => "赠送版",
      "FREE" => "免费版",
      _ => "基础额度",
    })
    .to_string();

  let state_str = u.get("state").and_then(|v| v.as_str()).unwrap_or("");
  let q_status = u
    .get("quotaStatus")
    .or_else(|| u.get("quota_status"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let raw_pct = u
    .get("percentUsed")
    .or_else(|| u.get("percent_used"))
    .and_then(|v| v.as_f64());
  let plan_used_percent = if state_str != "UNLIMITED" {
    if let Some(p) = raw_pct.filter(|p| p.is_finite()) {
      Some(p.round().clamp(0.0, 100.0) as u8)
    } else if q_status == "DEPLETED" {
      Some(100)
    } else {
      None
    }
  } else {
    None
  };

  let raw_val = s
    .get("usageRowValueLabel")
    .or_else(|| s.get("usage_row_value_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  let plan_value = raw_val.unwrap_or_else(|| {
    if state_str == "UNLIMITED" {
      "无限额度".to_string()
    } else if let Some(up) = plan_used_percent {
      format!("已使用 {up}%")
    } else if q_status == "DEPLETED" {
      "已用尽".to_string()
    } else if q_status == "LOW" {
      "额度偏低".to_string()
    } else {
      "额度充足".to_string()
    }
  });

  let mut plan_subtext = s
    .get("statusSubtitle")
    .or_else(|| s.get("status_subtitle"))
    .or_else(|| s.get("usageRowFooter"))
    .or_else(|| s.get("usage_row_footer"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  if plan_subtext.is_none() {
    if let Some(ts) = u
      .get("resetsAt")
      .or_else(|| u.get("resets_at"))
      .and_then(|v| v.as_f64())
    {
      plan_subtext = format_muse_reset_epoch(ts);
    }
  }

  let topup_val = s
    .get("topupRowValueLabel")
    .or_else(|| s.get("topup_row_value_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  let topup_bal = s
    .get("topupBalance")
    .or_else(|| s.get("topup_balance"))
    .and_then(|v| v.as_f64());
  let topup_tot = s
    .get("topupTotal")
    .or_else(|| s.get("topup_total"))
    .and_then(|v| v.as_f64());

  let (extra_label, extra_value, extra_subtext, extra_used_percent) =
    if topup_val.is_some() || topup_tot.is_some_and(|t| t > 0.0) {
      let label = s
        .get("topupRowLabel")
        .or_else(|| s.get("topup_row_label"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("额外的使用额度")
        .to_string();
      let used_pct = topup_tot
        .filter(|t| *t > 0.0)
        .zip(topup_bal)
        .map(|(t, b)| (((t - b) / t) * 100.0).round().clamp(0.0, 100.0) as u8);
      let val = topup_val.or_else(|| used_pct.map(|p| format!("已使用 {p}%")));
      (Some(label), val, Some("从不过期".to_string()), used_pct)
    } else {
      (None, None, None, None)
    };

  let rem_pct = plan_used_percent.map(|p| 100u8.saturating_sub(p));
  let detail = QuotaDetail {
    plan_label,
    plan_value: plan_value.clone(),
    plan_subtext,
    plan_used_percent,
    extra_label,
    extra_value,
    extra_subtext,
    extra_used_percent,
  };
  Some((Some(plan_value), rem_pct, detail))
}

fn find_muse_sub_in_value(val: &Value, depth: u8) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  if depth > 4 {
    return None;
  }
  if let Some(found) = map_muse_subscription_value(val) {
    return Some(found);
  }
  match val {
    Value::Object(map) => {
      for child in map.values() {
        if let Some(found) = find_muse_sub_in_value(child, depth + 1) {
          return Some(found);
        }
      }
    }
    Value::Array(arr) => {
      for child in arr {
        if let Some(found) = find_muse_sub_in_value(child, depth + 1) {
          return Some(found);
        }
      }
    }
    _ => {}
  }
  None
}

fn parse_muse_subscription_response(body: &str) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  for line in body.lines() {
    let trimmed = line.trim();
    let Some(start) = trimmed.find(['{', '[']) else {
      continue;
    };
    if let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..]) {
      if let Some(found) = find_muse_sub_in_value(&val, 0) {
        return Some(found);
      }
    }
  }
  None
}

fn extract_muse_sub_action_id_from_script(js: &str) -> Option<String> {
  let needle = "fetchSubscriptionAction";
  let pos = js.find(needle)?;
  let window_start = pos.saturating_sub(220);
  let slice = &js[window_start..pos];
  let ref_idx = slice.rfind("createServerReference").unwrap_or(0);
  for part in slice[ref_idx..].split('"').rev() {
    if (32..=64).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_hexdigit()) {
      return Some(part.to_string());
    }
  }
  None
}

async fn discover_muse_sub_action_id(
  client: &reqwest::Client,
  cookie_header: &str,
) -> Option<String> {
  let html = client
    .get(format!("{MUSE_ORIGIN}/"))
    .headers(muse_headers(cookie_header))
    .send()
    .await
    .ok()?
    .text()
    .await
    .ok()?;
  let mut script_paths = Vec::new();
  let mut rest = html.as_str();
  while let Some(idx) = rest.find("/_next/static/") {
    let sub = &rest[idx..];
    if let Some(end) = sub.find(['"', '\'']) {
      let path = &sub[..end];
      if path.ends_with(".js") && !script_paths.contains(&path.to_string()) {
        script_paths.push(path.to_string());
        if script_paths.len() >= 12 {
          break;
        }
      }
      rest = &sub[end..];
    } else {
      break;
    }
  }
  for path in script_paths {
    if let Ok(resp) = client
      .get(format!("{MUSE_ORIGIN}{path}"))
      .headers(muse_headers(cookie_header))
      .send()
      .await
    {
      if let Ok(js) = resp.text().await {
        if let Some(id) = extract_muse_sub_action_id_from_script(&js) {
          return Some(id);
        }
      }
    }
  }
  None
}

async fn post_muse_sub_action(
  client: &reqwest::Client,
  cookie_header: &str,
  action_id: &str,
  set_cookies: &mut Vec<crate::platform::ImportedCookieSpec>,
) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let mut h = muse_headers(cookie_header);
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("text/x-component"),
  );
  h.insert(
    reqwest::header::CONTENT_TYPE,
    reqwest::header::HeaderValue::from_static("text/plain;charset=UTF-8"),
  );
  if let Ok(v) = reqwest::header::HeaderValue::from_str(action_id) {
    h.insert(reqwest::header::HeaderName::from_static("next-action"), v);
  }
  let resp = client
    .post(format!("{MUSE_ORIGIN}/"))
    .headers(h)
    .body("[{\"includeAgreement\":true}]")
    .send()
    .await
    .ok()?;
  collect_muse_set_cookies(resp.headers(), set_cookies);
  if !resp.status().is_success() {
    return None;
  }
  let body = resp.text().await.ok()?;
  parse_muse_subscription_response(&body)
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseAccountStatus> {
  fetch_account_status_with_set_cookies(proxy_url, cookie_header)
    .await
    .0
}

/// fetch_account_status plus Set-Cookie rotations collected from the
/// auth check and subscription action, and the auth-check HTTP
/// status. Callers write the cookies back into the account profile
/// (see SessionManager::apply_protocol_set_cookies).
pub async fn fetch_account_status_with_set_cookies(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> (
  ProtocolOutcome<MuseAccountStatus>,
  Vec<crate::platform::ImportedCookieSpec>,
  Option<u16>,
) {
  let (auth_outcome, mut set_cookies, http_status) =
    auth_check_with_set_cookies(proxy_url, cookie_header).await;
  match auth_outcome {
    ProtocolOutcome::NeedsAuth(msg) => {
      return (ProtocolOutcome::NeedsAuth(msg), set_cookies, http_status)
    }
    ProtocolOutcome::FallbackWebView(msg) => {
      return (ProtocolOutcome::FallbackWebView(msg), set_cookies, http_status)
    }
    ProtocolOutcome::Ok(_) | ProtocolOutcome::NeedsApproval { .. } => {}
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return (
      ProtocolOutcome::Ok(MuseAccountStatus {
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
      }),
      set_cookies,
      http_status,
    );
  };
  let action_id = MUSE_SUB_ACTION_ID
    .get_or_init(|| Mutex::new(None))
    .lock()
    .ok()
    .and_then(|g| g.clone())
    .unwrap_or_else(|| DEFAULT_MUSE_SUB_ACTION_ID.to_string());

  let mut parsed = post_muse_sub_action(&client, cookie_header, &action_id, &mut set_cookies).await;
  if parsed.is_none() {
    if let Some(fresh_id) = discover_muse_sub_action_id(&client, cookie_header).await {
      if fresh_id != action_id {
        if let Ok(mut g) = MUSE_SUB_ACTION_ID.get_or_init(|| Mutex::new(None)).lock() {
          *g = Some(fresh_id.clone());
        }
        parsed = post_muse_sub_action(&client, cookie_header, &fresh_id, &mut set_cookies).await;
      }
    }
  }

  let (quota_text, quota_percent, quota_detail) = match parsed {
    Some((qt, qp, qd)) => (qt, qp, Some(qd)),
    None => (None, None, None),
  };
  (
    ProtocolOutcome::Ok(MuseAccountStatus {
      quota_text,
      quota_percent,
      quota_detail,
    }),
    set_cookies,
    http_status,
  )
}

async fn post_muse_json_with_retry(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  url: &str,
  cookie_header: &str,
  body: &Value,
  timeout_secs: u64,
) -> Result<reqwest::Response, String> {
  match client
    .post(url)
    .headers(muse_headers(cookie_header))
    .timeout(Duration::from_secs(timeout_secs))
    .json(body)
    .send()
    .await
  {
    Ok(resp) => Ok(resp),
    Err(first_err) => {
      evict_protocol_http_client(proxy_url);
      tokio::time::sleep(Duration::from_millis(250)).await;
      let retry_client = match build_fresh_protocol_http_client(proxy_url, timeout_secs) {
        Ok(c) => c,
        Err(_) => return Err(format_reqwest_error(&first_err)),
      };
      retry_client
        .post(url)
        .headers(muse_headers(cookie_header))
        .timeout(Duration::from_secs(timeout_secs))
        .json(body)
        .send()
        .await
        .map_err(|retry_err| format_reqwest_error(&retry_err))
    }
  }
}

/// Diagnostics from the most recent lease attempt, surfaced in the error
/// message instead of a generic "VM not assigned".
#[derive(Default)]
struct LeaseDiag {
  http_code: Option<u16>,
  status: String,
  vm_type: String,
  round: usize,
  wake_http_code: Option<u16>,
  net_err: Option<String>,
  bad_json: bool,
  rate_limited: bool,
}

fn lease_payload<'a>(v: &'a Value) -> &'a Value {
  // Accept top-level, or nested under result/data (possibly both).
  let mut cur = v;
  for _ in 0..3 {
    let has_status = cur.get("status").is_some() || cur.get("state").is_some();
    let has_gw = cur.get("gatewayUrl").is_some() || cur.get("gateway_url").is_some();
    if has_status || has_gw {
      return cur;
    }
    if let Some(next) = cur.get("result").or_else(|| cur.get("data")) {
      if next.is_object() {
        cur = next;
        continue;
      }
    }
    break;
  }
  cur
}

fn lease_field<'a>(v: &'a Value, names: &[&str]) -> &'a str {
  for name in names {
    if let Some(s) = v.get(name).and_then(|x| x.as_str()) {
      if !s.trim().is_empty() {
        return s.trim();
      }
    }
  }
  ""
}

fn lease_status_kind(status_l: &str) -> &'static str {
  match status_l {
    "assigned" | "ready" | "running" | "active" | "allocated" | "provisioned" => "ready",
    "pending" | "provisioning" | "queued" | "starting" | "creating" | "allocating"
    | "waking" | "booting" | "initializing" | "in_progress" | "in-progress" | "processing"
    | "waiting" | "preparing" => "pending",
    "error" | "failed" | "disconnected" | "suspended" | "banned" | "denied" | "disabled"
    | "revoked" | "terminated" => "fatal",
    _ => "unknown",
  }
}

fn lease_error_message(diag: &LeaseDiag) -> String {
  let ctx = format!(
    "（{}，第 {} 轮{}）",
    if diag.vm_type.is_empty() { "-" } else { &diag.vm_type },
    diag.round + 1,
    diag
      .http_code
      .map(|c| format!("，HTTP {c}"))
      .unwrap_or_default()
  );
  if diag.rate_limited {
    return format!("Muse 服务限流（429），请稍后重试{ctx}");
  }
  let kind = lease_status_kind(&diag.status.to_ascii_lowercase());
  if kind == "fatal" {
    return format!("Muse VM 状态异常 ({}){ctx}", diag.status);
  }
  if kind == "pending" {
    return format!("Muse VM 启动中（{}），等待超时{ctx}", diag.status);
  }
  if diag.bad_json {
    return format!("Muse lease-vm 响应无法解析{ctx}");
  }
  if let Some(code) = diag.http_code {
    if !(200..300).contains(&code) {
      return format!("Muse lease-vm 请求失败（HTTP {code}）{ctx}");
    }
  }
  if let Some(e) = &diag.net_err {
    return format!("Muse lease-vm 网络失败: {e}{ctx}");
  }
  if !diag.status.is_empty() {
    return format!("Muse VM 暂未分配（状态 {}）{ctx}", diag.status);
  }
  match diag.wake_http_code {
    Some(code) if !(200..300).contains(&code) => {
      format!("Muse VM 暂未分配（wake 返回 HTTP {code}）{ctx}")
    }
    _ => format!("Muse VM 暂未分配{ctx}"),
  }
}

pub async fn fetch_gateway_creds(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseGatewayCreds> {
  // Desktop group chats can start many Muse members at once; gate only the
  // lease phase (this function) to 3 concurrent, replies are not gated.
  #[cfg(desktop)]
  let _lease_permit = {
    let gate = MUSE_LEASE_GATE
      .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(3)))
      .clone();
    gate.acquire_owned().await.ok()
  };

  let cache_key = muse_creds_cache_key(cookie_header, proxy_url);
  let pref_type = MUSE_VM_TYPE_PREF
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
    .ok()
    .and_then(|g| g.get(&cache_key).cloned());
  // Deterministic per-account jitter (0-500ms) to de-synchronise members.
  let jitter_ms = cache_key
    .bytes()
    .take(8)
    .fold(0u64, |a, b| a.wrapping_mul(31).wrapping_add(b as u64))
    % 500;

  let started = tokio::time::Instant::now();
  let hard_cap = started + Duration::from_secs(180);
  let mut deadline = started + Duration::from_secs(50);
  let mut diag = LeaseDiag::default();
  let mut leased: Option<(String, String, String)> = None;
  let mut consecutive_net_errs = 0usize;
  let mut round = 0usize;

  'wake_loop: while round < 40 {
    let now = tokio::time::Instant::now();
    if now + Duration::from_secs(2) >= deadline.min(hard_cap) {
      break 'wake_loop;
    }
    diag.round = round;
    let rem_secs = deadline
      .min(hard_cap)
      .saturating_duration_since(now)
      .as_secs()
      .max(2);

    if round % 3 == 0 && !diag.rate_limited {
      match client
        .post(format!("{MUSE_ORIGIN}/api/hatch/vm/wake"))
        .headers(muse_headers(cookie_header))
        .timeout(Duration::from_secs(rem_secs.min(4)))
        .json(&serde_json::json!({ "retry_count": round }))
        .send()
        .await
      {
        Ok(r) => diag.wake_http_code = Some(r.status().as_u16()),
        Err(_) => {}
      }
    }

    // Try the remembered type first; only fall through to the other type on
    // a hard failure (HTTP error / fatal status / bad JSON), not while the
    // VM is merely starting or the service is rate-limiting us.
    let first = pref_type.as_deref().unwrap_or("standard");
    let second = if first == "standard" { "hatch_vm" } else { "standard" };
    let mut candidates = vec![first];
    let mut wait_override: Option<Duration> = None;
    let mut idx = 0;
    while idx < candidates.len() {
      let vm_type = candidates[idx];
      idx += 1;
      diag.vm_type = vm_type.to_string();
      let step_rem = deadline
        .min(hard_cap)
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs();
      if step_rem < 2 {
        break 'wake_loop;
      }
      let resp = match post_muse_json_with_retry(
        client,
        proxy_url,
        &format!("{MUSE_ORIGIN}/api/hatch/lease-vm"),
        cookie_header,
        &serde_json::json!({ "vmType": vm_type }),
        step_rem.min(15),
      )
      .await
      {
        Ok(r) => {
          consecutive_net_errs = 0;
          r
        }
        Err(e) => {
          consecutive_net_errs += 1;
          diag.net_err = Some(e);
          diag.http_code = None;
          if consecutive_net_errs >= 3 {
            break 'wake_loop;
          }
          continue;
        }
      };
      let code = resp.status().as_u16();
      diag.http_code = Some(code);
      diag.bad_json = false;
      if code == 401 {
        return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
      }
      if code == 429 {
        diag.rate_limited = true;
        let retry_after = resp
          .headers()
          .get(reqwest::header::RETRY_AFTER)
          .and_then(|v| v.to_str().ok())
          .and_then(|v| v.trim().parse::<u64>().ok())
          .map(Duration::from_secs);
        let wait = retry_after
          .unwrap_or(Duration::from_secs(10))
          .clamp(Duration::from_secs(10), Duration::from_secs(60));
        // Count the mandated wait into the budget instead of giving up.
        let extended = tokio::time::Instant::now() + wait + Duration::from_secs(15);
        if extended > deadline {
          deadline = extended.min(hard_cap);
        }
        wait_override = Some(wait);
        break;
      }
      diag.rate_limited = false;
      if !(200..300).contains(&code) {
        if candidates.len() == 1 {
          candidates.push(second);
        }
        continue;
      }
      let Ok(v) = resp.json::<Value>().await else {
        diag.bad_json = true;
        if candidates.len() == 1 {
          candidates.push(second);
        }
        continue;
      };
      let payload = lease_payload(&v);
      let status = lease_field(payload, &["status", "state"]);
      diag.status = status.to_string();
      let gw = lease_field(payload, &["gatewayUrl", "gateway_url", "gateway", "gatewayAddress"]);
      let vm_name = lease_field(payload, &["vmName", "vm_name"]);
      // Prefer the explicit VM id, then the VM name; a generic "id" field
      // may be a lease-record id the gateway does not recognise as vm_id
      // (WS handshake then fails 401), so it is only a last resort.
      let vm_id = lease_field(payload, &["vmId", "vm_id"]);
      let vm_id = if !vm_id.is_empty() {
        vm_id
      } else if !vm_name.is_empty() {
        vm_name
      } else {
        lease_field(payload, &["id"])
      };
      let kind = lease_status_kind(&status.to_ascii_lowercase());
      // Never treat as assigned without a gateway address and an identity.
      if kind == "ready" && !gw.is_empty() && !vm_id.is_empty() {
        if let Ok(mut g) = MUSE_VM_TYPE_PREF
          .get_or_init(|| Mutex::new(HashMap::new()))
          .lock()
        {
          g.insert(cache_key.clone(), vm_type.to_string());
        }
        leased = Some((
          vm_id.to_string(),
          if vm_name.is_empty() { vm_id.to_string() } else { vm_name.to_string() },
          gw.to_string(),
        ));
        break 'wake_loop;
      }
      if kind == "fatal" {
        if candidates.len() == 1 {
          candidates.push(second);
          continue;
        }
        break 'wake_loop;
      }
      if kind == "pending" && cfg!(desktop) {
        // VM is starting: allow up to 120s total instead of 50s (desktop
        // only; mobile timing is unchanged).
        let extended = started + Duration::from_secs(120);
        if extended > deadline {
          deadline = extended;
        }
      }
      // Pending/unknown/ready-without-gateway: wait and poll again with the
      // same type only.
      break;
    }

    round += 1;
    let backoff = wait_override.unwrap_or_else(|| {
      if cfg!(desktop) {
        // Exponential backoff + per-account jitter on desktop; mobile keeps
        // its original fixed 1.8s poll.
        let base = (1800u64 << round.min(3)).min(8000);
        Duration::from_millis(base + jitter_ms)
      } else {
        Duration::from_millis(1800)
      }
    });
    let rem = deadline
      .min(hard_cap)
      .saturating_duration_since(tokio::time::Instant::now());
    if rem <= Duration::from_millis(200) {
      break 'wake_loop;
    }
    tokio::time::sleep(backoff.min(rem)).await;
  }

  let Some((vm_id, vm_name, gateway_url)) = leased else {
    return ProtocolOutcome::FallbackWebView(lease_error_message(&diag));
  };

  let token_url = format!("{MUSE_ORIGIN}/api/hatch/token");
  let token_body = serde_json::json!({ "vmAddress": gateway_url, "vmName": vm_name });
  let tok_resp = match post_muse_json_with_retry(
    client,
    proxy_url,
    &token_url,
    cookie_header,
    &token_body,
    30,
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 获取 token 失败: {e}")),
  };
  let tok_code = tok_resp.status().as_u16();
  if tok_code == 401 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if !(200..300).contains(&tok_code) {
    return ProtocolOutcome::FallbackWebView(format!(
      "Muse 获取 token 失败（HTTP {tok_code}）"
    ));
  }
  let Ok(tok_json) = tok_resp.json::<Value>().await else {
    return ProtocolOutcome::FallbackWebView("Muse token JSON 无效".to_string());
  };
  let Some(auth_token) = tok_json.get("token").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) else {
    return ProtocolOutcome::FallbackWebView("Muse 缺少 gateway auth_token".to_string());
  };
  let auth_token = auth_token.to_string();

  let mut notary_token = tok_json
    .get("notary_token")
    .and_then(|s| s.as_str())
    .map(ToString::to_string);
  if notary_token.is_none() {
    if let Ok(nr) = client
      .post(format!("{MUSE_ORIGIN}/api/hatch/noise-notary-token"))
      .headers(muse_headers(cookie_header))
      .json(&serde_json::json!({ "vmName": vm_name }))
      .send()
      .await
    {
      if let Ok(nv) = nr.json::<Value>().await {
        notary_token = nv
          .get("notaryToken")
          .or_else(|| nv.get("notary_token"))
          .and_then(|s| s.as_str())
          .map(ToString::to_string);
      }
    }
  }
  if notary_token
    .as_deref()
    .is_some_and(|t| t.starts_with("delegation."))
  {
    return ProtocolOutcome::FallbackWebView("机密 VM (CVM) 需网页端证明，自动回退 WebView".to_string());
  }

  ProtocolOutcome::Ok(MuseGatewayCreds {
    vm_id,
    vm_name,
    gateway_url,
    auth_token,
    notary_token,
  })
}

pub struct PbWriter(Vec<u8>);

impl PbWriter {
  pub fn new() -> Self {
    Self(Vec::new())
  }
  fn varint(&mut self, mut v: u64) {
    while v > 0x7f {
      self.0.push(((v & 0x7f) as u8) | 0x80);
      v >>= 7;
    }
    self.0.push(v as u8);
  }
  fn tag(&mut self, field: u32, wire: u32) {
    self.varint(((field << 3) | wire) as u64);
  }
  pub fn uint(mut self, field: u32, v: u64) -> Self {
    self.tag(field, 0);
    self.varint(v);
    self
  }
  pub fn bool(self, field: u32, v: bool) -> Self {
    self.uint(field, if v { 1 } else { 0 })
  }
  pub fn bytes(mut self, field: u32, v: &[u8]) -> Self {
    self.tag(field, 2);
    self.varint(v.len() as u64);
    self.0.extend_from_slice(v);
    self
  }
  pub fn string(self, field: u32, v: &str) -> Self {
    self.bytes(field, v.as_bytes())
  }
  pub fn finish(self) -> Vec<u8> {
    self.0
  }
}

pub struct PbField<'a> {
  pub field: u32,
  pub int: Option<u64>,
  pub bytes: Option<&'a [u8]>,
}

pub fn pb_decode(buf: &[u8]) -> Result<Vec<PbField<'_>>, String> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  let read_varint = |p: &mut usize| -> Result<u64, String> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
      if *p >= buf.len() {
        return Err("pb: truncated varint".to_string());
      }
      let b = buf[*p];
      *p += 1;
      res |= ((b & 0x7f) as u64) << shift;
      if (b & 0x80) == 0 {
        return Ok(res);
      }
      shift += 7;
      if shift > 63 {
        return Err("pb: varint overflow".to_string());
      }
    }
  };
  while pos < buf.len() {
    let key = read_varint(&mut pos)? as u32;
    let field = key >> 3;
    let wire = key & 7;
    if field == 0 {
      return Err("pb: field 0".to_string());
    }
    match wire {
      0 => {
        let v = read_varint(&mut pos)?;
        out.push(PbField { field, int: Some(v), bytes: None });
      }
      2 => {
        let len = read_varint(&mut pos)? as usize;
        if pos + len > buf.len() {
          return Err("pb: truncated bytes".to_string());
        }
        out.push(PbField {
          field,
          int: None,
          bytes: Some(&buf[pos..pos + len]),
        });
        pos += len;
      }
      1 => pos = (pos + 8).min(buf.len()),
      5 => pos = (pos + 4).min(buf.len()),
      _ => return Err(format!("pb: unsupported wire {wire}")),
    }
  }
  Ok(out)
}

fn pb_get<'a>(fields: &'a [PbField<'a>], n: u32) -> Option<&'a PbField<'a>> {
  fields.iter().find(|f| f.field == n)
}

fn encrypt_noise_request(
  transport: &mut snow::StatelessTransportState,
  send_nonce: &mut u64,
  stream_id: u64,
  service: u64,
  verb: &str,
  path: &str,
  body: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
  let mut app = PbWriter::new()
    .string(1, verb)
    .string(2, path)
    .bytes(
      3,
      &PbWriter::new()
        .string(1, "Accept-Encoding")
        .string(2, "identity")
        .finish(),
    );
  if verb != "GET" || !body.is_empty() {
    app = app.bytes(
      3,
      &PbWriter::new()
        .string(1, "content-type")
        .string(2, "application/json")
        .finish(),
    );
  }
  if !body.is_empty() {
    app = app.bytes(4, body);
  }
  let app_bytes = app.bool(5, true).finish();
  let service_frame = PbWriter::new().uint(1, stream_id).bytes(2, &app_bytes).finish();
  let mut sr_writer = PbWriter::new();
  if service != 0 {
    sr_writer = sr_writer.uint(1, service);
  }
  let service_req = sr_writer.bytes(2, &service_frame).finish();

  let total = ((service_req.len() + MAX_NOISE_CHUNK - 1) / MAX_NOISE_CHUNK).max(1);
  let chunk_id: u64 = rand::random();
  let mut frames = Vec::with_capacity(total);
  for i in 0..total {
    let start = i * MAX_NOISE_CHUNK;
    let end = ((i + 1) * MAX_NOISE_CHUNK).min(service_req.len());
    let plain = PbWriter::new()
      .uint(1, chunk_id)
      .uint(2, i as u64)
      .uint(3, total as u64)
      .bytes(4, &service_req[start..end])
      .finish();
    let mut out = vec![0u8; plain.len() + 16];
    let n = transport
      .write_message(*send_nonce, &plain, &mut out)
      .map_err(|e| format!("Noise 加密帧失败: {e}"))?;
    *send_nonce += 1;
    out.truncate(n);
    frames.push(out);
  }
  Ok(frames)
}

pub fn invalidate_account_caches(account_uuid: &str) {
  // Creds cache keys embed a hash of cookie + proxy, so re-login or a proxy
  // change naturally lands on a fresh key; the old entry is orphaned and
  // expires on its own. Clearing all accounts here only forced every other
  // Muse account to re-lease at once, so creds are intentionally left alone.
  let clean_uuid = account_uuid.trim().to_ascii_lowercase();
  if !clean_uuid.is_empty() {
    let prefix = format!("{clean_uuid}::");
    if let Some(cache) = MUSE_SIDE_CHAT_CACHE.get() {
      if let Ok(mut guard) = cache.lock() {
        guard.retain(|k, _| !k.starts_with(&prefix));
      }
    }
  }
}

async fn get_cached_or_fetch_creds(
  client: &reqwest::Client,
  cookie_header: &str,
  proxy_url: Option<&url::Url>,
  force_refresh: bool,
) -> ProtocolOutcome<MuseGatewayCreds> {
  let key = muse_creds_cache_key(cookie_header, proxy_url);
  let cache = MUSE_CREDS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  let wait_started = Instant::now();

  // Singleflight: concurrent callers for the same account queue on a per-key
  // lock and reuse the winner's result instead of each leasing a VM.
  let key_lock = {
    let inflight = MUSE_CREDS_INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match inflight.lock() {
      Ok(g) => g,
      Err(p) => p.into_inner(),
    };
    if guard.len() > 128 {
      guard.retain(|_, l| Arc::strong_count(l) > 1);
    }
    guard
      .entry(key.clone())
      .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
      .clone()
  };
  let _flight = key_lock.lock().await;

  if let Ok(mut guard) = cache.lock() {
    if let Some((creds, exp)) = guard.get(&key) {
      let fresh = Instant::now() < *exp;
      // Inserted while we waited on the flight lock: reuse even when this
      // caller asked for a force refresh, it is already brand new.
      let inserted_while_waiting = *exp > wait_started + CREDS_CACHE_TTL;
      if fresh && (!force_refresh || inserted_while_waiting) {
        return ProtocolOutcome::Ok(creds.clone());
      }
      if !fresh {
        guard.remove(&key);
      }
    }
  }

  match fetch_gateway_creds(client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(creds) => {
      if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
          guard.retain(|_, (_, exp)| Instant::now() < *exp);
          if guard.len() > 64 {
            guard.clear();
          }
        }
        guard.insert(key, (creds.clone(), Instant::now() + CREDS_CACHE_TTL));
      }
      ProtocolOutcome::Ok(creds)
    }
    other => other,
  }
}

enum MuseReadErr {
  Timeout,
  Fatal(String),
}

enum MuseStreamEvent {
  Response {
    stream_id: u64,
    status: u64,
    body: Vec<u8>,
    end_body: bool,
  },
  BodyChunk {
    stream_id: u64,
    data: Vec<u8>,
    end_body: bool,
  },
  Reset {
    stream_id: u64,
    code: u64,
    reason: String,
  },
}

struct MuseNoiseConn {
  ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
  transport: snow::StatelessTransportState,
  send_nonce: u64,
  recv_nonce: u64,
  assemblies: HashMap<u64, HashMap<usize, Vec<u8>>>,
  next_stream_id: u64,
  sub_byte_buf: Vec<u8>,
  queued_sub_lines: VecDeque<String>,
  ended_stream_ids: HashSet<u64>,
  stream_errors: HashMap<u64, String>,
}

/// Append raw subscription bytes and queue complete event lines.
///
/// Bytes are buffered as bytes (never lossy-decoded per chunk) so a
/// multi-byte UTF-8 character split across chunks survives intact:
/// 0x0A never occurs inside a multi-byte UTF-8 sequence, so splitting
/// on the newline byte first and decoding whole lines is safe.
/// A remainder without a newline is additionally scanned with a
/// streaming JSON deserializer so concatenated objects (`{...}{...}`)
/// or a single complete object are queued immediately instead of
/// stalling until a newline arrives; a partial object stays buffered.

/// Queue one newline-terminated chunk, splitting concatenated JSON
/// objects (`{...}{...}` on one line) into separate event lines.
/// Non-JSON or partially-invalid content is queued verbatim so the
/// event parser can count/log it as malformed.
fn queue_muse_event_bytes(bytes: &[u8], queued: &mut VecDeque<String>) {
  let text = String::from_utf8_lossy(bytes);
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return;
  }
  if trimmed.starts_with('{') {
    let raw = trimmed.as_bytes();
    let mut stream = serde_json::Deserializer::from_slice(raw).into_iter::<Value>();
    let mut parts: Vec<String> = Vec::new();
    let mut offset = 0usize;
    let mut all_valid = true;
    loop {
      match stream.next() {
        Some(Ok(_)) => {
          let end = stream.byte_offset();
          parts.push(trimmed[offset..end].trim().to_string());
          offset = end;
          while offset < raw.len() && raw[offset].is_ascii_whitespace() {
            offset += 1;
          }
          if offset >= raw.len() {
            break;
          }
        }
        Some(Err(_)) => {
          all_valid = false;
          break;
        }
        None => break,
      }
    }
    if all_valid && offset >= raw.len() && !parts.is_empty() {
      queued.extend(parts);
      return;
    }
  }
  queued.push_back(trimmed.to_string());
}

fn push_sub_bytes_into(buf: &mut Vec<u8>, queued: &mut VecDeque<String>, bytes: &[u8]) {
  if bytes.is_empty() {
    return;
  }
  buf.extend_from_slice(bytes);
  while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
    let line: Vec<u8> = buf.drain(..=pos).collect();
    queue_muse_event_bytes(&line, queued);
  }
  loop {
    let start = buf.iter().position(|b| !b.is_ascii_whitespace());
    let Some(start) = start else {
      buf.clear();
      break;
    };
    if buf[start] != b'{' {
      break;
    }
    // Only attempt extraction when a complete object may be present
    // (remainder ends in '}', or holds a `}{` boundary); this avoids
    // re-scanning a large partial object on every chunk.
    let may_be_complete = buf.iter().rev().find(|b| !b.is_ascii_whitespace()) == Some(&b'}')
      || buf.windows(2).any(|w| w == b"}{");
    if !may_be_complete {
      break;
    }
    let mut stream =
      serde_json::Deserializer::from_slice(&buf[start..]).into_iter::<Value>();
    match stream.next() {
      Some(Ok(_)) => {
        let end = start + stream.byte_offset();
        let obj: Vec<u8> = buf.drain(..end).collect();
        let text = String::from_utf8_lossy(&obj);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
          queued.push_back(trimmed.to_string());
        }
      }
      // Incomplete or invalid JSON: keep buffering; a later chunk (or
      // the newline split above) decides. Never drop bytes here.
      _ => break,
    }
  }
  // Safety valve: an unterminated, non-JSON remainder must not grow
  // without bound. Flush it as one line; the event parser counts and
  // logs malformed lines.
  const MAX_SUB_BYTE_BUF: usize = 32 * 1024 * 1024;
  if buf.len() > MAX_SUB_BYTE_BUF {
    eprintln!(
      "[muse-stream] sub byte buffer exceeded {} bytes without a complete event; flushing",
      buf.len()
    );
    let whole = std::mem::take(buf);
    let text = String::from_utf8_lossy(&whole);
    let trimmed = text.trim();
    if !trimmed.is_empty() {
      queued.push_back(trimmed.to_string());
    }
  }
}

impl MuseNoiseConn {
  fn alloc_stream_id(&mut self) -> u64 {
    let id = self.next_stream_id;
    self.next_stream_id = self.next_stream_id.saturating_add(1);
    id
  }

  async fn send_request_with_id(
    &mut self,
    stream_id: u64,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
  ) -> Result<(), String> {
    let frames = encrypt_noise_request(
      &mut self.transport,
      &mut self.send_nonce,
      stream_id,
      service,
      verb,
      path,
      body,
    )?;
    for f in frames {
      self
        .ws
        .send(Message::Binary(f.into()))
        .await
        .map_err(|e| format!("Muse Noise 发送帧失败: {e}"))?;
    }
    Ok(())
  }

  async fn read_next_event(&mut self, timeout: Duration) -> Result<MuseStreamEvent, MuseReadErr> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        return Err(MuseReadErr::Timeout);
      }
      let next_msg = tokio::time::timeout(deadline - now, self.ws.next()).await;
      let raw_ws = match next_msg {
        Ok(Some(Ok(Message::Binary(b)))) => b,
        Ok(Some(Ok(_))) => continue,
        Ok(_) => return Err(MuseReadErr::Fatal("Muse Noise 连接已关闭".to_string())),
        Err(_) => return Err(MuseReadErr::Timeout),
      };
      let mut plain = vec![0u8; raw_ws.len() + 32];
      let pn = self
        .transport
        .read_message(self.recv_nonce, &raw_ws, &mut plain)
        .map_err(|e| MuseReadErr::Fatal(format!("Muse Noise 解密失败: {e}")))?;
      self.recv_nonce += 1;
      let Ok(nf) = pb_decode(&plain[..pn]) else {
        continue;
      };
      let chunk_id = pb_get(&nf, 1).and_then(|f| f.int).unwrap_or(0);
      let idx = pb_get(&nf, 2).and_then(|f| f.int).unwrap_or(0) as usize;
      let total = pb_get(&nf, 3).and_then(|f| f.int).unwrap_or(1) as usize;
      let part = pb_get(&nf, 4).and_then(|f| f.bytes).unwrap_or(&[]);

      let whole = if total <= 1 {
        part.to_vec()
      } else {
        let entry = self.assemblies.entry(chunk_id).or_default();
        entry.insert(idx, part.to_vec());
        if entry.len() < total {
          continue;
        }
        let mut joined = Vec::new();
        for i in 0..total {
          if let Some(p) = entry.get(&i) {
            joined.extend_from_slice(p);
          }
        }
        self.assemblies.remove(&chunk_id);
        joined
      };

      let Ok(sr) = pb_decode(&whole) else {
        continue;
      };
      let Some(sf_bytes) = pb_get(&sr, 1).and_then(|f| f.bytes) else {
        continue;
      };
      let Ok(sf) = pb_decode(sf_bytes) else {
        continue;
      };
      let stream_id = pb_get(&sf, 1).and_then(|f| f.int).unwrap_or(0);

      if let Some(r_bytes) = pb_get(&sf, 3).and_then(|f| f.bytes) {
        if let Ok(rf) = pb_decode(r_bytes) {
          let status = pb_get(&rf, 1).and_then(|f| f.int).unwrap_or(200);
          let body = pb_get(&rf, 3)
            .and_then(|b| b.bytes)
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let end_body = pb_get(&rf, 4).and_then(|b| b.int).unwrap_or(0) != 0;
          return Ok(MuseStreamEvent::Response {
            stream_id,
            status,
            body,
            end_body,
          });
        }
      } else if let Some(bc_bytes) = pb_get(&sf, 4).and_then(|f| f.bytes) {
        if let Ok(bf) = pb_decode(bc_bytes) {
          let data = pb_get(&bf, 1)
            .and_then(|b| b.bytes)
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let end_body = pb_get(&bf, 2).and_then(|b| b.int).unwrap_or(0) != 0;
          return Ok(MuseStreamEvent::BodyChunk {
            stream_id,
            data,
            end_body,
          });
        }
      } else if let Some(rst_bytes) = pb_get(&sf, 5).and_then(|f| f.bytes) {
        if let Ok(rst) = pb_decode(rst_bytes) {
          let code = pb_get(&rst, 1).and_then(|f| f.int).unwrap_or(0);
          let reason = pb_get(&rst, 2)
            .and_then(|b| b.bytes)
            .map(|b| String::from_utf8_lossy(b).to_string())
            .unwrap_or_default();
          return Ok(MuseStreamEvent::Reset {
            stream_id,
            code,
            reason,
          });
        }
      }
    }
  }

  fn push_sub_bytes(&mut self, bytes: &[u8]) {
    push_sub_bytes_into(&mut self.sub_byte_buf, &mut self.queued_sub_lines, bytes);
  }

  async fn await_subscribe_ack(&mut self, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        break;
      }
      match self.read_next_event(deadline - now).await {
        Ok(MuseStreamEvent::Response { stream_id: 1, body, .. }) => {
          self.push_sub_bytes(&body);
          break;
        }
        Ok(MuseStreamEvent::Response {
          stream_id,
          status,
          body,
          end_body,
        }) => {
          if end_body {
            self.ended_stream_ids.insert(stream_id);
          }
          if !(200..300).contains(&status) {
            let detail = serde_json::from_slice::<Value>(&body)
              .ok()
              .map(|v| format_muse_fs_error_detail(&v))
              .unwrap_or_default();
            let err_msg = if detail.is_empty() {
              format!("HTTP {status}")
            } else {
              format!("HTTP {status}: {detail}")
            };
            self.stream_errors.insert(stream_id, err_msg);
          } else {
            self.push_sub_bytes(&body);
          }
        }
        Ok(MuseStreamEvent::BodyChunk {
          stream_id,
          data,
          end_body,
        }) => {
          if end_body {
            self.ended_stream_ids.insert(stream_id);
          }
          self.push_sub_bytes(&data);
        }
        Ok(MuseStreamEvent::Reset { stream_id: 1, .. }) | Err(_) => break,
        Ok(MuseStreamEvent::Reset {
          stream_id,
          code,
          reason,
        }) => {
          self.ended_stream_ids.insert(stream_id);
          self
            .stream_errors
            .insert(stream_id, format!("重置({code}): {reason}"));
        }
      }
    }
  }

  async fn unary_raw(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
  ) -> Result<(u64, Vec<u8>), String> {
    self
      .unary_raw_with_idle_timeout(service, verb, path, body, timeout, timeout)
      .await
  }

  async fn unary_raw_with_idle_timeout(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    idle_timeout: Duration,
    total_timeout: Duration,
  ) -> Result<(u64, Vec<u8>), String> {
    let target_sid = self.alloc_stream_id();
    self
      .send_request_with_id(target_sid, service, verb, path, body)
      .await?;

    let mut resp_status = 200u64;
    let mut resp_bytes = Vec::new();
    let start = tokio::time::Instant::now();
    let total_deadline = start + total_timeout;
    let mut idle_deadline = start + idle_timeout;

    loop {
      let now = tokio::time::Instant::now();
      let deadline = total_deadline.min(idle_deadline);
      if now >= deadline {
        return Err(format!("Muse Noise 请求 {path} 超时"));
      }
      let ev = self.read_next_event(deadline - now).await.map_err(|e| match e {
        MuseReadErr::Timeout => format!("Muse Noise 请求 {path} 超时"),
        MuseReadErr::Fatal(msg) => msg,
      })?;
      match ev {
        MuseStreamEvent::Response {
          stream_id,
          status,
          body,
          end_body,
        } => {
          if stream_id == target_sid {
            resp_status = status;
            resp_bytes.extend_from_slice(&body);
            idle_deadline = tokio::time::Instant::now() + idle_timeout;
            if end_body {
              break;
            }
          } else {
            if end_body {
              self.ended_stream_ids.insert(stream_id);
            }
            if !(200..300).contains(&status) {
              let detail = serde_json::from_slice::<Value>(&body)
                .ok()
                .map(|v| format_muse_fs_error_detail(&v))
                .unwrap_or_default();
              let err_msg = if detail.is_empty() {
                format!("HTTP {status}")
              } else {
                format!("HTTP {status}: {detail}")
              };
              self.stream_errors.insert(stream_id, err_msg);
            } else {
              self.push_sub_bytes(&body);
            }
          }
        }
        MuseStreamEvent::BodyChunk {
          stream_id,
          data,
          end_body,
        } => {
          if stream_id == target_sid {
            resp_bytes.extend_from_slice(&data);
            idle_deadline = tokio::time::Instant::now() + idle_timeout;
            if end_body {
              break;
            }
          } else {
            if end_body {
              self.ended_stream_ids.insert(stream_id);
            }
            self.push_sub_bytes(&data);
          }
        }
        MuseStreamEvent::Reset {
          stream_id,
          code,
          reason,
        } => {
          if stream_id == target_sid {
            return Err(format!("Muse Noise {path} 重置({code}): {reason}"));
          }
          self.ended_stream_ids.insert(stream_id);
          self
            .stream_errors
            .insert(stream_id, format!("重置({code}): {reason}"));
        }
      }
    }

    Ok((resp_status, resp_bytes))
  }

  async fn unary_json(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
  ) -> Result<(u64, Value), String> {
    let (resp_status, resp_bytes) = self.unary_raw(service, verb, path, body, timeout).await?;
    let json_val = if resp_bytes.is_empty() {
      Value::Null
    } else {
      serde_json::from_slice::<Value>(&resp_bytes).unwrap_or_else(|_| {
        Value::String(String::from_utf8_lossy(&resp_bytes).to_string())
      })
    };
    Ok((resp_status, json_val))
  }

  async fn fetch_daemon_file_bytes(
    &mut self,
    raw_path: &str,
    max_bytes: usize,
    allow_thumbnail: bool,
  ) -> Option<(Vec<u8>, Option<String>)> {
    let Some(rel) = normalize_muse_daemon_rel_path(raw_path) else {
      return None;
    };
    let mut cand_paths = Vec::new();
    cand_paths.push(rel.clone());
    if !rel.starts_with("workspace/") {
      cand_paths.push(format!("workspace/{rel}"));
    } else if let Some(stripped) = rel.strip_prefix("workspace/") {
      if !stripped.is_empty() {
        cand_paths.push(stripped.to_string());
      }
    }
    let mut seen_cand_paths = HashSet::new();
    cand_paths.retain(|p| seen_cand_paths.insert(p.clone()));

    let extract_payload_bytes = |bytes: Vec<u8>| -> Option<(Vec<u8>, Option<String>)> {
      if bytes.is_empty() {
        return None;
      }
      if bytes.first().copied() == Some(b'{') {
        if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
          let mime_opt = val
            .get("mime_type")
            .or_else(|| val.get("content_type"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
          if let Some(b64) = val
            .get("data_base64")
            .or_else(|| val.get("content_base64"))
            .or_else(|| val.get("content"))
            .or_else(|| val.get("data"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
          {
            let pure_b64 = b64
              .strip_prefix("data:")
              .and_then(|rest| rest.split_once(',').map(|(_, p)| p))
              .unwrap_or(b64);
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(pure_b64) {
              if !decoded.is_empty() && decoded.len() <= max_bytes {
                let detected = detect_mime_from_magic(&decoded)
                  .map(ToString::to_string)
                  .or(mime_opt);
                return Some((decoded, detected));
              }
            }
          }
        }
      }
      if bytes.len() <= max_bytes {
        let detected = detect_mime_from_magic(&bytes).map(ToString::to_string);
        return Some((bytes, detected));
      }
      None
    };

    for cand_rel in &cand_paths {
      let encoded_rel = cand_rel
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/");
      if encoded_rel.is_empty() {
        continue;
      }
      let raw_endpoint = format!("/fs/raw/{encoded_rel}");
      let abs_fs_path = format!("/{cand_rel}");

      let mut transport_broken = false;
      match self
        .unary_raw_with_idle_timeout(
          SERVICE_DAEMON,
          "GET",
          &raw_endpoint,
          &[],
          Duration::from_secs(35),
          Duration::from_secs(180),
        )
        .await
      {
        Ok((st, bytes)) if (200..300).contains(&st) => {
          let len = bytes.len();
          if let Some(res) = extract_payload_bytes(bytes) {
            eprintln!("[muse-media] fetched GET {} ({} bytes)", raw_endpoint, res.0.len());
            return Some(res);
          }
          eprintln!("[muse-media] GET {} returned {} empty/oversize ({} bytes)", raw_endpoint, st, len);
        }
        Ok((st, _)) => eprintln!("[muse-media] GET {} HTTP {}", raw_endpoint, st),
        Err(err) => {
          eprintln!("[muse-media] GET {} err: {}", raw_endpoint, err);
          transport_broken = true;
        }
      }
      if transport_broken {
        break;
      }

      for candidate_path in [&abs_fs_path, cand_rel] {
        let read_body = serde_json::json!({ "path": candidate_path }).to_string();
        match self
          .unary_raw_with_idle_timeout(
            SERVICE_DAEMON,
            "POST",
            "/fs/read",
            read_body.as_bytes(),
            Duration::from_secs(35),
            Duration::from_secs(180),
          )
          .await
        {
          Ok((st, bytes)) if (200..300).contains(&st) => {
            if let Some(res) = extract_payload_bytes(bytes) {
              eprintln!("[muse-media] fetched POST /fs/read {} ({} bytes)", candidate_path, res.0.len());
              return Some(res);
            }
          }
          Ok((st, _)) => eprintln!("[muse-media] POST /fs/read {} HTTP {}", candidate_path, st),
          Err(err) => {
            eprintln!("[muse-media] POST /fs/read {} err: {}", candidate_path, err);
            transport_broken = true;
            break;
          }
        }
      }
      if transport_broken {
        break;
      }

      if allow_thumbnail {
        let thumb_endpoint = format!("/fs/thumbnail/{encoded_rel}");
        if let Ok((st, bytes)) = self
          .unary_raw_with_idle_timeout(
            SERVICE_DAEMON,
            "GET",
            &thumb_endpoint,
            &[],
            Duration::from_secs(20),
            Duration::from_secs(45),
          )
          .await
        {
          if (200..300).contains(&st) {
            if let Some(res) = extract_payload_bytes(bytes) {
              eprintln!("[muse-media] fetched GET {} ({} bytes)", thumb_endpoint, res.0.len());
              return Some(res);
            }
          }
        }
      }
    }

    None
  }

  async fn fetch_all_pending_approvals(&mut self) -> Vec<DirectApprovalRequest> {
    self
      .fetch_all_pending_approvals_with_created()
      .await
      .into_iter()
      .map(|(req, _)| req)
      .collect()
  }

  /// Pending approvals paired with their creation time (unix ms) when
  /// the payload carries a recognizable timestamp field.
  async fn fetch_all_pending_approvals_with_created(
    &mut self,
  ) -> Vec<(DirectApprovalRequest, Option<i64>)> {
    let val = match self
      .unary_json(SERVICE_SENTINEL, "GET", "/approvals", &[], Duration::from_secs(8))
      .await
    {
      Ok((status, val)) if (200..300).contains(&status) => val,
      Ok((status, val)) => {
        eprintln!("[muse-approval] GET /approvals HTTP {}: {}", status, val);
        return Vec::new();
      }
      Err(err) => {
        eprintln!("[muse-approval] GET /approvals err: {}", err);
        return Vec::new();
      }
    };
    let Some(arr) = val
      .get("pending_approvals")
      .or_else(|| val.get("pending"))
      .or_else(|| val.get("approvals"))
      .or_else(|| val.get("items"))
      .or_else(|| {
        val.get("data").and_then(|d| {
          d.get("pending_approvals")
            .or_else(|| d.get("pending"))
            .or_else(|| d.get("approvals"))
        })
      })
      .and_then(|v| v.as_array())
      .or_else(|| val.as_array())
    else {
      return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
      let st = item
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("pending")
        .trim()
        .to_ascii_lowercase();
      if !matches!(
        st.as_str(),
        "" | "pending" | "waiting" | "awaiting_decision" | "open"
      ) {
        continue;
      }
      let aid = item
        .get("approval_id")
        .or_else(|| item.get("approvalId"))
        .or_else(|| item.get("id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
      if aid.is_empty() {
        continue;
      }
      let created_ms = muse_approval_created_unix_ms(item);
      out.push((build_muse_approval_request(item, aid), created_ms));
    }
    out
  }

  /// Turn-bound pending-approval probe: an approval is only accepted
  /// for this turn when it is not provably from another conversation
  /// or from before the turn started. Fully bound matches (matching
  /// conversation, or created at/after turn start) win over unbound
  /// ones; accepting an unbound approval (payload carries neither a
  /// conversation id nor a creation time we can check) is logged,
  /// because rejecting those outright would break approval flows
  /// whose payloads omit both fields.
  async fn fetch_bound_pending_approval(
    &mut self,
    ignored_ids: &HashSet<String>,
    session_id: Option<&str>,
    turn_started_unix_ms: Option<i64>,
  ) -> Option<DirectApprovalRequest> {
    let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
    let mut unbound: Option<DirectApprovalRequest> = None;
    for (req, created_ms) in self.fetch_all_pending_approvals_with_created().await {
      if ignored_ids.contains(&req.approval_id) {
        continue;
      }
      match muse_approval_turn_binding(
        req.conversation_id.as_deref(),
        created_ms,
        clean_sid,
        turn_started_unix_ms,
      ) {
        MuseApprovalBinding::Bound => return Some(req),
        MuseApprovalBinding::Unbound => {
          if unbound.is_none() {
            unbound = Some(req);
          }
        }
        MuseApprovalBinding::Rejected => {}
      }
    }
    if let Some(req) = &unbound {
      eprintln!(
        "[muse-approval] accepting unbound pending approval id={} (no verifiable conversation/creation binding for this turn)",
        req.approval_id
      );
    }
    unbound
  }

  async fn fetch_bound_pending_approval_with_retry(
    &mut self,
    ignored_ids: &HashSet<String>,
    retry_delay: Duration,
    session_id: Option<&str>,
    turn_started_unix_ms: Option<i64>,
  ) -> Option<DirectApprovalRequest> {
    if let Some(ap) = self
      .fetch_bound_pending_approval(ignored_ids, session_id, turn_started_unix_ms)
      .await
    {
      return Some(ap);
    }
    tokio::time::sleep(retry_delay).await;
    self
      .fetch_bound_pending_approval(ignored_ids, session_id, turn_started_unix_ms)
      .await
  }

  async fn decide_approval(
    &mut self,
    approval_id: &str,
    raw_decision: &str,
    expected_message_revision: Option<i64>,
    allow_always_scope: Option<&str>,
    timeout: Duration,
  ) -> Result<(u64, Value), String> {
    let clean_aid = approval_id.trim();
    if clean_aid.is_empty()
      || clean_aid.contains('/')
      || clean_aid.contains('?')
      || clean_aid.contains('#')
      || clean_aid.contains('\\')
      || clean_aid.contains("..")
    {
      return Err("Muse 审批 ID 格式无效".to_string());
    }
    let clean_decision = match raw_decision.trim().to_ascii_lowercase().as_str() {
      "allow" | "approve" | "approve_once" | "allow_this_time" => "allow_once".to_string(),
      "allow_always_scoped" => "allow_always".to_string(),
      other => other.to_string(),
    };
    let mut decide_body = serde_json::json!({
      "approval_id": clean_aid,
      "decision": clean_decision,
      "notification_channel": "ui",
    });
    if clean_decision == "allow_always" || clean_decision == "deny_always" {
      let scope = allow_always_scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("destination_domain");
      decide_body["always_scope"] = Value::from(scope);
      if clean_decision == "allow_always" {
        decide_body["allow_always_scope"] = Value::from(scope);
      }
    }
    if let Some(rev) = expected_message_revision {
      decide_body["expected_message_revision"] = Value::from(rev);
    }
    let decide_path = format!("/approvals/{clean_aid}/decide");
    self
      .unary_json(
        SERVICE_SENTINEL,
        "POST",
        &decide_path,
        decide_body.to_string().as_bytes(),
        timeout,
      )
      .await
  }
}

fn map_muse_decision_option(raw: &str) -> DirectApprovalOption {
  let clean = raw.trim().to_ascii_lowercase();
  let (label, wire_decision, destructive) = match clean.as_str() {
    "allow" => ("允许", "allow".to_string(), false),
    "allow_once" => ("允许一次", "allow_once".to_string(), false),
    "allow_session" => ("本次任务允许", "allow_session".to_string(), false),
    "allow_always" | "allow_always_scoped" => ("始终允许", "allow_always".to_string(), false),
    "deny" => ("拒绝", "deny".to_string(), true),
    "deny_always" => ("始终拒绝", "deny_always".to_string(), true),
    _ => (raw.trim(), clean.clone(), clean.contains("deny")),
  };
  DirectApprovalOption {
    label: label.to_string(),
    decision: wire_decision,
    destructive,
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MuseApprovalBinding {
  /// Provably belongs to this turn (conversation match and/or created
  /// at/after turn start, with no contradicting signal).
  Bound,
  /// No signal contradicts this turn, but none proves it either.
  Unbound,
  /// Provably another conversation, or created before this turn.
  Rejected,
}

fn muse_approval_turn_binding(
  req_conversation_id: Option<&str>,
  created_unix_ms: Option<i64>,
  session_id: Option<&str>,
  turn_started_unix_ms: Option<i64>,
) -> MuseApprovalBinding {
  let req_conv = req_conversation_id.map(str::trim).filter(|s| !s.is_empty());
  let sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let conv_match = match (req_conv, sid) {
    (Some(conv), Some(sid)) => {
      if conv != sid {
        return MuseApprovalBinding::Rejected;
      }
      true
    }
    _ => false,
  };
  let created_after_turn = match (created_unix_ms, turn_started_unix_ms) {
    (Some(created), Some(started)) => {
      if created < started {
        return MuseApprovalBinding::Rejected;
      }
      true
    }
    _ => false,
  };
  if conv_match || created_after_turn {
    MuseApprovalBinding::Bound
  } else {
    MuseApprovalBinding::Unbound
  }
}

/// Best-effort creation time (unix ms) from an approval payload item.
/// Accepts epoch seconds / milliseconds / microseconds (number or
/// numeric string) and RFC 3339 strings. `None` when absent or
/// unrecognized — callers must treat that as "unknown", not "old".
fn muse_approval_created_unix_ms(item: &Value) -> Option<i64> {
  const KEYS: &[&str] = &[
    "created_at",
    "createdAt",
    "created",
    "requested_at",
    "requestedAt",
    "timestamp",
    "ts",
    "inserted_at",
  ];
  for key in KEYS {
    let Some(v) = item.get(key) else { continue };
    if let Some(n) = v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)) {
      if let Some(ms) = muse_epoch_to_unix_ms(n) {
        return Some(ms);
      }
    }
    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
      if let Ok(n) = s.parse::<i64>() {
        if let Some(ms) = muse_epoch_to_unix_ms(n) {
          return Some(ms);
        }
      }
      if let Some(ms) = parse_rfc3339_unix_ms(s) {
        return Some(ms);
      }
    }
  }
  None
}

fn muse_epoch_to_unix_ms(n: i64) -> Option<i64> {
  // Plausible ranges: seconds ~1e9, ms ~1e12, us ~1e15 (years 2001-2100).
  if (946_684_800..4_102_444_800).contains(&n) {
    Some(n * 1000)
  } else if (946_684_800_000..4_102_444_800_000).contains(&n) {
    Some(n)
  } else if (946_684_800_000_000..4_102_444_800_000_000).contains(&n) {
    Some(n / 1000)
  } else {
    None
  }
}

/// Minimal RFC 3339 parser (`YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]`)
/// returning unix milliseconds. No new dependency for one field.
fn parse_rfc3339_unix_ms(s: &str) -> Option<i64> {
  let b = s.as_bytes();
  if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
    return None;
  }
  let num = |from: usize, len: usize| -> Option<i64> {
    s.get(from..from + len)?.parse::<i64>().ok()
  };
  let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
  let (hour, min, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
  if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
    return None;
  }
  let mut idx = 19;
  let mut ms: i64 = 0;
  if b.get(idx) == Some(&b'.') {
    idx += 1;
    let start = idx;
    while b.get(idx).is_some_and(|c| c.is_ascii_digit()) {
      idx += 1;
    }
    let frac = &s[start..idx];
    if frac.is_empty() {
      return None;
    }
    let mut digits = frac.chars().take(3).collect::<String>();
    while digits.len() < 3 {
      digits.push('0');
    }
    ms = digits.parse::<i64>().ok()?;
  }
  let offset_secs: i64 = match b.get(idx) {
    Some(b'Z') | Some(b'z') | None => 0,
    Some(sign @ (b'+' | b'-')) => {
      let oh = num(idx + 1, 2)?;
      let om = if b.get(idx + 3) == Some(&b':') {
        num(idx + 4, 2)?
      } else {
        num(idx + 3, 2)?
      };
      let total = oh * 3600 + om * 60;
      if *sign == b'-' { -total } else { total }
    }
    _ => return None,
  };
  // Days from civil date (Howard Hinnant's algorithm).
  let y = if month <= 2 { year - 1 } else { year };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let mp = (month + 9) % 12;
  let doy = (153 * mp + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146_097 + doe - 719_468;
  Some(((days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs) * 1000) + ms)
}

fn build_muse_approval_request(item: &Value, approval_id: String) -> DirectApprovalRequest {
  let display = item.get("display");
  let title = display
    .and_then(|d| d.get("title").or_else(|| d.get("heading")).or_else(|| d.get("label")))
    .or_else(|| item.get("title"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let desc = display
    .and_then(|d| d.get("summary").or_else(|| d.get("description")).or_else(|| d.get("subtitle")))
    .or_else(|| item.get("summary"))
    .or_else(|| item.get("description"))
    .or_else(|| item.get("command"))
    .or_else(|| item.get("destination"))
    .or_else(|| item.get("connector_slug"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());

  let summary = match (title, desc) {
    (Some(t), Some(d)) if t != d => format!("{t}：{d}"),
    (Some(t), _) => t.to_string(),
    (_, Some(d)) => d.to_string(),
    _ => "Muse 请求授权确认".to_string(),
  };

  let mut options = Vec::new();
  let mut resolved_scope: Option<String> = None;
  let raw_opts = item
    .get("decision_options")
    .and_then(|v| v.as_array())
    .or_else(|| {
      item
        .get("server_presentation")
        .and_then(|sp| sp.get("decision_options"))
        .and_then(|v| v.as_array())
    });
  if let Some(arr) = raw_opts {
    for opt in arr {
      if let Some(kind) = opt
        .as_str()
        .or_else(|| {
          opt
            .get("kind")
            .or_else(|| opt.get("decision"))
            .or_else(|| opt.get("value"))
            .or_else(|| opt.get("id"))
            .and_then(|k| k.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        let kind_low = kind.to_ascii_lowercase();
        let is_allow_always = kind_low.contains("allow") && kind_low.contains("always");
        if is_allow_always && resolved_scope.is_none() {
          resolved_scope = opt
            .get("label")
            .and_then(|l| l.get("scope"))
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        }
        options.push(map_muse_decision_option(kind));
      }
    }
  }
  if options.is_empty() {
    options.push(map_muse_decision_option("allow_once"));
    options.push(map_muse_decision_option("deny"));
  }

  let allow_always_scope = resolved_scope
    .or_else(|| {
      item
        .get("always_scope")
        .or_else(|| item.get("allow_always_scope"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    })
    .or_else(|| {
      let space_grant = item
        .get("space_reader_grant_eligible")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let has_connector = item
        .get("connector_slug")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
      if space_grant || has_connector {
        Some("entity".to_string())
      } else {
        Some("destination_domain".to_string())
      }
    });

  let message_revision = item
    .get("message_revision")
    .or_else(|| item.get("expected_message_revision"))
    .and_then(|v| v.as_i64());

  let hint_parts: Vec<&str> = ["approval_type", "tool_name", "action_type"]
    .into_iter()
    .filter_map(|k| item.get(k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()))
    .collect();
  let display_hint = if hint_parts.is_empty() {
    None
  } else {
    Some(hint_parts.join(" | "))
  };

  let clean_session_id = item
    .get("session_id")
    .or_else(|| item.get("conversation_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  DirectApprovalRequest {
    provider: "muse".to_string(),
    approval_id,
    conversation_id: clean_session_id,
    dispatch_id: None,
    display_hint,
    message_revision,
    allow_always_scope,
    input_mode: None,
    input_placeholder: None,
    summary,
    options,
  }
}

fn build_muse_upload_rel_path(filename: &str, idx: usize) -> String {
  let clean = filename.trim();
  let (stem, ext) = match clean.rfind('.') {
    Some(pos) if pos > 0 => (&clean[..pos], &clean[pos..]),
    _ => (clean, ""),
  };
  let safe_stem: String = stem
    .chars()
    .map(|c| {
      if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
        c
      } else {
        '_'
      }
    })
    .take(48)
    .collect();
  let safe_stem = if safe_stem.is_empty() { "file" } else { &safe_stem };
  let safe_ext: String = ext
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
    .take(16)
    .collect();
  let tag = &Uuid::new_v4().simple().to_string()[..6];
  format!("workspace/user/files/{safe_stem}_{idx}_{tag}{safe_ext}")
}

fn format_muse_fs_error_detail(resp: &Value) -> String {
  if resp.is_null() {
    return String::new();
  }
  let raw = resp
    .get("error")
    .or_else(|| resp.get("message"))
    .or_else(|| resp.get("detail"))
    .or_else(|| resp.get("msg"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.trim().is_empty())
    .map(ToString::to_string)
    .or_else(|| resp.as_str().filter(|s| !s.trim().is_empty()).map(ToString::to_string))
    .unwrap_or_else(|| resp.to_string());
  raw
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
    .chars()
    .take(180)
    .collect()
}

async fn send_muse_fs_write(
  conn: &mut MuseNoiseConn,
  path: &str,
  data_b64: &str,
  overwrite: bool,
  append: bool,
  create_parent: bool,
  timeout: Duration,
) -> Result<(u64, Value), String> {
  let write_body = serde_json::json!({
    "path": path,
    "data_base64": data_b64,
    "overwrite": overwrite,
    "append": append,
    "create_parent": create_parent,
  })
  .to_string();
  conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/fs/write",
      write_body.as_bytes(),
      timeout,
    )
    .await
}

async fn upload_muse_chunked_bytes(
  conn: &mut MuseNoiseConn,
  rel_path: &str,
  filename: &str,
  raw_bytes: &[u8],
) -> Result<(), String> {
  let mut write_path = format!("/{rel_path}");
  if raw_bytes.is_empty() {
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      "",
      true,
      false,
      true,
      Duration::from_secs(20),
    )
    .await?;
    if st == 400 {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        "",
        true,
        false,
        true,
        Duration::from_secs(20),
      )
      .await?;
      st = retry_st;
      resp = retry_resp;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 写入空文件「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 写入空文件「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    return Ok(());
  }

  let mut need_single_write_fallback = false;
  let mut last_append_err: Option<(u64, Value)> = None;
  for (c_idx, chunk) in raw_bytes.chunks(MUSE_FS_CHUNK_BYTES).enumerate() {
    let chunk_b64 = base64::engine::general_purpose::STANDARD.encode(chunk);
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &chunk_b64,
      c_idx == 0,
      c_idx > 0,
      c_idx == 0,
      Duration::from_secs(30),
    )
    .await?;
    if st == 400 && c_idx == 0 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &chunk_b64,
        true,
        false,
        true,
        Duration::from_secs(30),
      )
      .await?;
      if (200..300).contains(&retry_st) {
        write_path = rel_path.to_string();
      }
      st = retry_st;
      resp = retry_resp;
    }
    if st == 400 && c_idx > 0 {
      last_append_err = Some((st, resp));
      need_single_write_fallback = true;
      break;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片上传「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片上传「{filename}」返回 HTTP {st}: {detail}")
      });
    }
  }
  if need_single_write_fallback {
    if raw_bytes.len() > MUSE_SINGLE_WRITE_FALLBACK_MAX {
      let (st, resp) = last_append_err.unwrap_or((400, Value::Null));
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片追加上传「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片追加上传「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    let full_b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &full_b64,
      true,
      false,
      true,
      Duration::from_secs(45),
    )
    .await?;
    if st == 400 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &full_b64,
        true,
        false,
        true,
        Duration::from_secs(45),
      )
      .await?;
      st = retry_st;
      resp = retry_resp;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 上传「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 上传「{filename}」返回 HTTP {st}: {detail}")
      });
    }
  }
  Ok(())
}

#[cfg(desktop)]
async fn upload_muse_local_file(
  conn: &mut MuseNoiseConn,
  rel_path: &str,
  filename: &str,
  local_path: &str,
) -> Result<(), String> {
  use std::io::Read as _;
  let meta = std::fs::metadata(local_path)
    .map_err(|e| format!("无法读取本地附件「{filename}」: {e}"))?;
  if !meta.is_file() {
    return Err(format!("本地附件「{filename}」不是普通文件"));
  }
  if meta.len() > MUSE_MAX_LOCAL_STREAM_BYTES {
    return Err(format!("本地附件「{filename}」超过 200MB 上传上限"));
  }
  if meta.len() == 0 {
    return upload_muse_chunked_bytes(conn, rel_path, filename, &[]).await;
  }
  let mut file = std::fs::File::open(local_path)
    .map_err(|e| format!("打开本地附件「{filename}」失败: {e}"))?;
  let mut write_path = format!("/{rel_path}");
  let mut buf = vec![0u8; MUSE_FS_CHUNK_BYTES];
  let mut c_idx = 0usize;
  loop {
    let n = file
      .read(&mut buf)
      .map_err(|e| format!("读取本地附件「{filename}」失败: {e}"))?;
    if n == 0 {
      break;
    }
    let chunk_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &chunk_b64,
      c_idx == 0,
      c_idx > 0,
      c_idx == 0,
      Duration::from_secs(30),
    )
    .await?;
    if st == 400 && c_idx == 0 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &chunk_b64,
        true,
        false,
        true,
        Duration::from_secs(30),
      )
      .await?;
      if (200..300).contains(&retry_st) {
        write_path = rel_path.to_string();
      }
      st = retry_st;
      resp = retry_resp;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片上传本地大文件「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片上传本地大文件「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    c_idx += 1;
  }
  Ok(())
}

async fn upload_muse_attachments(
  conn: &mut MuseNoiseConn,
  attachments: &[DirectUploadAttachment],
) -> Result<Vec<Value>, String> {
  let mut items = Vec::with_capacity(attachments.len());
  let mut inline_image_bytes: usize = 0;
  for (idx, att) in attachments.iter().enumerate() {
    let mime = if att.mime_type.trim().is_empty() {
      "application/octet-stream"
    } else {
      att.mime_type.trim()
    };
    let rel_path = build_muse_upload_rel_path(&att.name, idx);

    if att.data_base64.trim().is_empty() {
      if let Some(local_p) = att.local_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        #[cfg(desktop)]
        {
          upload_muse_local_file(conn, &rel_path, &att.name, local_p).await?;
          items.push(serde_json::json!({
            "type": "file_ref",
            "mime_type": mime,
            "path": rel_path,
            "filename": att.name,
          }));
          continue;
        }
        #[cfg(not(desktop))]
        {
          let _ = local_p;
          return Err(format!("移动端无法直接读取本地路径附件「{}」", att.name));
        }
      }
    }

    let raw_bytes = base64::engine::general_purpose::STANDARD
      .decode(att.data_base64.trim())
      .map_err(|e| format!("解码附件「{}」失败: {e}", att.name))?;
    if mime.starts_with("image/")
      && !raw_bytes.is_empty()
      && raw_bytes.len() <= MUSE_INLINE_SINGLE_IMAGE_MAX
      && inline_image_bytes.saturating_add(raw_bytes.len()) <= MUSE_INLINE_TOTAL_IMAGE_MAX
    {
      inline_image_bytes = inline_image_bytes.saturating_add(raw_bytes.len());
      items.push(serde_json::json!({
        "type": "image",
        "mime_type": mime,
        "data_base64": att.data_base64.trim(),
        "filename": att.name,
      }));
      continue;
    }

    upload_muse_chunked_bytes(conn, &rel_path, &att.name, &raw_bytes).await?;

    items.push(serde_json::json!({
      "type": "file_ref",
      "mime_type": mime,
      "path": rel_path,
      "filename": att.name,
    }));
  }
  Ok(items)
}

/// Drop the cached gateway creds for this account only (e.g. after the
/// gateway rejected the token with 401), so the next attempt re-leases
/// instead of reusing a bad token.
fn evict_cached_muse_creds(cookie_header: &str, proxy_url: Option<&url::Url>) {
  let key = muse_creds_cache_key(cookie_header, proxy_url);
  if let Some(cache) = MUSE_CREDS_CACHE.get() {
    if let Ok(mut guard) = cache.lock() {
      guard.remove(&key);
    }
  }
}

/// True when a tunnel error is a DNS lookup failure (dead/unknown
/// gateway hostname) rather than a refused/timed-out connection.
fn is_dns_lookup_error(err: &str) -> bool {
  let low = err.to_ascii_lowercase();
  low.contains("no address associated with hostname")
    || low.contains("failed to lookup address information")
    || low.contains("name or service not known")
    || low.contains("nodename nor servname")
    || low.contains("temporary failure in name resolution")
    || low.contains("dns")
}

fn muse_ws_http_status(err: &tokio_tungstenite::tungstenite::Error) -> Option<u16> {
  match err {
    tokio_tungstenite::tungstenite::Error::Http(resp) => Some(resp.status().as_u16()),
    _ => None,
  }
}

async fn connect_muse_noise(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseNoiseConn> {
  let mut connected_ws = None;
  let mut last_ws_err = None;
  // Set when a freshly leased token (attempt > 0 forces a refresh) is
  // still rejected with 401/403: the account authorisation itself is
  // stale, so surface NeedsAuth instead of a generic failure.
  let mut fresh_auth_rejected: Option<(u16, String, bool)> = None;
  // Host whose DNS lookup failed even with freshly leased creds, and
  // whether we already spent the one default-gateway rescue attempt.
  let mut dns_failed_host: Option<String> = None;
  let mut tried_default_rescue = false;
  for attempt in 0..3 {
    if attempt > 0 {
      tokio::time::sleep(Duration::from_millis(800)).await;
    }
    let creds = match get_cached_or_fetch_creds(client, cookie_header, proxy_url, attempt > 0).await {
      ProtocolOutcome::Ok(c) => c,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };

    let request_id = Uuid::new_v4().hyphenated().to_string();
    // Always connect to this account's own gateway: the auth token is
    // bound to its VM/gateway, so retrying against the default gateway
    // (the old behaviour) is guaranteed to fail 401 for accounts whose
    // VM lives elsewhere. resolve_noise_ws_url already falls back to
    // the default when gateway_url is not a public gateway host.
    let mut ws_url = resolve_noise_ws_url(&creds.gateway_url);
    let Some(ws_host) = ws_url.host_str().map(ToString::to_string) else {
      last_ws_err = Some("Muse 网关地址缺少主机名".to_string());
      continue;
    };
    let ws_port = ws_url.port_or_known_default().unwrap_or(443);
    {
      let mut q = ws_url.query_pairs_mut();
      q.append_pair("vm_id", &creds.vm_id);
      q.append_pair("auth_token", &creds.auth_token);
      if let Some(ref nt) = creds.notary_token {
        q.append_pair("notary_token", nt);
      }
      q.append_pair("app_id", "hatch-web");
      q.append_pair("request_id", &request_id);
    }

    let tcp_stream = match crate::proxy_bridge::connect_proxied_tcp(proxy_url, &ws_host, ws_port).await {
      Ok(s) => s,
      Err(e) => {
        // A dead gateway hostname (VM recycled/reassigned, DNS record
        // gone) must never be reused: drop the cached creds so the next
        // attempt re-leases and gets the current gateway. This is a
        // network/DNS failure, not an auth failure, so it stays a
        // retryable FallbackWebView with the hostname named (no token).
        evict_cached_muse_creds(cookie_header, proxy_url);
        let is_dns = is_dns_lookup_error(&e);
        if is_dns && attempt > 0 {
          dns_failed_host = Some(ws_host.clone());
        }
        last_ws_err = Some(format!(
          "Muse Noise 隧道建立失败（网关 {ws_host}:{ws_port}，第 {} 次尝试{}）: {e}",
          attempt + 1,
          if is_dns { "，域名解析失败" } else { "" }
        ));
        // Last-resort rescue: the account gateway hostname does not
        // resolve at all, so dialling it again cannot succeed. Try the
        // default gateway once with the same vm_id/token; if the token
        // is bound to the dead host this fails 401 and the original DNS
        // error is what we surface.
        if is_dns && !tried_default_rescue && ws_host != "hatch.metaaivm.com" {
          tried_default_rescue = true;
          if let Ok(s) = crate::proxy_bridge::connect_proxied_tcp(
            proxy_url,
            "hatch.metaaivm.com",
            443,
          )
          .await
          {
            let mut rescue_url = url::Url::parse(DEFAULT_MUSE_NOISE_WS).unwrap();
            {
              let mut q = rescue_url.query_pairs_mut();
              q.append_pair("vm_id", &creds.vm_id);
              q.append_pair("auth_token", &creds.auth_token);
              if let Some(ref nt) = creds.notary_token {
                q.append_pair("notary_token", nt);
              }
              q.append_pair("app_id", "hatch-web");
              q.append_pair("request_id", &request_id);
            }
            if let Ok(Ok((ws, _))) = tokio::time::timeout(
              Duration::from_secs(12),
              tokio_tungstenite::client_async_tls(rescue_url.as_str(), s),
            )
            .await
            {
              connected_ws = Some(ws);
              break;
            }
          }
        }
        continue;
      }
    };

    match tokio::time::timeout(
      Duration::from_secs(12),
      tokio_tungstenite::client_async_tls(ws_url.as_str(), tcp_stream),
    )
    .await
    {
      Ok(Ok((ws, _))) => {
        connected_ws = Some(ws);
        break;
      }
      Ok(Err(e)) => {
        let code = muse_ws_http_status(&e);
        if matches!(code, Some(401) | Some(403)) {
          // Bad/stale token: never reuse these creds again.
          evict_cached_muse_creds(cookie_header, proxy_url);
          if attempt > 0 && code == Some(401) {
            fresh_auth_rejected = Some((
              code.unwrap_or(401),
              ws_host.clone(),
              creds.notary_token.is_none(),
            ));
          }
        }
        last_ws_err = Some(format!(
          "Muse Noise WS 连接失败（网关 {ws_host}，第 {} 次尝试{}）: {e}",
          attempt + 1,
          code.map(|c| format!("，HTTP {c}")).unwrap_or_default()
        ));
      }
      Err(_) => {
        last_ws_err = Some(format!(
          "Muse Noise WS 连接超时（网关 {ws_host}，第 {} 次尝试）",
          attempt + 1
        ));
      }
    }
  }

  let Some(mut ws) = connected_ws else {
    if let Some((code, host, notary_missing)) = fresh_auth_rejected {
      return ProtocolOutcome::NeedsAuth(format!(
        "Muse 网关授权失效（HTTP {code}，网关 {host}{}），请重新登录该账号",
        if notary_missing { "，notary 令牌缺失" } else { "" }
      ));
    }
    if let Some(host) = dns_failed_host {
      return ProtocolOutcome::FallbackWebView(format!(
        "Muse 网关域名解析失败（{host}），已刷新凭据重试仍无法解析；请检查网络/VPN 的 DNS，或稍后重试"
      ));
    }
    return ProtocolOutcome::FallbackWebView(
      last_ws_err.unwrap_or_else(|| "Muse Noise WS 连接失败".to_string()),
    );
  };

  let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
  let keypair = match builder.generate_keypair() {
    Ok(kp) => kp,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 密钥生成失败: {e}")),
  };
  let mut hs = match builder.local_private_key(&keypair.private).build_initiator() {
    Ok(h) => h,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 初始化失败: {e}")),
  };

  let mut buf = vec![0u8; 65535];
  let len1 = match hs.write_message(&[], &mut buf) {
    Ok(n) => n,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg1 失败: {e}")),
  };
  if ws.send(Message::Binary(buf[..len1].to_vec().into())).await.is_err() {
    return ProtocolOutcome::FallbackWebView("Muse Noise Msg1 发送失败".to_string());
  }

  let msg2 = match tokio::time::timeout(Duration::from_secs(15), ws.next()).await {
    Ok(Some(Ok(Message::Binary(b)))) => b,
    _ => return ProtocolOutcome::FallbackWebView("Muse Noise Msg2 读取失败".to_string()),
  };
  let len2 = match hs.read_message(&msg2, &mut buf) {
    Ok(n) => n,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg2 解密失败: {e}")),
  };
  let payload2 = &buf[..len2];
  if payload2.windows(12).any(|w| w == b"confidential") {
    return ProtocolOutcome::FallbackWebView("Muse CVM 机密实例需走网页端".to_string());
  }

  let len3 = match hs.write_message(&[], &mut buf) {
    Ok(n) => n,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg3 失败: {e}")),
  };
  if ws.send(Message::Binary(buf[..len3].to_vec().into())).await.is_err() {
    return ProtocolOutcome::FallbackWebView("Muse Noise Msg3 发送失败".to_string());
  }

  let transport = match hs.into_stateless_transport_mode() {
    Ok(t) => t,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 切换传输态失败: {e}")),
  };

  ProtocolOutcome::Ok(MuseNoiseConn {
    ws,
    transport,
    send_nonce: 0,
    recv_nonce: 0,
    assemblies: HashMap::new(),
    next_stream_id: 2,
    sub_byte_buf: Vec::new(),
    queued_sub_lines: VecDeque::new(),
    ended_stream_ids: HashSet::new(),
    stream_errors: HashMap::new(),
  })
}

fn is_muse_idle_activity(code: &str) -> bool {
  matches!(
    code,
    ""
      | "idle"
      | "ready"
      | "done"
      | "completed"
      | "finished"
      | "stopped"
      | "error"
      | "failed"
      | "available"
      | "standby"
      | "online"
      | "sleeping"
      | "waiting_for_user"
      | "waiting_input"
  )
}

fn is_muse_waiting_activity(code: &str) -> bool {
  matches!(
    code,
    "waiting_for_subagents"
      | "waiting_subagent"
      | "running_tool"
      | "executing"
      | "tool_use"
      | "tool_call"
      | "subagent_running"
  )
}

fn is_muse_active_activity(code: &str) -> bool {
  !code.is_empty() && !is_muse_idle_activity(code)
}

fn is_muse_terminal_tool_event(ev_low: &str) -> bool {
  ["result", "done", "complete", "finish", "end", "error", "fail", "cancel"]
    .iter()
    .any(|kw| ev_low.contains(kw))
}

fn is_muse_subagent_event(ev: &Value, payload: &Value) -> bool {
  for container in [ev, payload] {
    for key in ["stream_lane", "transcript_surface"] {
      if container
        .get(key)
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("subagent"))
      {
        return true;
      }
    }
  }
  false
}

fn is_muse_approval_activity(code: &str) -> bool {
  let low = code.to_ascii_lowercase();
  low.contains("approv")
    || low.contains("permission")
    || low.contains("consent")
    || low.contains("confirm")
}

fn normalize_muse_daemon_rel_path(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.contains('\\') || trimmed.contains('\0') {
    return None;
  }
  let mut path_str = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
    url::Url::parse(trimmed)
      .ok()
      .map(|u| u.path().to_string())?
  } else if let Some(rest) = trimmed.strip_prefix("sandbox://") {
    rest.split(['?', '#']).next().unwrap_or(rest).to_string()
  } else {
    trimmed.split(['?', '#']).next().unwrap_or(trimmed).to_string()
  };
  for marker in ["/fs/raw/", "fs/raw/", "/media/raw/", "media/raw/"] {
    if let Some(pos) = path_str.find(marker) {
      path_str = path_str[pos + marker.len()..].to_string();
      break;
    }
  }
  if let Some(rest) = path_str.strip_prefix("/home/hatch/workspace/") {
    path_str = format!("workspace/{rest}");
  } else if let Some(rest) = path_str.strip_prefix("/home/hatch/") {
    path_str = format!("workspace/{}", rest.trim_start_matches('/'));
  }
  let rel = path_str.trim_start_matches('/').to_string();
  if rel.is_empty() || rel.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
    return None;
  }
  Some(rel)
}

fn parse_muse_transcript(raw: Option<&Value>) -> Option<Value> {
  let val = raw?;
  if val.is_object() {
    Some(val.clone())
  } else if let Some(s) = val.as_str() {
    serde_json::from_str::<Value>(s).ok().filter(|v| v.is_object())
  } else {
    None
  }
}

fn muse_message_done_has_pending_work(payload: &Value) -> bool {
  let stop_reason = payload
    .get("stop_reason")
    .or_else(|| payload.get("finish_reason"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if matches!(
    stop_reason.as_str(),
    "tool_use" | "tool_calls" | "requires_action" | "approval"
  ) {
    return true;
  }
  let status = payload
    .get("status")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if matches!(
    status.as_str(),
    "waiting_approval" | "pending_approval" | "in_progress" | "running"
  ) {
    return true;
  }
  if payload
    .get("actions")
    .and_then(|v| v.as_array())
    .is_some_and(|a| !a.is_empty())
  {
    return true;
  }
  if payload
    .get("background_job_id")
    .and_then(|v| v.as_str())
    .is_some_and(|s| !s.trim().is_empty())
    || payload
      .get("is_background")
      .and_then(|v| v.as_bool())
      .unwrap_or(false)
  {
    return true;
  }
  if payload
    .get("placeholders")
    .and_then(|v| v.as_array())
    .is_some_and(|arr| {
      arr.iter().any(|p| {
        let pstatus = p
          .get("status")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_ascii_lowercase();
        p.get("resolved").and_then(|v| v.as_bool()) == Some(false)
          || matches!(
            pstatus.as_str(),
            "pending" | "running" | "in_progress" | "generating" | "loading"
          )
      })
    })
  {
    return true;
  }
  if let Some(transcript) = parse_muse_transcript(payload.get("transcript")) {
    if let Some(msgs) = transcript.get("messages").and_then(|m| m.as_array()) {
      for m in msgs.iter().rev() {
        if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
          if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
            if parts.iter().any(|p| {
              let ptype = p
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
              let pstatus = p
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
              if matches!(
                ptype.as_str(),
                "approval" | "permission" | "egress_approval"
              ) {
                return true;
              }
              if matches!(ptype.as_str(), "tool_use" | "tool_call" | "sub_agent") {
                let has_result = p.get("result").is_some_and(|v| !v.is_null());
                let is_terminal_status = matches!(
                  pstatus.as_str(),
                  "completed" | "done" | "succeeded" | "success" | "failed" | "error" | "cancelled"
                );
                let explicit_pending =
                  matches!(pstatus.as_str(), "running" | "pending" | "in_progress");
                return explicit_pending || (!has_result && !is_terminal_status);
              }
              false
            }) {
              return true;
            }
          }
          break;
        }
      }
    }
  }
  false
}

fn percent_encode_path_segment(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  for b in input.as_bytes() {
    match b {
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
      _ => {
        out.push('%');
        out.push_str(&format!("{b:02X}"));
      }
    }
  }
  out
}

fn detect_mime_from_magic(bytes: &[u8]) -> Option<&'static str> {
  if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
    Some("image/png")
  } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
    Some("image/jpeg")
  } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
    Some("image/webp")
  } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
    Some("image/gif")
  } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
    Some("video/mp4")
  } else if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
    Some("video/webm")
  } else if bytes.starts_with(b"ID3") || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0) {
    Some("audio/mpeg")
  } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
    Some("audio/wav")
  } else if bytes.starts_with(b"OggS") {
    Some("audio/ogg")
  } else if bytes.starts_with(b"%PDF-") {
    Some("application/pdf")
  } else {
    None
  }
}

#[derive(Debug, Clone)]
enum MuseMediaSource {
  DataUrl(String),
  DaemonPath(String),
  HttpUrl(String),
}

#[derive(Debug, Clone)]
struct MuseMediaCandidate {
  dedup_key: String,
  kind: String,
  mime_type: Option<String>,
  name: Option<String>,
  source: MuseMediaSource,
  fallback_http_url: Option<String>,
}

fn non_empty_json_str(v: Option<&Value>) -> Option<String> {
  v.and_then(|val| val.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

fn infer_mime_from_ext(name_or_path: &str) -> Option<&'static str> {
  let clean = name_or_path.split(['?', '#']).next().unwrap_or(name_or_path);
  let ext = clean.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
  match ext.as_str() {
    "png" => Some("image/png"),
    "jpg" | "jpeg" => Some("image/jpeg"),
    "webp" => Some("image/webp"),
    "gif" => Some("image/gif"),
    "svg" => Some("image/svg+xml"),
    "mp4" | "m4v" => Some("video/mp4"),
    "webm" => Some("video/webm"),
    "mov" => Some("video/quicktime"),
    "mp3" => Some("audio/mpeg"),
    "wav" => Some("audio/wav"),
    "ogg" => Some("audio/ogg"),
    "m4a" => Some("audio/mp4"),
    "pdf" => Some("application/pdf"),
    _ => None,
  }
}

fn is_muse_daemon_ref_str(raw: &str) -> bool {
  raw.starts_with("sandbox://")
    || raw.contains("/fs/raw/")
    || raw.contains("/media/raw/")
    || raw.starts_with("/home/hatch/")
    || raw.starts_with("workspace/")
    || (raw.starts_with('/') && !raw.starts_with("//"))
}

fn is_muse_user_uploaded_path(path: &str) -> bool {
  let check = |s: &str| {
    s.trim()
      .trim_start_matches('/')
      .to_ascii_lowercase()
      .starts_with("workspace/user/files/")
  };
  if check(path) {
    return true;
  }
  normalize_muse_daemon_rel_path(path)
    .as_deref()
    .is_some_and(check)
}

fn filter_out_muse_uploaded_candidates(
  cands: Vec<MuseMediaCandidate>,
  uploaded_paths: &HashSet<String>,
) -> Vec<MuseMediaCandidate> {
  cands
    .into_iter()
    .filter(|cand| match &cand.source {
      MuseMediaSource::DaemonPath(p) => {
        if is_muse_user_uploaded_path(p) {
          return false;
        }
        let norm = p.trim().trim_start_matches('/');
        !uploaded_paths
          .iter()
          .any(|u| u.trim().trim_start_matches('/').eq_ignore_ascii_case(norm))
      }
      _ => true,
    })
    .collect()
}

fn push_or_update_muse_candidate(
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  cand: MuseMediaCandidate,
) {
  if let Some(&idx) = seen.get(&cand.dedup_key) {
    let existing = &mut out[idx];
    if existing.fallback_http_url.is_none() {
      existing.fallback_http_url = cand.fallback_http_url;
    }
    if existing.mime_type.is_none() {
      existing.mime_type = cand.mime_type;
    }
    if existing.name.is_none() {
      existing.name = cand.name;
    }
    if existing.kind == "file" && cand.kind != "file" {
      existing.kind = cand.kind;
    }
    return;
  }
  seen.insert(cand.dedup_key.clone(), out.len());
  out.push(cand);
}

fn push_daemon_candidate_from_path_with_fallback(
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  raw_path: &str,
  hinted_type: Option<&str>,
  hinted_mime: Option<&str>,
  hinted_name: Option<&str>,
  fallback_http_url: Option<String>,
) {
  let Some(rel) = normalize_muse_daemon_rel_path(raw_path) else {
    return;
  };
  let mime = hinted_mime
    .map(ToString::to_string)
    .or_else(|| infer_mime_from_ext(&rel).map(ToString::to_string));
  let inferred = classify_media_kind(&rel, mime.as_deref(), hinted_name);
  let kind = if inferred == "file" {
    match hinted_type.map(|s| s.to_ascii_lowercase()).as_deref() {
      Some("image") | Some("media") => "image",
      Some("video") => "video",
      Some("audio") => "audio",
      _ => inferred,
    }
  } else {
    inferred
  }
  .to_string();
  let dedup_key = format!("daemon:{rel}");
  push_or_update_muse_candidate(
    out,
    seen,
    MuseMediaCandidate {
      dedup_key,
      kind,
      mime_type: mime,
      name: hinted_name
        .map(ToString::to_string)
        .or_else(|| rel.rsplit('/').next().filter(|s| !s.is_empty()).map(ToString::to_string)),
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url,
    },
  );
}

fn push_daemon_candidate_from_path(
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  raw_path: &str,
  hinted_type: Option<&str>,
  hinted_mime: Option<&str>,
  hinted_name: Option<&str>,
) {
  push_daemon_candidate_from_path_with_fallback(
    out,
    seen,
    raw_path,
    hinted_type,
    hinted_mime,
    hinted_name,
    None,
  );
}

fn parse_maybe_json_value(v: &Value) -> Option<Value> {
  match v {
    Value::Object(_) | Value::Array(_) => Some(v.clone()),
    Value::String(s) => {
      let t = s.trim();
      if t.starts_with('{') || t.starts_with('[') {
        serde_json::from_str::<Value>(t).ok()
      } else {
        None
      }
    }
    _ => None,
  }
}

fn extract_variants_from_media_obj(v: &Value) -> (Option<String>, Option<String>, Option<String>) {
  let Some(parsed) = parse_maybe_json_value(v) else {
    return (None, None, None);
  };
  let Some(obj) = parsed.as_object() else {
    return (None, None, None);
  };
  if let Some(inner_media) = obj.get("media") {
    let inner = extract_variants_from_media_obj(inner_media);
    if inner.0.is_some() {
      return inner;
    }
  }
  let mime = non_empty_json_str(
    obj
      .get("mime_type")
      .or_else(|| obj.get("media_type"))
      .or_else(|| obj.get("content_type"))
      .or_else(|| obj.get("mimeType")),
  );
  let path_hint = non_empty_json_str(obj.get("path"));
  let best_url = obj.get("variants").and_then(|var| {
    non_empty_json_str(var.get("original"))
      .or_else(|| non_empty_json_str(var.get("thumbnail")))
      .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
  });
  (best_url, mime, path_hint)
}

fn extract_variants_for_node(map: &serde_json::Map<String, Value>) -> (Option<String>, Option<String>, Option<String>) {
  if let Some(var) = map.get("variants") {
    if let Some(u) = non_empty_json_str(var.get("original"))
      .or_else(|| non_empty_json_str(var.get("thumbnail")))
      .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
    {
      return (Some(u), None, None);
    }
  }
  for k in ["media", "metadata"] {
    if let Some(child) = map.get(k) {
      let res = extract_variants_from_media_obj(child);
      if res.0.is_some() {
        return res;
      }
    }
  }
  (None, None, None)
}

fn extract_media_paths_from_metadata_output(
  val: &Value,
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  depth: u8,
) {
  if depth > 3 {
    return;
  }
  let parsed_owned;
  let obj = if val.is_object() {
    val
  } else if let Some(s) = val.as_str() {
    let Ok(v) = serde_json::from_str::<Value>(s) else {
      return;
    };
    parsed_owned = v;
    if !parsed_owned.is_object() {
      return;
    }
    &parsed_owned
  } else {
    return;
  };

  let mtype = obj
    .get("media_type")
    .and_then(|v| v.as_str())
    .unwrap_or("image");
  if let Some(arr) = obj.get("media_paths").and_then(|v| v.as_array()) {
    for item in arr {
      if let Some(p) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        push_daemon_candidate_from_path(out, seen, p, Some(mtype), None, None);
      }
    }
  }
  for k in ["output", "stdout"] {
    if let Some(child) = obj.get(k) {
      extract_media_paths_from_metadata_output(child, out, seen, depth + 1);
    }
  }
}

fn is_hex16_image_filename(segment: &str) -> Option<(String, String)> {
  let clean = segment.trim();
  if clean.is_empty() || clean.contains(char::is_whitespace) || clean.contains(']') || clean.contains('[') {
    return None;
  }
  let base = clean.rsplit('/').next().unwrap_or(clean);
  let (stem, ext) = base.rsplit_once('.')?;
  let ext_low = ext.to_ascii_lowercase();
  if !matches!(
    ext_low.as_str(),
    "png" | "jpg" | "jpeg" | "gif" | "webp" | "heic" | "heif" | "avif" | "svg" | "mp4" | "mov" | "webm" | "m4v"
  ) {
    return None;
  }
  if stem.len() >= 16 && stem.bytes().all(|b| b.is_ascii_hexdigit()) {
    let short = format!("{}.{}", &stem[..8], ext_low);
    return Some((clean.to_string(), short));
  }
  None
}

fn parse_muse_bracket_tag(inner: &str) -> Option<MuseMediaCandidate> {
  let trimmed = inner.trim();
  if trimmed.len() < 4 {
    return None;
  }
  let low = trimmed.to_ascii_lowercase();
  if low.starts_with("image:") || low.starts_with("video:") || low.starts_with("audio:") {
    let (prefix_len, fallback_kind) = if low.starts_with("image:") {
      (6, "image")
    } else if low.starts_with("video:") {
      (6, "video")
    } else {
      (6, "audio")
    };
    let rest = trimmed[prefix_len..].trim();
    let mut parts = rest.split_whitespace();
    let mime = parts.next()?.trim();
    let path_str = parts.next()?.trim();
    let expected_prefix = format!("{fallback_kind}/");
    if !mime.to_ascii_lowercase().starts_with(&expected_prefix) || path_str.is_empty() {
      return None;
    }
    if path_str.starts_with("https://") || path_str.starts_with("http://") {
      return Some(MuseMediaCandidate {
        dedup_key: format!("url:{path_str}"),
        kind: fallback_kind.to_string(),
        mime_type: Some(mime.to_string()),
        name: path_str.rsplit('/').next().map(ToString::to_string),
        source: MuseMediaSource::HttpUrl(path_str.to_string()),
        fallback_http_url: None,
      });
    }
    let rel = normalize_muse_daemon_rel_path(path_str)?;
    let name = is_hex16_image_filename(&rel)
      .map(|(_, short)| short)
      .or_else(|| rel.rsplit('/').next().filter(|s| !s.is_empty()).map(ToString::to_string));
    return Some(MuseMediaCandidate {
      dedup_key: format!("daemon:{rel}"),
      kind: fallback_kind.to_string(),
      mime_type: Some(mime.to_string()),
      name,
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url: None,
    });
  }
  if low.starts_with("file:") {
    let rest = trimmed[5..].trim();
    let mut parts = rest.split_whitespace();
    let mime = parts.next()?.trim();
    let path_str = parts.next()?.trim();
    if path_str.is_empty() {
      return None;
    }
    let kind = classify_media_kind(path_str, Some(mime), None).to_string();
    if path_str.starts_with("https://") || path_str.starts_with("http://") {
      return Some(MuseMediaCandidate {
        dedup_key: format!("url:{path_str}"),
        kind,
        mime_type: Some(mime.to_string()),
        name: path_str.rsplit('/').next().map(ToString::to_string),
        source: MuseMediaSource::HttpUrl(path_str.to_string()),
        fallback_http_url: None,
      });
    }
    let rel = normalize_muse_daemon_rel_path(path_str)?;
    return Some(MuseMediaCandidate {
      dedup_key: format!("daemon:{rel}"),
      kind,
      mime_type: Some(mime.to_string()),
      name: rel.rsplit('/').next().filter(|s| !s.is_empty()).map(ToString::to_string),
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url: None,
    });
  }
  if let Some((path_str, short_name)) = is_hex16_image_filename(trimmed) {
    let rel = normalize_muse_daemon_rel_path(&path_str)?;
    let mime = infer_mime_from_ext(&rel).unwrap_or("image/png").to_string();
    let kind = classify_media_kind(&rel, Some(&mime), Some(&short_name)).to_string();
    return Some(MuseMediaCandidate {
      dedup_key: format!("daemon:{rel}"),
      kind,
      mime_type: Some(mime),
      name: Some(short_name),
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url: None,
    });
  }
  None
}

fn collect_muse_bracket_media_tags(text: &str) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
      if let Some(rel_end) = text[i + 1..].find(']') {
        let end = i + 1 + rel_end;
        let inner = &text[i + 1..end];
        let followed_by_paren = bytes.get(end + 1).copied() == Some(b'(');
        if !followed_by_paren && !inner.contains('\n') && !inner.contains('[') {
          if let Some(cand) = parse_muse_bracket_tag(inner) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
            i = end + 1;
            continue;
          }
        }
      }
    }
    if let Some(ch) = text[i..].chars().next() {
      i += ch.len_utf8();
    } else {
      break;
    }
  }
  out
}

fn collect_muse_media_recursive(
  node: &Value,
  depth: usize,
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
) {
  if depth > 16 || out.len() >= 32 {
    return;
  }
  match node {
    Value::Array(arr) => {
      for item in arr {
        collect_muse_media_recursive(item, depth + 1, out, seen);
      }
    }
    Value::Object(map) => {
      if non_empty_json_str(map.get("role"))
        .or_else(|| non_empty_json_str(map.get("sender")))
        .is_some_and(|r| r.eq_ignore_ascii_case("user"))
      {
        return;
      }
      let ptype = non_empty_json_str(map.get("type"))
        .or_else(|| non_empty_json_str(map.get("kind")))
        .unwrap_or_default()
        .to_ascii_lowercase();
      let (variant_url, variant_mime, variant_path) = extract_variants_for_node(map);
      let mime = non_empty_json_str(
        map
          .get("mime_type")
          .or_else(|| map.get("media_type"))
          .or_else(|| map.get("content_type"))
          .or_else(|| map.get("mimeType")),
      )
      .or(variant_mime);
      let name = non_empty_json_str(
        map
          .get("filename")
          .or_else(|| map.get("file_name"))
          .or_else(|| map.get("name"))
          .or_else(|| map.get("title"))
          .or_else(|| map.get("alt"))
          .or_else(|| map.get("label")),
      );

      if ptype == "tool_call" {
        if let Some(res_val) = map.get("result") {
          if let Some(meta_raw) = res_val.get("metadata") {
            let meta_owned = parse_maybe_json_value(meta_raw);
            let meta_ref = meta_owned.as_ref().unwrap_or(meta_raw);
            let ftype = non_empty_json_str(meta_ref.get("file_type"));
            if let Some(paths) = meta_ref.get("file_paths").and_then(|v| v.as_array()) {
              for p_val in paths {
                if let Some(p) = p_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                  push_daemon_candidate_from_path(
                    out,
                    seen,
                    p,
                    ftype.as_deref(),
                    None,
                    None,
                  );
                }
              }
            }
            if let Some(output_val) = meta_ref.get("output") {
              extract_media_paths_from_metadata_output(output_val, out, seen, 0);
            }
          }
        }
      }
      if ptype == "text" {
        if let Some(txt) = map.get("text").and_then(|v| v.as_str()) {
          for cand in collect_markdown_relative_daemon_images(txt) {
            push_or_update_muse_candidate(out, seen, cand);
          }
          for cand in collect_muse_bracket_media_tags(txt) {
            push_or_update_muse_candidate(out, seen, cand);
          }
          for cand in collect_plain_daemon_media_paths(txt) {
            push_or_update_muse_candidate(out, seen, cand);
          }
        }
      }

      let raw_b64 = non_empty_json_str(
        map
          .get("data_base64")
          .or_else(|| map.get("b64_json"))
          .or_else(|| map.get("base64")),
      )
      .or_else(|| {
        let is_b64_typed = matches!(ptype.as_str(), "image" | "base64" | "video" | "audio")
          || mime
            .as_deref()
            .is_some_and(|m| m.starts_with("image/") || m.starts_with("video/") || m.starts_with("audio/"));
        if is_b64_typed {
          non_empty_json_str(map.get("data"))
        } else {
          None
        }
      })
      .or_else(|| {
        let src = map.get("source")?;
        let src_type = non_empty_json_str(src.get("type")).unwrap_or_default();
        if src_type.eq_ignore_ascii_case("base64") {
          non_empty_json_str(src.get("data"))
        } else {
          None
        }
      });
      let source_mime = map
        .get("source")
        .and_then(|s| non_empty_json_str(s.get("media_type").or_else(|| s.get("mime_type"))));
      let effective_mime = mime.or(source_mime);

      let url_field = non_empty_json_str(map.get("url"))
        .or_else(|| {
          map.get("image_url").and_then(|iu| match iu {
            Value::String(_) => non_empty_json_str(Some(iu)),
            Value::Object(_) => non_empty_json_str(iu.get("url")),
            _ => None,
          })
        })
        .or_else(|| non_empty_json_str(map.get("data_url")))
        .or_else(|| non_empty_json_str(map.get("href")))
        .or_else(|| non_empty_json_str(map.get("src")))
        .or_else(|| non_empty_json_str(map.get("uri")))
        .or_else(|| non_empty_json_str(map.get("file_url")))
        .or_else(|| non_empty_json_str(map.get("download_url")))
        .or_else(|| non_empty_json_str(map.get("media_url")))
        .or_else(|| non_empty_json_str(map.get("video_url")));

      let path_field = non_empty_json_str(
        map
          .get("path")
          .or_else(|| map.get("file_path"))
          .or_else(|| map.get("fs_path"))
          .or_else(|| map.get("local_path"))
          .or_else(|| map.get("relative_path"))
          .or_else(|| map.get("image_path"))
          .or_else(|| map.get("media_path"))
          .or_else(|| map.get("video_path"))
          .or_else(|| map.get("output_path")),
      )
      .or(variant_path);

      let mut handled_source = false;
      if let Some(b64) = raw_b64 {
        let data_url = if b64.starts_with("data:") {
          b64
        } else {
          let m = effective_mime
            .as_deref()
            .or_else(|| name.as_deref().and_then(infer_mime_from_ext))
            .unwrap_or("image/png");
          format!("data:{m};base64,{b64}")
        };
        let kind = classify_media_kind(&data_url, effective_mime.as_deref(), name.as_deref()).to_string();
        let dedup_key = format!("b64:{}:{}", data_url.len(), &data_url.chars().take(64).collect::<String>());
        push_or_update_muse_candidate(
          out,
          seen,
          MuseMediaCandidate {
            dedup_key,
            kind,
            mime_type: effective_mime.clone(),
            name: name.clone(),
            source: MuseMediaSource::DataUrl(data_url),
            fallback_http_url: variant_url.clone(),
          },
        );
        handled_source = true;
      }

      if !handled_source {
        if let Some(u) = url_field {
          if u.starts_with("data:") {
            let kind = classify_media_kind(&u, effective_mime.as_deref(), name.as_deref()).to_string();
            let dedup_key = format!("data:{}:{}", u.len(), &u.chars().take(64).collect::<String>());
            push_or_update_muse_candidate(
              out,
              seen,
              MuseMediaCandidate {
                dedup_key,
                kind,
                mime_type: effective_mime.clone(),
                name: name.clone(),
                source: MuseMediaSource::DataUrl(u),
                fallback_http_url: variant_url.clone(),
              },
            );
            handled_source = true;
          } else if is_muse_daemon_ref_str(&u) {
            push_daemon_candidate_from_path_with_fallback(
              out,
              seen,
              &u,
              Some(&ptype),
              effective_mime.as_deref(),
              name.as_deref(),
              variant_url.clone(),
            );
            handled_source = true;
          } else if u.starts_with("https://") || u.starts_with("http://") {
            let inferred = classify_media_kind(&u, effective_mime.as_deref(), name.as_deref());
            let has_media_type = matches!(
              ptype.as_str(),
              "image" | "image_url" | "video" | "audio" | "file" | "file_ref" | "attachment" | "artifact" | "media"
            ) || map.get("image_url").is_some();
            let looks_download = u.to_ascii_lowercase().contains("/download")
              || u.to_ascii_lowercase().contains("download=1")
              || u.contains("media_grant=");
            if has_media_type || inferred != "file" || looks_download {
              let kind = if inferred == "file" && (ptype.starts_with("image") || map.get("image_url").is_some()) {
                "image"
              } else if inferred == "file" && ptype == "video" {
                "video"
              } else if inferred == "file" && ptype == "audio" {
                "audio"
              } else {
                inferred
              }
              .to_string();
              let dedup_key = format!("url:{u}");
              push_or_update_muse_candidate(
                out,
                seen,
                MuseMediaCandidate {
                  dedup_key,
                  kind,
                  mime_type: effective_mime.clone(),
                  name: name.clone(),
                  source: MuseMediaSource::HttpUrl(u),
                  fallback_http_url: variant_url.clone(),
                },
              );
              handled_source = true;
            }
          }
        }
      }

      if !handled_source {
        if let Some(p) = path_field {
          let inferred = classify_media_kind(&p, effective_mime.as_deref(), name.as_deref());
          let is_media_ref = matches!(
            ptype.as_str(),
            "image" | "video" | "audio" | "file" | "file_ref" | "attachment" | "artifact" | "media"
          ) || inferred != "file"
            || map.get("image_path").is_some()
            || map.get("media_path").is_some()
            || map.get("video_path").is_some()
            || variant_url.is_some();
          if is_media_ref {
            push_daemon_candidate_from_path_with_fallback(
              out,
              seen,
              &p,
              Some(&ptype),
              effective_mime.as_deref(),
              name.as_deref(),
              variant_url.clone(),
            );
            handled_source = true;
          }
        }
      }

      if !handled_source {
        if let Some(vurl) = variant_url {
          let inferred = classify_media_kind(&vurl, effective_mime.as_deref(), name.as_deref());
          let kind = if inferred == "file" {
            if ptype == "video" {
              "video"
            } else if ptype == "audio" {
              "audio"
            } else {
              "image"
            }
          } else {
            inferred
          }
          .to_string();
          push_or_update_muse_candidate(
            out,
            seen,
            MuseMediaCandidate {
              dedup_key: format!("url:{vurl}"),
              kind,
              mime_type: effective_mime.clone(),
              name: name.clone(),
              source: MuseMediaSource::HttpUrl(vurl),
              fallback_http_url: None,
            },
          );
        }
      }

      for key in [
        "payload",
        "content",
        "messages",
        "chat_events",
        "events",
        "resources",
        "attachments",
        "files",
        "media",
        "variants",
        "widgets",
        "placeholders",
        "transcript",
        "items",
        "images",
        "videos",
        "video",
        "audios",
        "audio",
        "artifacts",
        "tool_result",
        "tool_call",
        "tool_calls",
        "result",
        "output",
        "part",
        "parts",
        "block",
        "blocks",
        "elements",
        "entries",
        "attachment",
        "file",
        "image",
        "data",
        "message",
        "delta",
        "metadata",
      ] {
        if let Some(child) = map.get(key) {
          if let Some(parsed_str) = child.as_str().and_then(|s| {
            let t = s.trim();
            if t.starts_with('{') || t.starts_with('[') {
              serde_json::from_str::<Value>(t).ok()
            } else {
              None
            }
          }) {
            collect_muse_media_recursive(&parsed_str, depth + 1, out, seen);
          } else {
            collect_muse_media_recursive(child, depth + 1, out, seen);
          }
        }
      }
    }
    _ => {}
  }
}

fn collect_muse_media_candidates(root: &Value) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen = HashMap::new();
  collect_muse_media_recursive(root, 0, &mut out, &mut seen);
  out
}

fn collect_markdown_relative_daemon_images(text: &str) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i + 3 < bytes.len() {
    let is_image = bytes[i] == b'!' && bytes[i + 1] == b'[';
    let is_link = bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!');
    if is_image || is_link {
      let label_start = if is_image { i + 2 } else { i + 1 };
      if let Some(close_bracket) = text[label_start..].find("](") {
        let label = text[label_start..label_start + close_bracket].trim();
        if !label.contains('\n') {
          let url_start = label_start + close_bracket + 2;
          if let Some(close_paren) = text[url_start..].find(')') {
            let target = text[url_start..url_start + close_paren]
              .trim()
              .split_whitespace()
              .next()
              .unwrap_or("")
              .trim_matches(['<', '>']);
            if is_muse_daemon_ref_str(target) {
              let inferred = classify_media_kind(target, None, if label.is_empty() { None } else { Some(label) });
              if is_image || target.contains("/fs/raw/") || target.contains("/media/raw/") || target.starts_with("sandbox://") || inferred != "file" {
                let hinted = if is_image && inferred == "file" { Some("image") } else { None };
                push_daemon_candidate_from_path(
                  &mut out,
                  &mut seen,
                  target,
                  hinted,
                  None,
                  if label.is_empty() { None } else { Some(label) },
                );
              }
            }
            i = url_start + close_paren + 1;
            continue;
          }
        }
      }
    }
    i += 1;
  }
  out
}

fn collect_plain_daemon_media_paths(text: &str) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  for raw_tok in text.split(|c: char| {
    c.is_whitespace() || matches!(c, '`' | '"' | '\'' | '(' | ')' | '<' | '>' | '[' | ']' | ',' | ';')
  }) {
    let tok = raw_tok.trim();
    if tok.len() < 8 {
      continue;
    }
    let starts_daemon = tok.starts_with("workspace/")
      || tok.starts_with("/workspace/")
      || tok.starts_with("/home/hatch/")
      || tok.starts_with("sandbox://")
      || tok.starts_with("/fs/raw/")
      || tok.starts_with("/media/raw/");
    if !starts_daemon {
      continue;
    }
    let ext = tok
      .split(['?', '#'])
      .next()
      .unwrap_or(tok)
      .rsplit_once('.')
      .map(|(_, e)| e.to_ascii_lowercase());
    if !matches!(
      ext.as_deref(),
      Some("mp4" | "mov" | "webm" | "m4v" | "png" | "jpg" | "jpeg" | "webp" | "gif")
    ) {
      continue;
    }
    if is_muse_user_uploaded_path(tok) {
      continue;
    }
    push_daemon_candidate_from_path(&mut out, &mut seen, tok, None, None, None);
  }
  out
}

fn should_strip_bracket_media_tag(inner: &str) -> bool {
  if inner.contains('\n') || inner.contains('[') {
    return false;
  }
  let low = inner.trim().to_ascii_lowercase();
  if low.starts_with("image:")
    || low.starts_with("video:")
    || low.starts_with("audio:")
    || low.starts_with("file:")
  {
    return true;
  }
  is_hex16_image_filename(inner).is_some()
}

fn strip_muse_sandbox_markdown_placeholders(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    if i + 2 < bytes.len() && bytes[i] == b'!' && bytes[i + 1] == b'[' {
      if let Some(close_bracket) = text[i + 2..].find("](") {
        let label = &text[i + 2..i + 2 + close_bracket];
        if !label.contains('\n') {
          let url_start = i + 2 + close_bracket + 2;
          if let Some(close_paren) = text[url_start..].find(')') {
            let target = text[url_start..url_start + close_paren].trim();
            if target.starts_with("sandbox://")
              || target.starts_with("/fs/raw/")
              || target.starts_with("/media/raw/")
              || target.starts_with("workspace/")
            {
              i = url_start + close_paren + 1;
              continue;
            }
          }
        }
      }
    }
    if bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
      if let Some(rel_end) = text[i + 1..].find(']') {
        let end = i + 1 + rel_end;
        let inner = &text[i + 1..end];
        let followed_by_paren = bytes.get(end + 1).copied() == Some(b'(');
        if !followed_by_paren && should_strip_bracket_media_tag(inner) {
          i = end + 1;
          continue;
        }
      }
    }
    if let Some(ch) = text[i..].chars().next() {
      out.push(ch);
      i += ch.len_utf8();
    } else {
      break;
    }
  }
  let mut collapsed = out;
  while collapsed.contains("\n\n\n") {
    collapsed = collapsed.replace("\n\n\n", "\n\n");
  }
  collapsed.trim().to_string()
}

async fn fetch_muse_http_media_data_url(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  url: &str,
  fallback_mime: &str,
) -> Option<String> {
  let provider_id = crate::providers::ProviderId::muse();
  if url.contains("media_grant=") {
    if let Some(data_url) =
      fetch_media_as_data_url(proxy_url, &provider_id, "", url, fallback_mime, 12 * 1024 * 1024).await
    {
      return Some(data_url);
    }
    if cookie_header.trim().is_empty()
      || !crate::protocol_client::is_provider_first_party_media_url(&provider_id, url)
    {
      return None;
    }
  }
  fetch_media_as_data_url(
    proxy_url, &provider_id, cookie_header, url, fallback_mime, 12 * 1024 * 1024,
  )
  .await
}

async fn resolve_muse_media_candidates(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  candidates: Vec<MuseMediaCandidate>,
  state: &mut MuseStreamState,
) {
  for cand in candidates {
    if !state.seen_media_keys.insert(cand.dedup_key.clone()) {
      continue;
    }
    if state.captured_candidates.len() < 24 {
      state.captured_candidates.push(cand.clone());
    }
    if state.studio_no_thumb || state.media.len() >= 12 {
      continue;
    }
    match cand.source {
      MuseMediaSource::DataUrl(data_url) => {
        if !state.media.iter().any(|existing| existing.url == data_url) {
          state.media.push(GroupMediaAttachment {
            kind: cand.kind,
            url: data_url,
            mime_type: cand.mime_type,
            name: cand.name,
            local_path: None,
            text_preview: None,
            size_bytes: None,
            sync_blob_sha256: None,
            content_sha256: None,
          });
        }
      }
      MuseMediaSource::DaemonPath(path) => {
        let max_bytes = if cand.kind == "image" {
          12 * 1024 * 1024
        } else {
          25 * 1024 * 1024
        };
        if let Some((bytes, detected_mime)) = conn
          .fetch_daemon_file_bytes(&path, max_bytes, cand.kind == "image")
          .await
        {
          let mime = cand
            .mime_type
            .clone()
            .or(detected_mime)
            .or_else(|| infer_mime_from_ext(&path).map(ToString::to_string))
            .unwrap_or_else(|| "application/octet-stream".to_string());
          let refined_kind = classify_media_kind(&path, Some(&mime), cand.name.as_deref()).to_string();
          let final_kind = if cand.kind != "file" && refined_kind == "file" {
            cand.kind
          } else {
            refined_kind
          };
          let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
          let data_url = format!("data:{mime};base64,{b64}");
          if !state.media.iter().any(|existing| existing.url == data_url) {
            state.media.push(GroupMediaAttachment {
              kind: final_kind,
              url: data_url,
              mime_type: Some(mime),
              name: cand.name.or_else(|| {
                path
                  .split(['?', '#'])
                  .next()
                  .and_then(|s| s.rsplit('/').next())
                  .filter(|s| !s.is_empty())
                  .map(ToString::to_string)
              }),
              local_path: None,
              text_preview: None,
              size_bytes: Some(bytes.len() as u64),
              sync_blob_sha256: None,
              content_sha256: None,
            });
          }
        } else if let Some(ref fallback_url) = cand.fallback_http_url {
          let fallback_mime = cand
            .mime_type
            .as_deref()
            .or_else(|| infer_mime_from_ext(&path))
            .unwrap_or("image/png");
          let final_url = if cand.kind == "image" {
            fetch_muse_http_media_data_url(proxy_url, cookie_header, fallback_url, fallback_mime)
              .await
              .unwrap_or_else(|| fallback_url.clone())
          } else {
            fallback_url.clone()
          };
          eprintln!("[muse-media] daemon path {} fell back to HTTP url (data={})", path, final_url.starts_with("data:"));
          if !state.media.iter().any(|existing| existing.url == final_url) {
            state.media.push(GroupMediaAttachment {
              kind: cand.kind,
              url: final_url,
              mime_type: cand.mime_type,
              name: cand.name,
              local_path: None,
              text_preview: None,
              size_bytes: None,
              sync_blob_sha256: None,
              content_sha256: None,
            });
          }
        }
      }
      MuseMediaSource::HttpUrl(url) => {
        let final_url = if cand.kind == "image" {
          let fallback_mime = cand.mime_type.as_deref().unwrap_or("image/png");
          fetch_muse_http_media_data_url(proxy_url, cookie_header, &url, fallback_mime)
            .await
            .unwrap_or(url)
        } else {
          url
        };
        if !state.media.iter().any(|existing| existing.url == final_url) {
          state.media.push(GroupMediaAttachment {
            kind: cand.kind,
            url: final_url,
            mime_type: cand.mime_type,
            name: cand.name,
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

fn muse_field<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
  [entry, entry.get("payload").unwrap_or(&Value::Null)]
    .into_iter()
    .filter_map(|v| v.get(key)?.as_str().map(str::trim))
    .find(|s| !s.is_empty())
}

fn muse_event_name(entry: &Value) -> &str {
  muse_field(entry, "event").or_else(|| muse_field(entry, "event_name")).unwrap_or("")
}

fn history_entry_role(entry: &Value) -> String {
  let event = muse_event_name(entry);
  let role = muse_field(entry, "role")
    .or_else(|| (!event.is_empty()).then_some(event))
    .or_else(|| muse_field(entry, "type"))
    .unwrap_or("")
    .to_ascii_lowercase();
  if event.eq_ignore_ascii_case("message.user") || role.ends_with(".user") {
    "user".to_string()
  } else if role.ends_with(".assistant") {
    "assistant".to_string()
  } else {
    role
  }
}

fn muse_origin(entry: &Value) -> Option<&str> {
  let payload = entry.get("payload").unwrap_or(entry);
  payload.pointer("/chat_context/device_id")
    .or_else(|| payload.pointer("/metadata/client_device_id"))
    .and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn muse_execution_id(entry: &Value) -> Option<&str> {
  entry.get("payload").unwrap_or(entry).pointer("/metadata/root_message_execution_id")
    .and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn muse_meta_str<'a>(entry: &'a Value, path: &str) -> Option<&'a str> {
  entry
    .get("payload")
    .and_then(|p| p.pointer(path))
    .or_else(|| entry.pointer(path))
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn muse_user_matches(entry: &Value, node: &str) -> bool {
  !node.is_empty()
    && [
      muse_field(entry, "node_id"),
      muse_field(entry, "client_node_id"),
      muse_field(entry, "request_id"),
      muse_origin(entry),
      muse_field(entry, "message_id"),
      muse_field(entry, "id"),
      muse_meta_str(entry, "/metadata/node_id"),
      muse_meta_str(entry, "/metadata/client_node_id"),
    ]
    .into_iter()
    .any(|cand| cand == Some(node))
}

fn muse_history_entries_sorted<'a>(hist_val: &'a Value) -> Vec<&'a Value> {
  let root = hist_val
    .get("data")
    .or_else(|| hist_val.get("result"))
    .unwrap_or(hist_val);
  let Some(arr) = root
    .get("chat_events")
    .or_else(|| root.get("messages"))
    .or_else(|| root.get("items"))
    .unwrap_or(root)
    .as_array()
  else {
    return Vec::new();
  };
  let mut entries: Vec<&'a Value> = arr.iter().collect();
  let seqs: Vec<i64> = entries
    .iter()
    .filter_map(|e| e.get("seq").and_then(Value::as_i64))
    .collect();
  if seqs.len() >= 2 && seqs.first() > seqs.last() {
    entries.sort_by_key(|e| e.get("seq").and_then(Value::as_i64).unwrap_or(i64::MAX));
  }
  entries
}

fn muse_history_turn_window<'a>(
  hist_val: &'a Value,
  node: &str,
) -> Option<(&'a Value, Vec<&'a Value>)> {
  let entries = muse_history_entries_sorted(hist_val);
  if entries.is_empty() {
    return None;
  }
  let mut matches = entries
    .iter()
    .copied()
    .enumerate()
    .filter(|(_, entry)| history_entry_role(entry) == "user" && muse_user_matches(entry, node));
  let (idx, user) = matches.next()?;
  if matches.next().is_some() {
    return None;
  }
  let end_rel = entries[idx + 1..]
    .iter()
    .position(|e| history_entry_role(e) == "user")
    .unwrap_or(entries.len() - (idx + 1));
  Some((user, entries[idx + 1..idx + 1 + end_rel].to_vec()))
}

fn muse_history_turn<'a>(
  hist_val: &'a Value,
  sent_node_id: &str,
  seen_message_ids: Option<&HashSet<String>>,
) -> Vec<&'a Value> {
  let node = sent_node_id.trim();
  if let Some((user, window)) = muse_history_turn_window(hist_val, node) {
    let execution = muse_execution_id(user);
    return window
      .into_iter()
      .filter(|e| {
        if muse_origin(e).is_some_and(|origin| origin != node)
          || execution.zip(muse_execution_id(e)).is_some_and(|(a, b)| a != b)
        {
          return false;
        }
        muse_field(e, "reply_to_message_id").is_none_or(|parent| {
          parent == node
            || muse_field(user, "message_id") == Some(parent)
            || muse_field(user, "id") == Some(parent)
        })
      })
      .collect();
  }
  let Some(ids) = seen_message_ids.filter(|ids| node.is_empty() && !ids.is_empty()) else {
    return Vec::new();
  };
  muse_history_entries_sorted(hist_val)
    .into_iter()
    .filter(|e| {
      history_entry_role(e) == "assistant"
        && muse_field(e, "message_id")
          .or_else(|| muse_field(e, "id"))
          .is_some_and(|id| ids.contains(id))
    })
    .collect()
}

fn muse_studio_history_turn<'a>(hist_val: &'a Value, sent_node_id: &str) -> Vec<&'a Value> {
  let node = sent_node_id.trim();
  muse_history_turn_window(hist_val, node)
    .map(|(_, window)| window)
    .unwrap_or_default()
}

fn muse_studio_latest_history_turn<'a>(hist_val: &'a Value) -> Vec<&'a Value> {
  let entries = muse_history_entries_sorted(hist_val);
  let Some(idx) = entries
    .iter()
    .rposition(|entry| history_entry_role(entry) == "user")
  else {
    return Vec::new();
  };
  entries[idx + 1..].to_vec()
}

fn extract_muse_media_from_entries(entries: &[&Value]) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  for entry in entries {
    for cand in collect_muse_media_candidates(entry) {
      push_or_update_muse_candidate(&mut out, &mut seen, cand);
    }
    let payload = entry.get("payload").unwrap_or(entry);
    for container in [*entry, payload] {
      for dt_key in ["display_text", "content"] {
        if let Some(dt) = container.get(dt_key).and_then(|v| v.as_str()) {
          for cand in collect_markdown_relative_daemon_images(dt) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
          }
          for cand in collect_muse_bracket_media_tags(dt) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
          }
          for cand in collect_plain_daemon_media_paths(dt) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
          }
        }
      }
    }
  }
  filter_out_muse_uploaded_candidates(out, &HashSet::new())
}

fn extract_current_turn_history_media_candidates(
  hist_val: &Value,
  sent_node_id: &str,
  seen_message_ids: &HashSet<String>,
) -> Vec<MuseMediaCandidate> {
  let entries = muse_history_turn(hist_val, sent_node_id, Some(seen_message_ids));
  extract_muse_media_from_entries(&entries)
}

fn extract_muse_value_text(val: &Value) -> Option<String> {
  if let Some(s) = val.as_str() {
    let trimmed = s.trim();
    if !trimmed.is_empty() {
      return Some(trimmed.to_string());
    }
    return None;
  }
  if let Some(arr) = val.as_array() {
    let mut parts = Vec::new();
    for item in arr {
      if let Some(obj) = item.as_object() {
        let block_type = obj
          .get("type")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_ascii_lowercase();
        if matches!(block_type.as_str(), "thinking" | "reasoning" | "tool_call" | "tool_use") {
          continue;
        }
        if let Some(t) = obj.get("text").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
          parts.push(t.to_string());
        }
      } else if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(s.to_string());
      }
    }
    if !parts.is_empty() {
      return Some(parts.join("\n"));
    }
  }
  None
}

fn extract_muse_reply_text_from_entries(entries: &[&Value]) -> String {
  let mut chunks: Vec<String> = Vec::new();
  for entry in entries {
    let payload = entry.get("payload").unwrap_or(entry);
    if history_entry_role(entry) != "assistant" || is_muse_subagent_event(entry, payload) {
      continue;
    }
    let candidate = entry
      .get("display_text")
      .and_then(extract_muse_value_text)
      .or_else(|| payload.get("display_text").and_then(extract_muse_value_text))
      .or_else(|| entry.get("content").and_then(extract_muse_value_text))
      .or_else(|| payload.get("content").and_then(extract_muse_value_text))
      .or_else(|| entry.get("text").and_then(extract_muse_value_text))
      .or_else(|| payload.get("text").and_then(extract_muse_value_text));
    if let Some(txt) = candidate {
      if !chunks.iter().any(|existing| existing == &txt) {
        chunks.push(txt);
      }
    }
  }
  chunks.join("\n\n")
}

fn extract_current_turn_history_reply_text(hist_val: &Value, sent_node_id: &str) -> String {
  let entries = muse_history_turn(hist_val, sent_node_id, None);
  extract_muse_reply_text_from_entries(&entries)
}

async fn reconnect_and_resubscribe_muse(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
) -> bool {
  let Ok(client) = build_protocol_http_client(proxy_url, 20) else {
    return false;
  };
  let ProtocolOutcome::Ok(mut fresh_conn) =
    connect_muse_noise(&client, proxy_url, cookie_header).await
  else {
    return false;
  };
  if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
    let sub_body = serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string();
    if fresh_conn
      .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
      .await
      .is_ok()
    {
      fresh_conn.await_subscribe_ack(Duration::from_secs(2)).await;
    }
  }
  *conn = fresh_conn;
  true
}

async fn merge_studio_history_into_stream_state(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  hist_val: &Value,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
  let entries = muse_studio_history_turn(hist_val, &state.sent_node_id);
  for entry in &entries {
    if let Some(mid) = muse_field(entry, "message_id").or_else(|| muse_field(entry, "id")) {
      state.seen_message_ids.insert(mid.to_string());
    }
  }
  let (hist_text, hist_cands) =
    collect_studio_history_candidates_and_text(hist_val, &state.sent_node_id);
  let mut updated = false;
  if !hist_text.trim().is_empty() {
    for para in hist_text
      .split("\n\n")
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      if append_muse_bubble_text(state, None, para, progress_tx) {
        state.saw_message_done = true;
        updated = true;
      }
    }
  }
  let new_cands: Vec<MuseMediaCandidate> =
    filter_out_muse_uploaded_candidates(hist_cands, &HashSet::new())
      .into_iter()
      .filter(|c| !state.seen_media_keys.contains(&c.dedup_key))
      .collect();
  if !new_cands.is_empty() {
    resolve_muse_media_candidates(conn, proxy_url, cookie_header, new_cands, state).await;
    updated = true;
  }
  if updated {
    state.last_meaningful_event_at = Instant::now();
  }
  muse_state_has_expected_media(state)
}

async fn poll_studio_history_into_stream_state(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
  if state.sent_node_id.trim().is_empty() {
    return false;
  }
  let Some(sid) = state
    .session_id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  else {
    return false;
  };
  let hist_path = muse_history_path_with_limit(Some(sid), 60);
  let mut hist_res = conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
    .await;
  if hist_res.is_err()
    && reconnect_and_resubscribe_muse(conn, proxy_url, cookie_header, Some(sid)).await
  {
    hist_res = conn
      .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
      .await;
  }
  match hist_res {
    Ok((st, hist_val)) if (200..300).contains(&st) => {
      merge_studio_history_into_stream_state(
        conn,
        proxy_url,
        cookie_header,
        &hist_val,
        state,
        progress_tx,
      )
      .await
    }
    _ => false,
  }
}

async fn try_recover_muse_reply_from_history(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
) {
  if state.sent_node_id.trim().is_empty() || !state.reply_text.trim().is_empty() {
    return;
  }
  let hist_path = muse_history_path(state.session_id.as_deref());
  let mut hist_res = conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(8))
    .await;
  if hist_res.is_err() {
    if let Ok(client) = build_protocol_http_client(proxy_url, 20) {
      if let ProtocolOutcome::Ok(fresh_conn) =
        connect_muse_noise(&client, proxy_url, cookie_header).await
      {
        *conn = fresh_conn;
        hist_res = conn
          .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(8))
          .await;
      }
    }
  }
  if let Ok((st, hist_val)) = hist_res {
    if (200..300).contains(&st) {
      let recovered = extract_current_turn_history_reply_text(&hist_val, &state.sent_node_id);
      if !recovered.trim().is_empty() {
        state.reply_text = recovered;
        eprintln!(
          "[muse-stream] recovered reply from /chat/history len={}",
          state.reply_text.len()
        );
      }
      if state.media.is_empty() {
        let hist_cands = extract_current_turn_history_media_candidates(
          &hist_val,
          &state.sent_node_id,
          &state.seen_message_ids,
        );
        if !hist_cands.is_empty() {
          resolve_muse_media_candidates(conn, proxy_url, cookie_header, hist_cands, state).await;
        }
      }
    }
  }
}

async fn finalize_muse_reply_media(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
) {
  let mut text_cands = collect_markdown_relative_daemon_images(&state.reply_text);
  text_cands.extend(collect_muse_bracket_media_tags(&state.reply_text));
  if !text_cands.is_empty() {
    resolve_muse_media_candidates(conn, proxy_url, cookie_header, text_cands, state).await;
  }
  for item in crate::protocol_client::extract_markdown_media(&state.reply_text) {
    let cand_key = format!("md:{}", item.url);
    if state.seen_media_keys.insert(cand_key.clone()) && state.captured_candidates.len() < 24 {
      let source = if is_muse_daemon_ref_str(&item.url) {
        let rel = normalize_muse_daemon_rel_path(&item.url).unwrap_or_else(|| item.url.clone());
        MuseMediaSource::DaemonPath(rel)
      } else {
        MuseMediaSource::HttpUrl(item.url.clone())
      };
      state.captured_candidates.push(MuseMediaCandidate {
        dedup_key: cand_key,
        kind: item.kind.clone(),
        mime_type: item.mime_type.clone(),
        name: item.name.clone(),
        source,
        fallback_http_url: None,
      });
    }
    if !state.studio_no_thumb
      && state.media.len() < 12
      && !state.media.iter().any(|m| m.url == item.url)
    {
      state.media.push(item);
    }
  }
  let hist_path = if state.expected_media_kind.is_some() && !state.sent_node_id.trim().is_empty() {
    muse_history_path_with_limit(state.session_id.as_deref(), 60)
  } else {
    muse_history_path(state.session_id.as_deref())
  };
  match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
    .await
  {
    Ok((st, val)) if (200..300).contains(&st) => {
      let hist_cands = if state.expected_media_kind.is_some() && !state.sent_node_id.trim().is_empty() {
        collect_studio_history_candidates_and_text(&val, &state.sent_node_id).1
      } else {
        extract_current_turn_history_media_candidates(
          &val,
          &state.sent_node_id,
          &state.seen_message_ids,
        )
      };
      let cand_count = hist_cands.len();
      if !hist_cands.is_empty() {
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, hist_cands, state).await;
      }
      eprintln!(
        "[muse-media] /chat/history fallback candidates={} resolved_media={}",
        cand_count,
        state.media.len()
      );
    }
    Ok((st, _)) => {
      eprintln!("[muse-media] /chat/history fallback HTTP {}", st);
    }
    Err(err) => {
      eprintln!("[muse-media] /chat/history fallback err: {}", err);
    }
  }
  state.reply_text = strip_muse_sandbox_markdown_placeholders(&state.reply_text);
}

struct MuseStreamState {
  reply_text: String,
  media: Vec<GroupMediaAttachment>,
  seen_media_keys: HashSet<String>,
  captured_candidates: Vec<MuseMediaCandidate>,
  studio_no_thumb: bool,
  expected_media_kind: Option<String>,
  sent_node_id: String,
  session_id: Option<String>,
  execution_id: Option<String>,
  seen_message_ids: HashSet<String>,
  root_agent_id: Option<String>,
  active_subagent_count: u64,
  appended_msg_ids: HashSet<String>,
  last_emit_at: Instant,
  last_emit_len: usize,
  last_text_at: Instant,
  cur_msg_has_text: bool,
  need_paragraph_sep: bool,
  saw_message_done: bool,
  last_activity_code: String,
  chat_stream_ended: bool,
  last_meaningful_event_at: Instant,
  settle_deadline: Option<tokio::time::Instant>,
  root_completed_bubbles: u32,
  last_status_sig: Option<(Option<String>, String, u64)>,
  had_progress_event: bool,
  malformed_event_lines: u64,
  turn_started_unix_ms: Option<i64>,
}

fn muse_state_has_output(state: &MuseStreamState) -> bool {
  !state.reply_text.trim().is_empty()
    || !state.media.is_empty()
    || !state.captured_candidates.is_empty()
}

/// Whether an Ok reply actually carries something the caller can show.
/// Captured candidates alone do not count for ordinary chat: they may
/// all fail media resolution, which previously produced an Ok empty
/// reply. Studio generation (`expected_media_kind` set) is the one
/// exception — its caller resolves media from the returned candidates.
fn muse_reply_is_deliverable(state: &MuseStreamState) -> bool {
  !state.reply_text.trim().is_empty()
    || !state.media.is_empty()
    || (state.expected_media_kind.is_some() && !state.captured_candidates.is_empty())
}

const MUSE_EMPTY_REPLY_MSG: &str =
  "Muse 原生协议未收到可显示的回复内容（文本与媒体均为空），请点击「同步回复」或稍后重试";
const MUSE_INCOMPLETE_NOTE: &str = "（回复可能不完整，可重试或同步）";

/// Whether a streamed reply that is about to be returned as `Ok` is
/// proven complete, as opposed to partial output collected before an
/// idle/hard timeout or disconnect. Complete requires a root
/// message_done/message.assistant signal with no subagent, waiting,
/// approval or otherwise active activity still outstanding — a first
/// bubble finishing while a follow-up bubble or subagent is still
/// generating is partial, never a clean Done. Studio generation is
/// complete once the expected media actually arrived (its caller
/// resolves media from candidates and ignores this flag).
fn muse_stream_exit_is_complete(
  saw_message_done: bool,
  active_subagent_count: u64,
  last_activity_code: &str,
  expected_media_kind: Option<&str>,
  has_expected_media: bool,
) -> bool {
  if expected_media_kind.is_some_and(|k| !k.trim().is_empty()) && has_expected_media {
    return true;
  }
  saw_message_done
    && active_subagent_count == 0
    && !is_muse_waiting_activity(last_activity_code)
    && !is_muse_approval_activity(last_activity_code)
    && !is_muse_active_activity(last_activity_code)
}

fn muse_state_exit_is_complete(state: &MuseStreamState) -> bool {
  muse_stream_exit_is_complete(
    state.saw_message_done,
    state.active_subagent_count,
    &state.last_activity_code,
    state.expected_media_kind.as_deref(),
    muse_state_has_expected_media(state),
  )
}

/// Append the incomplete-reply note exactly once (partial exits).
fn append_muse_incomplete_note(state: &mut MuseStreamState) {
  if state.reply_text.trim().is_empty() {
    state.reply_text = MUSE_INCOMPLETE_NOTE.to_string();
  } else if !state.reply_text.contains(MUSE_INCOMPLETE_NOTE) {
    if !state.reply_text.ends_with('\n') {
      state.reply_text.push_str("\n\n");
    }
    state.reply_text.push_str(MUSE_INCOMPLETE_NOTE);
  }
}

/// Passthrough outcome from event/approval handling inside the stream
/// loop, with its completeness flag: the only `Ok` such handling
/// produces is a terminal turn error with deliverable text (the turn
/// is over, nothing more will arrive), so `Ok` there is complete;
/// NeedsAuth/NeedsApproval/FallbackWebView carry no complete reply.
fn muse_stream_passthrough(
  outcome: ProtocolOutcome<ProtocolReply>,
  candidates: Vec<MuseMediaCandidate>,
) -> (ProtocolOutcome<ProtocolReply>, Vec<MuseMediaCandidate>, bool) {
  let complete = matches!(outcome, ProtocolOutcome::Ok(_));
  (outcome, candidates, complete)
}

fn is_muse_candidate_uploaded(cand: &MuseMediaCandidate) -> bool {
  matches!(&cand.source, MuseMediaSource::DaemonPath(p) if is_muse_user_uploaded_path(p))
}

fn muse_candidate_matches_expected_kind(cand: &MuseMediaCandidate, expected: &str) -> bool {
  if is_muse_candidate_uploaded(cand) {
    return false;
  }
  if cand.kind.trim().eq_ignore_ascii_case(expected) {
    return true;
  }
  let path_or_name = match &cand.source {
    MuseMediaSource::DaemonPath(p) | MuseMediaSource::HttpUrl(p) => Some(p.as_str()),
    MuseMediaSource::DataUrl(_) => None,
  };
  let mime = cand.mime_type.as_deref();
  let classified = path_or_name
    .map(|p| classify_media_kind(p, mime, cand.name.as_deref()))
    .or_else(|| cand.name.as_deref().map(|n| classify_media_kind(n, mime, Some(n))))
    .unwrap_or("");
  classified.eq_ignore_ascii_case(expected)
}

fn muse_state_has_expected_media(state: &MuseStreamState) -> bool {
  let Some(expected) = state
    .expected_media_kind
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  else {
    return true;
  };
  state
    .media
    .iter()
    .any(|m| m.kind.eq_ignore_ascii_case(expected))
    || state
      .captured_candidates
      .iter()
      .any(|c| muse_candidate_matches_expected_kind(c, expected))
}

fn muse_awaiting_expected_media(state: &MuseStreamState) -> bool {
  state.expected_media_kind.is_some() && !muse_state_has_expected_media(state)
}

/// Settle window once the turn is confirmed over (agent reported idle, or
/// the chat stream physically ended): only drains already-queued tail
/// events, so 600ms is enough. Any late text/tool/status event clears or
/// re-arms the deadline, and expiry drains queued lines and re-checks for
/// a pending approval before returning, so arriving chunks extend the wait.
const MUSE_SETTLE_CONFIRMED_MS: u64 = 600;
/// Settle window after message_done while activity is neither idle nor
/// stream-ended: a follow-up bubble may still start, so keep a longer
/// guard (was 4500ms; late events clear/re-arm as above).
const MUSE_SETTLE_UNCONFIRMED_MS: u64 = 1500;

fn muse_can_arm_settle(state: &MuseStreamState) -> bool {
  muse_state_has_output(state) && !muse_awaiting_expected_media(state)
}

fn muse_text_promises_async_media(text: &str) -> bool {
  let lower = text.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return false;
  }
  const KEYWORDS: &[&str] = &[
    "生成好我直接",
    "生成好后",
    "生成完成后",
    "做好了发给你",
    "做好发给你",
    "好了发给你",
    "发到这里",
    "发到会话",
    "直接把",
    "重新生成",
    "正在生成",
    "正在渲染",
    "正在制作",
    "开始生成",
    "开始渲染",
    "生成中",
    "渲染中",
    "处理中",
    "已提交",
    "排队中",
    "请稍等",
    "请稍候",
    "稍等",
    "稍后发",
    "generating",
    "rendering",
    "will send",
    "i'll send",
    "once ready",
    "when it's ready",
    "as soon as",
    "queued",
  ];
  KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn muse_text_looks_like_refusal_or_error(text: &str) -> bool {
  let lower = text.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return false;
  }
  const KEYWORDS: &[&str] = &[
    "无法",
    "不能",
    "不支持",
    "没有权限",
    "拒绝",
    "违规",
    "报错",
    "失败",
    "出错",
    "错误",
    "抱歉",
    "sorry",
    "cannot",
    "can't",
    "unable",
    "refuse",
    "failed",
    "error",
  ];
  KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn muse_event_message_id<'a>(ev: &'a Value, payload: &'a Value) -> Option<&'a str> {
  ev.get("message_id")
    .or_else(|| payload.get("message_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn record_muse_event_message_id(ev: &Value, payload: &Value, seen_ids: &mut HashSet<String>) {
  if let Some(mid) = muse_event_message_id(ev, payload) {
    seen_ids.insert(mid.to_string());
  }
}

fn append_muse_bubble_text(
  state: &mut MuseStreamState,
  msg_id: Option<&str>,
  raw_text: &str,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
  let clean = raw_text.trim();
  if clean.is_empty() {
    return false;
  }
  if let Some(mid) = msg_id {
    if state.appended_msg_ids.contains(mid) {
      return false;
    }
  }
  if state.reply_text.trim() == clean || state.reply_text.contains(clean) {
    if let Some(mid) = msg_id {
      state.appended_msg_ids.insert(mid.to_string());
    }
    return false;
  }
  if !state.reply_text.trim().is_empty() {
    state.reply_text.push_str("\n\n");
  }
  state.reply_text.push_str(clean);
  if let Some(mid) = msg_id {
    state.appended_msg_ids.insert(mid.to_string());
  }
  state.last_text_at = Instant::now();
  if let Some(ref tx) = progress_tx {
    let _ = tx.send(state.reply_text.clone());
    state.last_emit_at = Instant::now();
    state.last_emit_len = state.reply_text.len();
  }
  true
}

fn apply_root_agent_status_update(state: &mut MuseStreamState, payload: &Value) -> String {
  state.active_subagent_count = payload
    .get("count")
    .or_else(|| payload.get("subagent_count"))
    .and_then(|v| v.as_u64())
    .unwrap_or(0);
  let code = payload
    .get("activity_code")
    .or_else(|| payload.get("status"))
    .or_else(|| payload.get("state"))
    .or_else(|| payload.get("phase"))
    .or_else(|| payload.get("activity"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  state.last_activity_code = code.clone();
  code
}

fn muse_turn_still_working(payload: &Value, state: &MuseStreamState) -> bool {
  muse_message_done_has_pending_work(payload)
    || state.active_subagent_count > 0
    || is_muse_waiting_activity(&state.last_activity_code)
}

pub struct MuseInlineAutoApprove<'a> {
  pub enabled: &'a std::sync::atomic::AtomicBool,
  pub max_rounds: usize,
  pub pick_decision: &'a (dyn Fn(&DirectApprovalRequest) -> Option<String> + Send + Sync),
}

async fn try_handle_muse_approval(
  conn: &mut MuseNoiseConn,
  state: &mut MuseStreamState,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
  mut approval: DirectApprovalRequest,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  if approval
    .conversation_id
    .as_deref()
    .is_none_or(|s| s.trim().is_empty())
  {
    if let Some(ref sid) = state.session_id {
      if !sid.trim().is_empty() {
        approval.conversation_id = Some(sid.clone());
      }
    }
  }
  if let Some(aa) = auto_approve {
    if aa.enabled.load(std::sync::atomic::Ordering::SeqCst) && *auto_rounds < aa.max_rounds {
      if let Some(decision) = (aa.pick_decision)(&approval) {
        let aid = approval.approval_id.trim().to_string();
        if !aid.is_empty() {
          match conn
            .decide_approval(
              &aid,
              &decision,
              approval.message_revision,
              approval.allow_always_scope.as_deref(),
              Duration::from_secs(12),
            )
            .await
          {
            Ok((status, resp_val)) => {
              if (200..300).contains(&status) || matches!(status, 404 | 409 | 410) {
                ignored_approval_ids.insert(aid.clone());
                *auto_rounds += 1;
                state.settle_deadline = None;
                state.last_meaningful_event_at = Instant::now();
                *idle_deadline =
                  (tokio::time::Instant::now() + Duration::from_secs(75)).min(hard_deadline);
                eprintln!(
                  "[muse-auto-approve] inline resolved round={} aid={} decision={} status={}",
                  *auto_rounds, aid, decision, status
                );
                return None;
              }
              if matches!(status, 400 | 422) && decision.to_ascii_lowercase().contains("always") {
                if let Some(fallback_opt) = approval.options.iter().find(|o| {
                  !o.destructive
                    && matches!(
                      o.decision.trim().to_ascii_lowercase().as_str(),
                      "allow_once" | "allow" | "approve"
                    )
                }) {
                  if let Ok((fb_status, _)) = conn
                    .decide_approval(
                      &aid,
                      &fallback_opt.decision,
                      approval.message_revision,
                      None,
                      Duration::from_secs(12),
                    )
                    .await
                  {
                    if (200..300).contains(&fb_status) || matches!(fb_status, 404 | 409 | 410) {
                      ignored_approval_ids.insert(aid.clone());
                      *auto_rounds += 1;
                      state.settle_deadline = None;
                      state.last_meaningful_event_at = Instant::now();
                      *idle_deadline =
                        (tokio::time::Instant::now() + Duration::from_secs(75)).min(hard_deadline);
                      eprintln!(
                        "[muse-auto-approve] inline fallback resolved round={} aid={} decision={} status={}",
                        *auto_rounds, aid, fallback_opt.decision, fb_status
                      );
                      return None;
                    }
                  }
                }
              }
              if status == 401 {
                return Some(ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string()));
              }
              eprintln!(
                "[muse-auto-approve] inline decide HTTP {} aid={}: {}",
                status, aid, resp_val
              );
            }
            Err(err) => {
              eprintln!("[muse-auto-approve] inline decide err aid={}: {}", aid, err);
            }
          }
        }
      }
    }
  }
  Some(ProtocolOutcome::NeedsApproval {
    partial_text: state.reply_text.clone(),
    thread_url: None,
    approval,
  })
}

/// Terminal turn-level error events. Tool-level failures
/// (`tool.*.failed` etc.) are deliberately excluded: the agent can
/// recover from those inside the same turn.
fn is_muse_terminal_error_event(ev_low: &str) -> bool {
  if ev_low.starts_with("tool.") || ev_low.starts_with("subagent.") {
    return false;
  }
  matches!(
    ev_low,
    "error"
      | "delta.error"
      | "turn.error"
      | "turn.failed"
      | "message.error"
      | "message.failed"
      | "chat.error"
      | "chat.failed"
      | "stream.error"
      | "session.error"
      | "agent.error"
      | "agent.failed"
  )
}

fn muse_error_event_reason(ev: &Value, payload: &Value, ev_name: &str) -> String {
  fn text_of(v: Option<&Value>) -> Option<String> {
    match v {
      Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
      Some(Value::Object(obj)) => ["message", "detail", "error", "reason", "code"]
        .into_iter()
        .find_map(|k| text_of(obj.get(k))),
      _ => None,
    }
  }
  let reason = text_of(payload.get("error"))
    .or_else(|| text_of(ev.get("error")))
    .or_else(|| text_of(payload.get("message")))
    .or_else(|| text_of(payload.get("detail")))
    .or_else(|| text_of(payload.get("reason")))
    .or_else(|| text_of(ev.get("message")));
  match reason {
    Some(r) => {
      let r: String = r.chars().take(300).collect();
      format!("Muse 服务端返回错误（{ev_name}）：{r}")
    }
    None => format!("Muse 服务端返回错误（{ev_name}），本轮回复已终止"),
  }
}

async fn process_muse_event_line(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  line: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  let ev = match serde_json::from_str::<Value>(line) {
    Ok(ev) => ev,
    Err(err) => {
      state.malformed_event_lines = state.malformed_event_lines.saturating_add(1);
      if state.malformed_event_lines == 1 {
        let example: String = line.chars().take(200).collect();
        eprintln!(
          "[muse-stream] malformed event line (counting further ones silently): {err}: {example}"
        );
      }
      return None;
    }
  };
  let ev_name = muse_event_name(&ev);
  let ev_low = ev_name.to_ascii_lowercase();
  let payload = ev.get("payload").unwrap_or(&Value::Null);
  let is_subagent = is_muse_subagent_event(&ev, payload);
  if !state.sent_node_id.is_empty() {
    if muse_origin(&ev).is_some_and(|id| id != state.sent_node_id)
      || state.execution_id.as_deref().zip(muse_execution_id(&ev)).is_some_and(|(a, b)| a != b)
    {
      return None;
    }
    if !is_subagent && ev_name == "message.user" && muse_user_matches(&ev, &state.sent_node_id) {
      if let Some(id) = muse_execution_id(&ev) {
        state.execution_id = Some(id.to_owned());
      }
    }
  }
  if !is_subagent && is_muse_terminal_error_event(&ev_low) {
    let reason = muse_error_event_reason(&ev, payload, &ev_name);
    eprintln!("[muse-stream] terminal error event {ev_name}: {reason}");
    if muse_reply_is_deliverable(state) {
      if !state.reply_text.trim().is_empty() {
        if !state.reply_text.ends_with('\n') {
          state.reply_text.push_str("\n\n");
        }
        state
          .reply_text
          .push_str(&format!("（回复中断：{reason}）"));
      }
      return Some(ProtocolOutcome::Ok(ProtocolReply {
        text: std::mem::take(&mut state.reply_text),
        media: std::mem::take(&mut state.media),
        thread_url: None,
      }));
    }
    let lower = reason.to_ascii_lowercase();
    if lower.contains("401") || lower.contains("unauthorized") {
      return Some(ProtocolOutcome::NeedsAuth(reason));
    }
    return Some(ProtocolOutcome::FallbackWebView(reason));
  }
  let ev_agent_id_opt = payload
    .get("agent_id")
    .or_else(|| ev.get("agent_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let mut status_sig_changed = false;
  if ev_low == "agent.status" {
    let status_code = payload
      .get("activity_code")
      .or_else(|| payload.get("status"))
      .or_else(|| payload.get("state"))
      .or_else(|| payload.get("phase"))
      .or_else(|| payload.get("activity"))
      .and_then(|v| v.as_str())
      .map(|s| s.trim().to_ascii_lowercase())
      .unwrap_or_default();
    let count = payload
      .get("count")
      .or_else(|| payload.get("subagent_count"))
      .and_then(|v| v.as_u64())
      .unwrap_or(0);
    let sig = (ev_agent_id_opt.map(ToString::to_string), status_code, count);
    if state.last_status_sig.as_ref() != Some(&sig) {
      state.last_status_sig = Some(sig);
      status_sig_changed = true;
    }
  }
  let is_progress_ev = ev_low.starts_with("delta.")
    || matches!(ev_low.as_str(), "message.assistant" | "message.tool" | "message.part")
    || ev_low.starts_with("subagent.")
    || (ev_low.starts_with("tool.") && !is_muse_terminal_tool_event(&ev_low))
    || status_sig_changed;
  if is_progress_ev {
    state.last_meaningful_event_at = Instant::now();
    state.had_progress_event = true;
  }
  if !is_subagent {
    record_muse_event_message_id(&ev, payload, &mut state.seen_message_ids);
    if state.root_agent_id.is_none()
      && matches!(
        ev_name,
        "delta.message_start" | "delta.message_done" | "agent.status" | "message.assistant"
      )
    {
      if let Some(aid) = ev_agent_id_opt {
        state.root_agent_id = Some(aid.to_string());
      }
    }
  }
  match ev_name {
    "message.user" => None,
    "delta.message_start" => {
      if !is_subagent {
        state.cur_msg_has_text = false;
        if state.saw_message_done {
          state.active_subagent_count = 0;
          if is_muse_waiting_activity(&state.last_activity_code) {
            state.last_activity_code = "responding".to_string();
          }
        }
      }
      state.settle_deadline = None;
      None
    }
    "delta.text_append" => {
      if is_subagent {
        state.settle_deadline = None;
        return None;
      }
      if let Some(t) = payload.get("text").and_then(|v| v.as_str()) {
        if !t.is_empty() && state.saw_message_done {
          state.active_subagent_count = 0;
          if is_muse_waiting_activity(&state.last_activity_code) {
            state.last_activity_code = "responding".to_string();
          }
        }
        if state.need_paragraph_sep && !state.reply_text.trim().is_empty() && !t.is_empty() {
          if !state.reply_text.ends_with('\n') && !t.starts_with('\n') {
            state.reply_text.push_str("\n\n");
          } else if !state.reply_text.ends_with("\n\n") && !t.starts_with('\n') {
            state.reply_text.push('\n');
          }
          state.need_paragraph_sep = false;
        }
        state.reply_text.push_str(t);
        if !t.is_empty() {
          state.cur_msg_has_text = true;
          if let Some(mid) = muse_event_message_id(&ev, payload) {
            state.appended_msg_ids.insert(mid.to_string());
          }
        }
        state.settle_deadline = None;
        state.last_text_at = Instant::now();
        if let Some(ref tx) = progress_tx {
          if !state.reply_text.trim().is_empty()
            && (state.reply_text.len().saturating_sub(state.last_emit_len) >= 8
              || state.last_emit_at.elapsed() >= Duration::from_millis(40))
          {
            let _ = tx.send(state.reply_text.clone());
            state.last_emit_at = Instant::now();
            state.last_emit_len = state.reply_text.len();
          }
        }
      }
      None
    }
    "agent.status" => {
      let ev_agent_id = payload
        .get("agent_id")
        .or_else(|| ev.get("agent_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      if is_subagent
        || (state.root_agent_id.is_some()
          && ev_agent_id.is_some()
          && state.root_agent_id.as_deref() != ev_agent_id)
      {
        let sub_code = payload
          .get("activity_code")
          .or_else(|| payload.get("status"))
          .or_else(|| payload.get("state"))
          .or_else(|| payload.get("phase"))
          .or_else(|| payload.get("activity"))
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        if is_muse_approval_activity(&sub_code) {
          state.settle_deadline = None;
          if let Some(approval) = conn
            .fetch_bound_pending_approval_with_retry(
              ignored_approval_ids,
              Duration::from_millis(350),
              state.session_id.as_deref(),
              state.turn_started_unix_ms,
            )
            .await
          {
            if let Some(res) = try_handle_muse_approval(
              conn,
              state,
              ignored_approval_ids,
              auto_approve,
              auto_rounds,
              idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return Some(res);
            }
          }
        } else if is_muse_active_activity(&sub_code) {
          state.settle_deadline = None;
        }
        return None;
      }
      let code = apply_root_agent_status_update(state, payload);
      if status_sig_changed {
        eprintln!(
          "[muse-stream] agent.status root act={} sub={} saw_done={}",
          code, state.active_subagent_count, state.saw_message_done
        );
      }
      if is_muse_approval_activity(&code) {
        if let Some(approval) = conn
          .fetch_bound_pending_approval_with_retry(
            ignored_approval_ids,
            Duration::from_millis(350),
            state.session_id.as_deref(),
            state.turn_started_unix_ms,
          )
          .await
        {
          if let Some(res) = try_handle_muse_approval(
            conn,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
        }
      }
      if is_muse_active_activity(&code) || state.active_subagent_count > 0 {
        state.settle_deadline = None;
        return None;
      }
      if is_muse_idle_activity(&code)
        && state.active_subagent_count == 0
        && state.saw_message_done
        && (!state.reply_text.trim().is_empty() || !state.media.is_empty())
      {
        if let Some(approval) = conn
          .fetch_bound_pending_approval(
            ignored_approval_ids,
            state.session_id.as_deref(),
            state.turn_started_unix_ms,
          )
          .await
        {
          if let Some(res) = try_handle_muse_approval(
            conn,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
          return None;
        }
        if muse_can_arm_settle(state) {
          state.settle_deadline =
            Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
        } else {
          state.settle_deadline = None;
        }
      }
      None
    }
    "delta.message_done" => {
      let mut msg_text = String::new();
      let mut media_candidates: Vec<MuseMediaCandidate> = Vec::new();
      for key in ["resources", "images", "files", "attachments", "media", "widgets"] {
        if let Some(v) = ev.get(key) {
          media_candidates.extend(collect_muse_media_candidates(v));
        }
        if let Some(v) = payload.get(key) {
          media_candidates.extend(collect_muse_media_candidates(v));
        }
      }
      media_candidates.extend(collect_muse_media_candidates(payload));
      for dt_val in [ev.get("display_text"), payload.get("display_text")] {
        if let Some(dt) = dt_val.and_then(|v| v.as_str()) {
          media_candidates.extend(collect_markdown_relative_daemon_images(dt));
          media_candidates.extend(collect_muse_bracket_media_tags(dt));
          media_candidates.extend(collect_plain_daemon_media_paths(dt));
        }
      }

      let transcript_opt = parse_muse_transcript(payload.get("transcript"));
      if let Some(ref transcript_val) = transcript_opt {
        if let Some(dt) = transcript_val.get("displayText").and_then(|v| v.as_str()) {
          media_candidates.extend(collect_markdown_relative_daemon_images(dt));
          media_candidates.extend(collect_muse_bracket_media_tags(dt));
          media_candidates.extend(collect_plain_daemon_media_paths(dt));
        }
      }
      let msgs_slice_owned = transcript_opt
        .as_ref()
        .and_then(|t| t.get("messages"))
        .and_then(|m| m.as_array())
        .cloned();
      if let Some(ref msgs) = msgs_slice_owned {
        let start_idx = msgs
          .iter()
          .rposition(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
          .map(|idx| idx + 1)
          .unwrap_or(0);
        for m in &msgs[start_idx..] {
          if m.get("role").and_then(|r| r.as_str()) != Some("user") {
            media_candidates.extend(collect_muse_media_candidates(m));
          }
        }
        for m in msgs[start_idx..].iter().rev() {
          if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
            if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
              for p in parts {
                if !state.cur_msg_has_text {
                  if let Some(t) = p.get("text").and_then(|v| v.as_str()) {
                    msg_text.push_str(t);
                  }
                }
              }
            }
            break;
          }
        }
      }
      for key in ["message", "items"] {
        if let Some(v) = payload.get(key) {
          media_candidates.extend(collect_muse_media_candidates(v));
        }
      }
      if !media_candidates.is_empty() {
        eprintln!("[muse-media] delta.message_done candidates={}", media_candidates.len());
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, media_candidates, state).await;
      }
      if is_subagent {
        state.settle_deadline = None;
        return None;
      }

      let mut extra_links: Vec<String> = Vec::new();
      if let Some(ref msgs) = msgs_slice_owned {
        for m in msgs.iter().rev() {
          if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
            if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
              for p in parts {
                if let Some(url) = p
                  .get("url")
                  .or_else(|| p.get("href"))
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
                {
                  let ptype = p
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                  let is_non_link_media = ptype == "image"
                    || ptype == "video"
                    || p.get("image_url").is_some()
                    || is_muse_daemon_ref_str(url);
                  if !is_non_link_media
                    && (url.starts_with("http://") || url.starts_with("https://"))
                    && !state.reply_text.contains(url)
                    && !msg_text.contains(url)
                  {
                    let label = p
                      .get("title")
                      .or_else(|| p.get("label"))
                      .or_else(|| p.get("name"))
                      .or_else(|| p.get("text"))
                      .and_then(|v| v.as_str())
                      .map(|s| s.replace(['[', ']'], "").trim().to_string())
                      .filter(|s| !s.is_empty() && s != url);
                    let md = match label {
                      Some(l) => format!("[{l}]({url})"),
                      None => url.to_string(),
                    };
                    if !extra_links.contains(&md) {
                      extra_links.push(md);
                    }
                  }
                }
              }
            }
            break;
          }
        }
      }
      let msg_id_owned = muse_event_message_id(&ev, payload).map(ToString::to_string);
      let mut appended = false;
      if !state.cur_msg_has_text && !msg_text.trim().is_empty() && msg_text.trim() != state.reply_text.trim() {
        if !state.reply_text.trim().is_empty() {
          state.reply_text.push_str("\n\n");
        }
        state.reply_text.push_str(&msg_text);
        if let Some(ref mid) = msg_id_owned {
          state.appended_msg_ids.insert(mid.clone());
        }
        appended = true;
      } else if state.cur_msg_has_text {
        if let Some(ref mid) = msg_id_owned {
          state.appended_msg_ids.insert(mid.clone());
        }
      }
      if !extra_links.is_empty() {
        if !state.reply_text.trim().is_empty() {
          state.reply_text.push_str("\n\n");
        }
        state.reply_text.push_str(&extra_links.join("\n"));
        appended = true;
      }
      if appended {
        state.last_text_at = Instant::now();
        if let Some(ref tx) = progress_tx {
          let _ = tx.send(state.reply_text.clone());
          state.last_emit_at = Instant::now();
          state.last_emit_len = state.reply_text.len();
        }
      }
      state.saw_message_done = true;
      state.root_completed_bubbles = state.root_completed_bubbles.saturating_add(1);
      state.cur_msg_has_text = false;
      state.need_paragraph_sep = !state.reply_text.trim().is_empty();

      if let Some(approval) = conn
        .fetch_bound_pending_approval(
          ignored_approval_ids,
          state.session_id.as_deref(),
          state.turn_started_unix_ms,
        )
        .await
      {
        if let Some(res) = try_handle_muse_approval(
          conn,
          state,
          ignored_approval_ids,
          auto_approve,
          auto_rounds,
          idle_deadline,
          hard_deadline,
          approval,
        )
        .await
        {
          return Some(res);
        }
      }

      if muse_can_arm_settle(state) {
        if muse_turn_still_working(payload, state) {
          state.settle_deadline = None;
        } else {
          let wait_ms = if is_muse_idle_activity(&state.last_activity_code) || state.chat_stream_ended {
            MUSE_SETTLE_CONFIRMED_MS
          } else {
            MUSE_SETTLE_UNCONFIRMED_MS
          };
          state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }
      } else {
        state.settle_deadline = None;
      }
      eprintln!(
        "[muse-stream] delta.message_done bubbles={} active_sub={} act={} chat_ended={} settle={}",
        state.root_completed_bubbles,
        state.active_subagent_count,
        state.last_activity_code,
        state.chat_stream_ended,
        state.settle_deadline.is_some()
      );
      None
    }
    "message.assistant" => {
      let mut media_cands = Vec::new();
      for key in ["resources", "images", "files", "attachments", "media"] {
        if let Some(v) = ev.get(key) {
          media_cands.extend(collect_muse_media_candidates(v));
        }
        if let Some(v) = payload.get(key) {
          media_cands.extend(collect_muse_media_candidates(v));
        }
      }
      media_cands.extend(collect_muse_media_candidates(payload));
      for dt_val in [ev.get("display_text"), payload.get("display_text"), payload.get("content")] {
        if let Some(dt) = dt_val.and_then(|v| v.as_str()) {
          media_cands.extend(collect_markdown_relative_daemon_images(dt));
          media_cands.extend(collect_muse_bracket_media_tags(dt));
          media_cands.extend(collect_plain_daemon_media_paths(dt));
        }
      }
      if !media_cands.is_empty() {
        eprintln!("[muse-media] message.assistant candidates={}", media_cands.len());
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, media_cands, state).await;
      }
      if is_subagent {
        state.settle_deadline = None;
        return None;
      }
      let msg_id_owned = muse_event_message_id(&ev, payload).map(ToString::to_string);
      if let Some(txt) = ev
        .get("display_text")
        .or_else(|| payload.get("display_text"))
        .or_else(|| payload.get("content"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        append_muse_bubble_text(state, msg_id_owned.as_deref(), txt, progress_tx);
      }
      state.saw_message_done = true;
      state.root_completed_bubbles = state.root_completed_bubbles.saturating_add(1);
      state.need_paragraph_sep = !state.reply_text.trim().is_empty();
      if muse_can_arm_settle(state) {
        if muse_turn_still_working(payload, state) {
          state.settle_deadline = None;
        } else {
          let wait_ms = if is_muse_idle_activity(&state.last_activity_code) || state.chat_stream_ended {
            MUSE_SETTLE_CONFIRMED_MS
          } else {
            MUSE_SETTLE_UNCONFIRMED_MS
          };
          state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }
      } else {
        state.settle_deadline = None;
      }
      eprintln!(
        "[muse-stream] message.assistant bubbles={} active_sub={} act={} chat_ended={} settle={}",
        state.root_completed_bubbles,
        state.active_subagent_count,
        state.last_activity_code,
        state.chat_stream_ended,
        state.settle_deadline.is_some()
      );
      None
    }
    _ => {
      if (ev_low.starts_with("tool.")
        || ev_low.contains("tool_call")
        || ev_low.contains("tool_use"))
        && !is_muse_terminal_tool_event(&ev_low)
      {
        state.settle_deadline = None;
      }
      let is_user_ev = ev_low.starts_with("message.user") || history_entry_role(&ev) == "user";
      if !is_user_ev
        && (ev_low.contains("image")
        || ev_low.contains("video")
        || ev_low.contains("media")
        || ev_low.contains("file")
        || ev_low.contains("attach")
        || ev_low.contains("artifact")
        || ev_low.contains("content")
        || ev_low.contains("part")
        || ev_low.contains("item")
        || ev_low.contains("message")
        || ev_low.contains("tool")
        || ev_low.contains("presentation")
        || ev_low.contains("placeholder")
        || ev_low.contains("widget")
        || ev_low.contains("resource"))
      {
        let mut extra_cands = collect_muse_media_candidates(&ev);
        for dt_val in [
          ev.get("display_text"),
          payload.get("display_text"),
          payload.get("content"),
        ] {
          if let Some(dt) = dt_val.and_then(|v| v.as_str()) {
            extra_cands.extend(collect_markdown_relative_daemon_images(dt));
            extra_cands.extend(collect_muse_bracket_media_tags(dt));
            extra_cands.extend(collect_plain_daemon_media_paths(dt));
          }
        }
        if !extra_cands.is_empty() {
          eprintln!("[muse-media] event={} candidates={}", ev_name, extra_cands.len());
          resolve_muse_media_candidates(conn, proxy_url, cookie_header, extra_cands, state).await;
        }
      }
      let payload_hint = payload
        .get("approval_id")
        .or_else(|| payload.get("approvalId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let is_terminal_approval_ev = [
        "resolved",
        "approved",
        "denied",
        "auto_allow",
        "dismissed",
        "expired",
        "cancelled",
        "completed",
      ]
      .iter()
      .any(|kw| ev_low.contains(kw));
      let payload_status = payload
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
      let payload_is_terminal = matches!(
        payload_status.as_str(),
        "approved"
          | "auto_allowed"
          | "auto_allow"
          | "denied"
          | "resolved"
          | "timed_out"
          | "cancelled"
          | "completed"
          | "expired"
      );
      if !is_terminal_approval_ev
        && !payload_is_terminal
        && (ev_low.contains("permission")
          || ev_low.contains("approval")
          || ev_low.contains("confirm")
          || ev_low.contains("consent")
          || ev_low.contains("authorize")
          || ev_low.contains("egress")
          || payload_hint.is_some())
      {
        if let Some(approval) = conn
          .fetch_bound_pending_approval_with_retry(
            ignored_approval_ids,
            Duration::from_millis(350),
            state.session_id.as_deref(),
            state.turn_started_unix_ms,
          )
          .await
        {
          if let Some(res) = try_handle_muse_approval(
            conn,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
          return None;
        }
        if let Some(aid) = payload_hint {
          if !ignored_approval_ids.contains(aid)
            && (payload_status.is_empty() || payload_status == "pending")
          {
            let approval = build_muse_approval_request(payload, aid.to_string());
            if let Some(res) = try_handle_muse_approval(
              conn,
              state,
              ignored_approval_ids,
              auto_approve,
              auto_rounds,
              idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return Some(res);
            }
            return None;
          }
        }
        eprintln!("[muse-event] ignored non-pending event: {}", ev_name);
      }
      None
    }
  }
}

async fn drain_muse_queued_sub_lines(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
  chat_stream_id: Option<u64>,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  while let Some(line) = conn.queued_sub_lines.pop_front() {
    if let Some(res) = process_muse_event_line(
      conn,
      proxy_url,
      cookie_header,
      &line,
      state,
      progress_tx,
      ignored_approval_ids,
      auto_approve,
      auto_rounds,
      idle_deadline,
      hard_deadline,
    )
    .await
    {
      return Some(res);
    }
  }
  if chat_stream_id.is_some_and(|sid| conn.ended_stream_ids.contains(&sid)) {
    state.chat_stream_ended = true;
    if state.saw_message_done
      && state.active_subagent_count == 0
      && !is_muse_waiting_activity(&state.last_activity_code)
      && state.settle_deadline.is_none()
      && muse_can_arm_settle(state)
    {
      state.settle_deadline =
        Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
    }
  }
  None
}

/// Drain subscription lines that arrived while
/// `finalize_muse_reply_media` was doing its unary history/media
/// round-trips. Those events used to sit in `queued_sub_lines` and be
/// swallowed when the caller returned right after finalize, losing
/// second-segment replies. Returns `(outcome, changed)`: `outcome`
/// when draining produced a terminal result, `changed` when new
/// text/media/bubbles arrived and the caller should return to the
/// stream loop instead of exiting.
#[allow(clippy::too_many_arguments)]
async fn drain_muse_queued_after_finalize(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
  chat_stream_id: Option<u64>,
) -> (Option<ProtocolOutcome<ProtocolReply>>, bool) {
  if conn.queued_sub_lines.is_empty() {
    return (None, false);
  }
  let before = (
    state.reply_text.len(),
    state.media.len(),
    state.root_completed_bubbles,
    state.captured_candidates.len(),
  );
  let outcome = drain_muse_queued_sub_lines(
    conn,
    proxy_url,
    cookie_header,
    state,
    progress_tx,
    ignored_approval_ids,
    auto_approve,
    auto_rounds,
    idle_deadline,
    hard_deadline,
    chat_stream_id,
  )
  .await;
  if outcome.is_some() {
    return (outcome, true);
  }
  let changed = state.reply_text.len() > before.0
    || state.media.len() > before.1
    || state.root_completed_bubbles > before.2
    || state.captured_candidates.len() > before.3;
  if changed {
    eprintln!(
      "[muse-stream] events arrived during finalize (text {}->{}, media {}->{}, bubbles {}->{}); resuming stream loop",
      before.0,
      state.reply_text.len(),
      before.1,
      state.media.len(),
      before.2,
      state.root_completed_bubbles
    );
    let settle_expired = state
      .settle_deadline
      .is_some_and(|sd| tokio::time::Instant::now() >= sd);
    if state.settle_deadline.is_none() || settle_expired {
      if muse_can_arm_settle(state)
        && state.active_subagent_count == 0
        && !is_muse_waiting_activity(&state.last_activity_code)
      {
        state.settle_deadline =
          Some(tokio::time::Instant::now() + Duration::from_millis(2500));
      } else {
        state.settle_deadline = None;
      }
    }
  }
  (None, changed)
}

#[allow(dead_code)]
async fn stream_muse_reply(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  stream_muse_reply_with_session(
    conn,
    proxy_url,
    cookie_header,
    sent_node_id,
    None,
    progress_tx,
    ignored_approval_ids,
    chat_stream_id,
    auto_approve,
  )
  .await
}

async fn stream_muse_reply_with_session(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  stream_muse_reply_with_session_completeness(
    conn,
    proxy_url,
    cookie_header,
    sent_node_id,
    session_id,
    progress_tx,
    ignored_approval_ids,
    chat_stream_id,
    auto_approve,
  )
  .await
  .0
}

/// Same stream, plus whether an `Ok` reply is proven complete (see
/// `muse_stream_exit_is_complete`). Group chat uses this so partial
/// output after a timeout is never solidified as Done / never clears
/// the receipt; direct/side chat keep the plain wrapper above.
#[allow(clippy::too_many_arguments)]
async fn stream_muse_reply_with_session_completeness(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
) -> (ProtocolOutcome<ProtocolReply>, bool) {
  let (outcome, _candidates, complete) = stream_muse_reply_core(
    conn,
    proxy_url,
    cookie_header,
    sent_node_id,
    session_id,
    progress_tx,
    ignored_approval_ids,
    chat_stream_id,
    auto_approve,
    360,
    false,
    None,
  )
  .await;
  (outcome, complete)
}

#[allow(clippy::too_many_arguments)]
async fn stream_muse_reply_core(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  mut ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  hard_timeout_secs: u64,
  studio_no_thumb: bool,
  expected_media_kind: Option<&str>,
) -> (ProtocolOutcome<ProtocolReply>, Vec<MuseMediaCandidate>, bool) {
  let started_at = tokio::time::Instant::now();
  let hard_deadline = started_at + Duration::from_secs(hard_timeout_secs.max(60));
  let mut idle_deadline = started_at + Duration::from_secs(90);
  let mut last_probe_at = Instant::now();
  let mut last_studio_hist_poll_at = Instant::now();
  let mut fatal_reconnects = 0u32;
  let mut auto_rounds = 0usize;
  let mut state = MuseStreamState {
    reply_text: String::new(),
    media: Vec::new(),
    seen_media_keys: HashSet::new(),
    captured_candidates: Vec::new(),
    studio_no_thumb,
    expected_media_kind: expected_media_kind
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string),
    sent_node_id,
    session_id,
    execution_id: None,
    seen_message_ids: HashSet::new(),
    root_agent_id: None,
    active_subagent_count: 0,
    appended_msg_ids: HashSet::new(),
    last_emit_at: Instant::now(),
    last_emit_len: 0,
    last_text_at: Instant::now(),
    cur_msg_has_text: false,
    need_paragraph_sep: false,
    saw_message_done: false,
    last_activity_code: String::new(),
    chat_stream_ended: false,
    last_meaningful_event_at: Instant::now(),
    settle_deadline: None,
    root_completed_bubbles: 0,
    last_status_sig: None,
    had_progress_event: false,
    malformed_event_lines: 0,
    // Small backdating: an approval created between /chat/stream
    // submission and this loop starting still belongs to this turn.
    turn_started_unix_ms: SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .ok()
      .map(|d| (d.as_millis() as i64).saturating_sub(30_000)),
  };
  let mut chat_stream_err_status: Option<u64> = None;
  let mut chat_stream_err_body: Vec<u8> = Vec::new();

  'stream_wait: loop {
    while tokio::time::Instant::now() < idle_deadline && tokio::time::Instant::now() < hard_deadline {
    if let Some(res) = drain_muse_queued_sub_lines(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
      &mut ignored_approval_ids,
      auto_approve,
      &mut auto_rounds,
      &mut idle_deadline,
      hard_deadline,
      chat_stream_id,
    )
    .await
    {
      return muse_stream_passthrough(res, state.captured_candidates);
    }
    if state.had_progress_event {
      idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(75)).min(hard_deadline);
      state.had_progress_event = false;
    }

    let now = tokio::time::Instant::now();
    if let Some(sd) = state.settle_deadline {
      if now >= sd {
        if let Some(approval) = fetch_matching_pending_approval(conn, &ignored_approval_ids, state.session_id.as_deref(), state.turn_started_unix_ms).await {
          if let Some(res) = try_handle_muse_approval(
            conn,
            &mut state,
            &mut ignored_approval_ids,
            auto_approve,
            &mut auto_rounds,
            &mut idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return muse_stream_passthrough(res, state.captured_candidates);
          }
          continue;
        }
        if let Some(res) = drain_muse_queued_sub_lines(
          conn,
          proxy_url,
          cookie_header,
          &mut state,
          &progress_tx,
          &mut ignored_approval_ids,
          auto_approve,
          &mut auto_rounds,
          &mut idle_deadline,
          hard_deadline,
          chat_stream_id,
        )
        .await
        {
          return muse_stream_passthrough(res, state.captured_candidates);
        }
        if muse_can_arm_settle(&state) {
          finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
          match drain_muse_queued_after_finalize(
            conn,
            proxy_url,
            cookie_header,
            &mut state,
            &progress_tx,
            &mut ignored_approval_ids,
            auto_approve,
            &mut auto_rounds,
            &mut idle_deadline,
            hard_deadline,
            chat_stream_id,
          )
          .await {
            (Some(res), _) => return muse_stream_passthrough(res, state.captured_candidates),
            (None, true) if tokio::time::Instant::now() < hard_deadline => {
              idle_deadline = idle_deadline
                .max((tokio::time::Instant::now() + Duration::from_secs(30)).min(hard_deadline));
              continue;
            }
            _ => {}
          }
          if !muse_reply_is_deliverable(&state) {
            return (
              ProtocolOutcome::FallbackWebView(MUSE_EMPTY_REPLY_MSG.to_string()),
              state.captured_candidates,
              false,
            );
          }
          let complete = muse_state_exit_is_complete(&state);
          if !complete && state.expected_media_kind.is_none() {
            append_muse_incomplete_note(&mut state);
          }
          eprintln!(
            "[muse-stream] exit reason=settle elapsed={}s text_len={} media={} complete={}",
            started_at.elapsed().as_secs(),
            state.reply_text.len(),
            state.media.len(),
            complete
          );
          return (
            ProtocolOutcome::Ok(ProtocolReply {
              text: state.reply_text,
              media: state.media,
              thread_url: None,
            }),
            state.captured_candidates,
            complete,
          );
        }
        state.settle_deadline = None;
      }
    }

    if state.expected_media_kind.is_some()
      && !muse_state_has_expected_media(&state)
      && last_studio_hist_poll_at.elapsed() >= Duration::from_secs(12)
    {
      last_studio_hist_poll_at = Instant::now();
      if poll_studio_history_into_stream_state(
        conn,
        proxy_url,
        cookie_header,
        &mut state,
        &progress_tx,
      )
      .await
        && state.active_subagent_count == 0
        && !is_muse_waiting_activity(&state.last_activity_code)
      {
        state.settle_deadline =
          Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
      }
    }

    if state.last_text_at.elapsed() >= Duration::from_secs(1)
      && last_probe_at.elapsed() >= Duration::from_millis(2000)
    {
      last_probe_at = Instant::now();
      if let Some(approval) = fetch_matching_pending_approval(conn, &ignored_approval_ids, state.session_id.as_deref(), state.turn_started_unix_ms).await {
        if let Some(res) = try_handle_muse_approval(
          conn,
          &mut state,
          &mut ignored_approval_ids,
          auto_approve,
          &mut auto_rounds,
          &mut idle_deadline,
          hard_deadline,
          approval,
        )
        .await
        {
          return muse_stream_passthrough(res, state.captured_candidates);
        }
        continue;
      }
      if let Some(res) = drain_muse_queued_sub_lines(
        conn,
        proxy_url,
        cookie_header,
        &mut state,
        &progress_tx,
        &mut ignored_approval_ids,
        auto_approve,
        &mut auto_rounds,
        &mut idle_deadline,
        hard_deadline,
        chat_stream_id,
      )
      .await
      {
        return muse_stream_passthrough(res, state.captured_candidates);
      }
    }

    let read_timeout = match state.settle_deadline {
      Some(sd) => Duration::from_millis(2500)
        .min(sd.saturating_duration_since(tokio::time::Instant::now()))
        .max(Duration::from_millis(10)),
      None => Duration::from_millis(2500),
    };

    let ev = match conn.read_next_event(read_timeout).await {
      Ok(ev) => ev,
      Err(MuseReadErr::Timeout) => {
        let awaiting_expected = muse_awaiting_expected_media(&state);
        let no_active_wait =
          state.active_subagent_count == 0 && !is_muse_waiting_activity(&state.last_activity_code);
        let quiet_elapsed = state.last_meaningful_event_at.elapsed();
        let expected_fallback_ready = if !awaiting_expected || !state.saw_message_done || !no_active_wait {
          false
        } else {
          let async_promised = muse_text_promises_async_media(&state.reply_text);
          if !async_promised && muse_text_looks_like_refusal_or_error(&state.reply_text) {
            quiet_elapsed >= Duration::from_secs(25)
          } else if !async_promised {
            let wait_secs = if state.expected_media_kind.as_deref() == Some("video") {
              300
            } else {
              120
            };
            quiet_elapsed >= Duration::from_secs(wait_secs)
          } else {
            false
          }
        };
        if awaiting_expected && !expected_fallback_ready {
          idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
        } else if quiet_elapsed < Duration::from_secs(60)
          && (is_muse_waiting_activity(&state.last_activity_code) || state.active_subagent_count > 0)
        {
          idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(75)).min(hard_deadline);
        }
        let quiet_ready = if awaiting_expected {
          expected_fallback_ready
        } else {
          state.saw_message_done
            && muse_state_has_output(&state)
            && ((no_active_wait && quiet_elapsed >= Duration::from_secs(8))
              || (state.root_completed_bubbles >= 2 && quiet_elapsed >= Duration::from_secs(12))
              || quiet_elapsed >= Duration::from_secs(60))
        };
        if quiet_ready {
          if let Some(approval) = fetch_matching_pending_approval(conn, &ignored_approval_ids, state.session_id.as_deref(), state.turn_started_unix_ms).await {
            if let Some(res) = try_handle_muse_approval(
              conn,
              &mut state,
              &mut ignored_approval_ids,
              auto_approve,
              &mut auto_rounds,
              &mut idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return muse_stream_passthrough(res, state.captured_candidates);
            }
            continue;
          }
          finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
          match drain_muse_queued_after_finalize(
            conn,
            proxy_url,
            cookie_header,
            &mut state,
            &progress_tx,
            &mut ignored_approval_ids,
            auto_approve,
            &mut auto_rounds,
            &mut idle_deadline,
            hard_deadline,
            chat_stream_id,
          )
          .await {
            (Some(res), _) => return muse_stream_passthrough(res, state.captured_candidates),
            (None, true) if tokio::time::Instant::now() < hard_deadline => {
              idle_deadline = idle_deadline
                .max((tokio::time::Instant::now() + Duration::from_secs(30)).min(hard_deadline));
              continue;
            }
            _ => {}
          }
          if !muse_reply_is_deliverable(&state) {
            return (
              ProtocolOutcome::FallbackWebView(MUSE_EMPTY_REPLY_MSG.to_string()),
              state.captured_candidates,
              false,
            );
          }
          let complete = muse_state_exit_is_complete(&state);
          if !complete && state.expected_media_kind.is_none() {
            append_muse_incomplete_note(&mut state);
          }
          eprintln!(
            "[muse-stream] exit reason=quiet_timeout elapsed={}s bubbles={} text_len={} media={} complete={}",
            started_at.elapsed().as_secs(),
            state.root_completed_bubbles,
            state.reply_text.len(),
            state.media.len(),
            complete
          );
          return (
            ProtocolOutcome::Ok(ProtocolReply {
              text: state.reply_text,
              media: state.media,
              thread_url: None,
            }),
            state.captured_candidates,
            complete,
          );
        }
        if let Some(sd) = state.settle_deadline {
          if tokio::time::Instant::now() >= sd {
            if let Some(approval) = fetch_matching_pending_approval(conn, &ignored_approval_ids, state.session_id.as_deref(), state.turn_started_unix_ms).await {
              if let Some(res) = try_handle_muse_approval(
                conn,
                &mut state,
                &mut ignored_approval_ids,
                auto_approve,
                &mut auto_rounds,
                &mut idle_deadline,
                hard_deadline,
                approval,
              )
              .await
              {
                return muse_stream_passthrough(res, state.captured_candidates);
              }
              continue;
            }
            if muse_can_arm_settle(&state) {
              finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
              match drain_muse_queued_after_finalize(
              conn,
              proxy_url,
              cookie_header,
              &mut state,
              &progress_tx,
              &mut ignored_approval_ids,
              auto_approve,
              &mut auto_rounds,
              &mut idle_deadline,
              hard_deadline,
              chat_stream_id,
            )
            .await {
                (Some(res), _) => return muse_stream_passthrough(res, state.captured_candidates),
                (None, true) if tokio::time::Instant::now() < hard_deadline => {
                  idle_deadline = idle_deadline.max(
                    (tokio::time::Instant::now() + Duration::from_secs(30)).min(hard_deadline),
                  );
                  continue;
                }
                _ => {}
              }
              if !muse_reply_is_deliverable(&state) {
                return (
                  ProtocolOutcome::FallbackWebView(MUSE_EMPTY_REPLY_MSG.to_string()),
                  state.captured_candidates,
                  false,
                );
              }
              let complete = muse_state_exit_is_complete(&state);
              if !complete && state.expected_media_kind.is_none() {
                append_muse_incomplete_note(&mut state);
              }
              eprintln!(
                "[muse-stream] exit reason=settle_after_timeout elapsed={}s text_len={} media={} complete={}",
                started_at.elapsed().as_secs(),
                state.reply_text.len(),
                state.media.len(),
                complete
              );
              return (
                ProtocolOutcome::Ok(ProtocolReply {
                  text: state.reply_text,
                  media: state.media,
                  thread_url: None,
                }),
                state.captured_candidates,
                complete,
              );
            }
            state.settle_deadline = None;
          }
        }
        if state.last_text_at.elapsed() >= Duration::from_secs(1)
          && last_probe_at.elapsed() >= Duration::from_millis(2000)
        {
          last_probe_at = Instant::now();
          if let Some(approval) = fetch_matching_pending_approval(conn, &ignored_approval_ids, state.session_id.as_deref(), state.turn_started_unix_ms).await {
            if let Some(res) = try_handle_muse_approval(
              conn,
              &mut state,
              &mut ignored_approval_ids,
              auto_approve,
              &mut auto_rounds,
              &mut idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return muse_stream_passthrough(res, state.captured_candidates);
            }
            continue;
          }
        }
        continue;
      }
      Err(MuseReadErr::Fatal(_)) => {
        if muse_awaiting_expected_media(&state)
          && tokio::time::Instant::now() < hard_deadline
          && fatal_reconnects < 6
        {
          fatal_reconnects += 1;
          if reconnect_and_resubscribe_muse(
            conn,
            proxy_url,
            cookie_header,
            state.session_id.as_deref(),
          )
          .await
          {
            let _ = poll_studio_history_into_stream_state(
              conn,
              proxy_url,
              cookie_header,
              &mut state,
              &progress_tx,
            )
            .await;
            last_studio_hist_poll_at = Instant::now();
            idle_deadline =
              (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
            if !muse_awaiting_expected_media(&state) {
              state.settle_deadline =
                Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
            }
            continue;
          }
        }
        break;
      }
    };

    match ev {
      MuseStreamEvent::Response {
        stream_id,
        status,
        body,
        end_body,
      } => {
        if chat_stream_id == Some(stream_id) && !(200..300).contains(&status) {
          chat_stream_err_status = Some(status);
          chat_stream_err_body.extend_from_slice(&body);
          if end_body {
            let detail = serde_json::from_slice::<Value>(&chat_stream_err_body)
              .map(|v| format_muse_fs_error_detail(&v))
              .unwrap_or_else(|_| {
                String::from_utf8_lossy(&chat_stream_err_body)
                  .split_whitespace()
                  .collect::<Vec<_>>()
                  .join(" ")
                  .chars()
                  .take(180)
                  .collect()
              });
            let msg = if detail.is_empty() {
              format!("Muse chat.stream 返回 HTTP {status}")
            } else {
              format!("Muse chat.stream 返回 HTTP {status}: {detail}")
            };
            let outcome = if status == 401 {
              ProtocolOutcome::NeedsAuth(msg)
            } else {
              ProtocolOutcome::FallbackWebView(msg)
            };
            return muse_stream_passthrough(outcome, state.captured_candidates);
          }
          continue;
        }
        if chat_stream_id == Some(stream_id) && end_body {
          state.chat_stream_ended = true;
          if state.saw_message_done
            && state.active_subagent_count == 0
            && !is_muse_waiting_activity(&state.last_activity_code)
            && state.settle_deadline.is_none()
            && muse_can_arm_settle(&state)
          {
            state.settle_deadline =
          Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
          }
        }
        conn.push_sub_bytes(&body);
      }
      MuseStreamEvent::BodyChunk {
        stream_id,
        data,
        end_body,
      } => {
        if chat_stream_id == Some(stream_id) {
          if let Some(status) = chat_stream_err_status {
            chat_stream_err_body.extend_from_slice(&data);
            if end_body {
              let detail = serde_json::from_slice::<Value>(&chat_stream_err_body)
                .map(|v| format_muse_fs_error_detail(&v))
                .unwrap_or_else(|_| {
                  String::from_utf8_lossy(&chat_stream_err_body)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(180)
                    .collect()
                });
              let msg = if detail.is_empty() {
                format!("Muse chat.stream 返回 HTTP {status}")
              } else {
                format!("Muse chat.stream 返回 HTTP {status}: {detail}")
              };
              let outcome = if status == 401 {
                ProtocolOutcome::NeedsAuth(msg)
              } else {
                ProtocolOutcome::FallbackWebView(msg)
              };
              return muse_stream_passthrough(outcome, state.captured_candidates);
            }
            continue;
          }
        }
        if chat_stream_id == Some(stream_id) && end_body {
          state.chat_stream_ended = true;
          if state.saw_message_done
            && state.active_subagent_count == 0
            && !is_muse_waiting_activity(&state.last_activity_code)
            && state.settle_deadline.is_none()
            && muse_can_arm_settle(&state)
          {
            state.settle_deadline =
          Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
          }
        }
        conn.push_sub_bytes(&data);
      }
      MuseStreamEvent::Reset {
        stream_id,
        code,
        reason,
      } => {
        if chat_stream_id == Some(stream_id) {
          state.chat_stream_ended = true;
          if !muse_state_has_output(&state) && !state.saw_message_done {
            let trimmed_reason = reason.trim();
            return (
              ProtocolOutcome::FallbackWebView(if trimmed_reason.is_empty() {
                format!("Muse chat.stream 重置({code})")
              } else {
                format!("Muse chat.stream 重置({code}): {trimmed_reason}")
              }),
              state.captured_candidates,
              false,
            );
          }
          if state.saw_message_done
            && state.active_subagent_count == 0
            && !is_muse_waiting_activity(&state.last_activity_code)
            && state.settle_deadline.is_none()
            && muse_can_arm_settle(&state)
          {
            state.settle_deadline =
          Some(tokio::time::Instant::now() + Duration::from_millis(MUSE_SETTLE_CONFIRMED_MS));
          }
        }
      }
    }

    if let Some(res) = drain_muse_queued_sub_lines(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
      &mut ignored_approval_ids,
      auto_approve,
      &mut auto_rounds,
      &mut idle_deadline,
      hard_deadline,
      chat_stream_id,
    )
    .await
    {
      return muse_stream_passthrough(res, state.captured_candidates);
    }
    if state.had_progress_event {
      idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(75)).min(hard_deadline);
      state.had_progress_event = false;
    }
  }

  if tokio::time::Instant::now() < hard_deadline {
    if let Some(approval) = fetch_matching_pending_approval(conn, &ignored_approval_ids, state.session_id.as_deref(), state.turn_started_unix_ms).await {
      if let Some(res) = try_handle_muse_approval(
        conn,
        &mut state,
        &mut ignored_approval_ids,
        auto_approve,
        &mut auto_rounds,
        &mut idle_deadline,
        hard_deadline,
        approval,
      )
      .await
      {
        return muse_stream_passthrough(res, state.captured_candidates);
      }
      if tokio::time::Instant::now() < idle_deadline {
        continue 'stream_wait;
      }
    }
  }
  break 'stream_wait;
  }

  if state.expected_media_kind.is_some()
    && !muse_state_has_expected_media(&state)
    && !state.sent_node_id.trim().is_empty()
  {
    let _ = poll_studio_history_into_stream_state(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
    )
    .await;
  }

  if state.reply_text.trim().is_empty()
    && state.media.is_empty()
    && state.captured_candidates.is_empty()
    && !state.sent_node_id.trim().is_empty()
  {
    // The reply may still be landing in /chat/history after a
    // long-connection timeout: retry the read-only history recovery
    // a few times with backoff before giving up as FallbackWebView.
    // This never resends the user message.
    for attempt in 0..3 {
      try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
      if muse_state_has_output(&state) || attempt == 2 {
        break;
      }
      tokio::time::sleep(Duration::from_secs(2 << attempt)).await;
    }
  }

  if muse_state_has_output(&state) {
    finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
    // Events queued during finalize still belong to this reply even
    // though the stream loop has ended; fold them in before exiting.
    if let (Some(res), _) = drain_muse_queued_after_finalize(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
      &mut ignored_approval_ids,
      auto_approve,
      &mut auto_rounds,
      &mut idle_deadline,
      hard_deadline,
      chat_stream_id,
    )
    .await
    {
      return muse_stream_passthrough(res, state.captured_candidates);
    }
    if !muse_reply_is_deliverable(&state) {
      eprintln!(
        "[muse-stream] exit reason=fallback_empty_after_finalize elapsed={}s candidates={}",
        started_at.elapsed().as_secs(),
        state.captured_candidates.len()
      );
      return (
        ProtocolOutcome::FallbackWebView(MUSE_EMPTY_REPLY_MSG.to_string()),
        state.captured_candidates,
        false,
      );
    }
    // Idle/hard timeout or disconnect with partial output: never
    // present it as a cleanly finished reply. Partial includes a
    // finished first bubble while a follow-up bubble/subagent is
    // still generating (saw_message_done alone is not proof).
    let complete = muse_state_exit_is_complete(&state);
    if !complete && state.expected_media_kind.is_none() {
      append_muse_incomplete_note(&mut state);
    }
    eprintln!(
      "[muse-stream] exit reason=loop_end elapsed={}s bubbles={} text_len={} media={} saw_done={} malformed={} complete={}",
      started_at.elapsed().as_secs(),
      state.root_completed_bubbles,
      state.reply_text.len(),
      state.media.len(),
      state.saw_message_done,
      state.malformed_event_lines,
      complete
    );
    (
      ProtocolOutcome::Ok(ProtocolReply {
        text: state.reply_text,
        media: state.media,
        thread_url: None,
      }),
      state.captured_candidates,
      complete,
    )
  } else {
    eprintln!(
      "[muse-stream] exit reason=fallback_empty elapsed={}s",
      started_at.elapsed().as_secs()
    );
    (
      ProtocolOutcome::FallbackWebView(
        "Muse 原生协议暂未收到完整回复（可能服务端处理超时或长连接中断），请点击「同步回复」或稍后重试"
          .to_string(),
      ),
      state.captured_candidates,
      false,
    )
  }
}

async fn fetch_matching_pending_approval(
  conn: &mut MuseNoiseConn,
  ignored_ids: &HashSet<String>,
  session_id: Option<&str>,
  turn_started_unix_ms: Option<i64>,
) -> Option<DirectApprovalRequest> {
  conn
    .fetch_bound_pending_approval(ignored_ids, session_id, turn_started_unix_ms)
    .await
}

#[cfg_attr(not(desktop), allow(dead_code))]
pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_with_auto_approve(
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    progress_tx,
    None,
    None,
  )
  .await
}

/// Pre-send checkpoint payload for Muse protocol sends. `unconfirmed`
/// mirrors the legacy bool checkpoint (true = the request is about to
/// be submitted and its outcome is not yet confirmed); `receipt`
/// carries the server session + client node id of this exact turn so
/// group chat can persist it and later recover the reply read-only
/// from /chat/history instead of resending. Receipt is `None` only
/// for session-less sends.
#[derive(Debug, Clone, PartialEq)]
pub struct MuseSubmission {
  pub unconfirmed: bool,
  pub receipt: Option<MuseReceipt>,
}

pub type MuseSubmissionCheckpoint<'a> = SubmissionCheckpoint<'a, MuseSubmission>;

/// Internal checkpoint union: legacy bool callers (direct/side chat)
/// keep their exact previous behaviour and simply discard the
/// receipt; group chat uses the receipt-carrying variant.
#[derive(Clone, Copy)]
enum MuseCheckpoint<'a> {
  Bool(Option<SubmissionCheckpoint<'a, bool>>),
  Receipt(Option<MuseSubmissionCheckpoint<'a>>),
}

impl MuseCheckpoint<'_> {
  async fn call(self, submission: MuseSubmission) -> Result<(), String> {
    match self {
      MuseCheckpoint::Bool(Some(cp)) => cp(submission.unconfirmed).await,
      MuseCheckpoint::Receipt(Some(cp)) => cp(submission).await,
      MuseCheckpoint::Bool(None) | MuseCheckpoint::Receipt(None) => Ok(()),
    }
  }
}

pub async fn send_and_stream_reply_with_auto_approve(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_in_session(
    proxy_url,
    cookie_header,
    None,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    checkpoint,
  )
  .await
}

fn side_chat_account_lock(account_uuid: &str) -> Arc<tokio::sync::Mutex<()>> {
  static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
  let key = account_uuid.trim().to_ascii_lowercase();
  let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  Arc::clone(
    guard
      .entry(key)
      .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
  )
}

pub const BRAIN_SIDE_CHAT_TITLE: &str = "智能组织引擎内置大脑旁聊";

pub async fn send_side_chat_prompt(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
) -> ProtocolOutcome<ProtocolReply> {
  send_side_chat_prompt_with_title(account_uuid, "智能组织引擎翻译旁聊", proxy_url, cookie_header, prompt)
    .await
}

pub async fn send_side_chat_prompt_with_title(
  account_uuid: &str,
  title: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let clean_title = title.trim();
  let cache_key = format!("{}::{}", account_uuid.trim().to_ascii_lowercase(), clean_title);

  for attempt in 0..2 {
    let sid = match ensure_side_chat_session(&mut conn, account_uuid, clean_title).await {
      Ok(s) => s,
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
    };

    let base_path = muse_history_path_with_limit(Some(&sid), 1);
    let (base_st, base_val) = match conn
      .unary_json(SERVICE_DAEMON, "GET", &base_path, &[], Duration::from_secs(10))
      .await
    {
      Ok(v) => v,
      Err(err) => return ProtocolOutcome::FallbackWebView(format!("读取旁聊基线失败: {err}")),
    };
    if matches!(base_st, 404 | 410) {
      if attempt == 0 {
        if let Ok(mut map) = side_chat_cache().lock() {
          map.remove(&cache_key);
        }
        continue;
      }
      return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊会话不可用 (HTTP {base_st})"));
    }
    if !(200..300).contains(&base_st) {
      let detail = format_muse_fs_error_detail(&base_val);
      return ProtocolOutcome::FallbackWebView(if detail.is_empty() {
        format!("读取旁聊基线失败 (HTTP {base_st})")
      } else {
        format!("读取旁聊基线失败 (HTTP {base_st}): {detail}")
      });
    }
    let base_root = match unwrap_muse_api_result(&base_val) {
      Ok(r) => r,
      Err(detail) => {
        if attempt == 0
          && (detail.contains("404") || detail.to_ascii_lowercase().contains("not found"))
        {
          if let Ok(mut map) = side_chat_cache().lock() {
            map.remove(&cache_key);
          }
          continue;
        }
        return ProtocolOutcome::FallbackWebView(format!("读取旁聊基线失败: {detail}"));
      }
    };
    let baseline: i64 = base_root
      .get("chat_events")
      .or_else(|| base_root.get("data").and_then(|d| d.get("chat_events")))
      .and_then(|v| v.as_array())
      .map(|evs| {
        evs
          .iter()
          .filter_map(|e| e.get("seq").and_then(|s| s.as_i64()))
          .max()
          .unwrap_or(0)
      })
      .unwrap_or(0);

    let node_id = Uuid::new_v4().hyphenated().to_string();
    let chat_body = serde_json::json!({
      "items": [{ "type": "text", "text": prompt }],
      "node_id": node_id,
      "capabilities": {},
      "session_id": sid,
    })
    .to_string();
    let stream_sid = conn.alloc_stream_id();
    if let Err(e) = conn
      .send_request_with_id(stream_sid, SERVICE_DAEMON, "POST", "/chat/stream", chat_body.as_bytes())
      .await
    {
      return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊发送失败: {e}"));
    }

    let poll_path = muse_history_path_with_limit(Some(&sid), 10);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    while tokio::time::Instant::now() < deadline {
      if let Some(stream_err) = conn.stream_errors.remove(&stream_sid) {
        return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊请求失败: {stream_err}"));
      }
      tokio::time::sleep(Duration::from_millis(700)).await;
      let Ok((st, hist_val)) = conn
        .unary_json(SERVICE_DAEMON, "GET", &poll_path, &[], Duration::from_secs(10))
        .await
      else {
        continue;
      };
      if let Some(stream_err) = conn.stream_errors.remove(&stream_sid) {
        return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊请求失败: {stream_err}"));
      }
      if !(200..300).contains(&st) {
        continue;
      }
      let Ok(root) = unwrap_muse_api_result(&hist_val) else {
        continue;
      };
      let Some(events) = root
        .get("chat_events")
        .or_else(|| root.get("data").and_then(|d| d.get("chat_events")))
        .and_then(|v| v.as_array())
      else {
        continue;
      };
      let mut sorted: Vec<&Value> = events.iter().collect();
      sorted.sort_by_key(|ev| ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0));

      let mut matched_user_seq = baseline;
      let mut matched_user_msg_id: Option<String> = None;
      for ev in &sorted {
        let seq = ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0);
        if seq <= baseline {
          continue;
        }
        if history_entry_role(ev) == "user" && muse_user_matches(ev, &node_id) {
          matched_user_seq = seq;
          matched_user_msg_id = muse_field(ev, "message_id")
            .or_else(|| muse_field(ev, "id"))
            .map(ToString::to_string);
        }
      }
      if baseline == 0 && matched_user_msg_id.is_none() {
        continue;
      }

      for ev in sorted {
        let ev_name = ev
          .get("event_name")
          .or_else(|| ev.get("event"))
          .and_then(|v| v.as_str());
        if ev_name != Some("message.assistant") {
          continue;
        }
        let seq = ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0);
        if seq <= matched_user_seq {
          continue;
        }
        let payload = ev.get("payload").unwrap_or(ev);
        let reply_to = ev
          .get("reply_to_message_id")
          .or_else(|| payload.get("reply_to_message_id"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty());
        if let (Some(expected_uid), Some(target)) = (matched_user_msg_id.as_deref(), reply_to) {
          if target != expected_uid {
            continue;
          }
        }
        let msg_id = payload
          .get("message_id")
          .or_else(|| ev.get("message_id"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty());
        if let (Some(target), Some(mid)) = (reply_to, msg_id) {
          if target == mid {
            continue;
          }
        }
        let status_low = payload
          .get("status")
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        if status_low.is_empty()
          || matches!(
            status_low.as_str(),
            "streaming" | "pending" | "in_progress" | "running" | "generating"
          )
        {
          continue;
        }
        let reply_text = payload
          .get("display_text")
          .or_else(|| payload.get("content"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string);
        if let Some(text) = reply_text {
          return ProtocolOutcome::Ok(ProtocolReply {
            text,
            media: Vec::new(),
            thread_url: None,
          });
        }
      }
    }

    return ProtocolOutcome::FallbackWebView("Muse 旁聊等待翻译回复超时，请稍后重试".to_string());
  }
  ProtocolOutcome::FallbackWebView("Muse 旁聊会话重建失败".to_string())
}

pub fn format_muse_session_thread_url(session_id: &str) -> String {
  format!("muse://session/{}", session_id.trim())
}

pub fn parse_muse_session_id_from_thread_url(thread_url: &str) -> Option<String> {
  let trimmed = thread_url.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Some(rest) = trimmed.strip_prefix("muse://session/") {
    let sid = rest.split(['?', '#']).next().unwrap_or("").trim();
    if !sid.is_empty() {
      return Some(sid.to_string());
    }
    return None;
  }
  let parsed = url::Url::parse(trimmed).ok()?;
  for (k, v) in parsed.query_pairs() {
    if matches!(k.as_ref(), "session_id" | "session" | "sid") {
      let sid = v.trim();
      if !sid.is_empty() {
        return Some(sid.to_string());
      }
    }
  }
  let segs: Vec<&str> = parsed
    .path_segments()
    .map(|s| s.filter(|p| !p.is_empty()).collect())
    .unwrap_or_default();
  if segs.len() >= 2 && matches!(segs[0], "session" | "sessions" | "chat" | "c" | "s") {
    let sid = segs[1].trim();
    if !sid.is_empty() {
      return Some(sid.to_string());
    }
  }
  None
}

fn attach_muse_thread_url(
  outcome: ProtocolOutcome<ProtocolReply>,
  session_id: &str,
) -> ProtocolOutcome<ProtocolReply> {
  let clean = session_id.trim();
  if clean.is_empty() {
    return outcome;
  }
  let url = format_muse_session_thread_url(clean);
  match outcome {
    ProtocolOutcome::Ok(mut reply) => {
      if reply.thread_url.is_none() {
        reply.thread_url = Some(url);
      }
      ProtocolOutcome::Ok(reply)
    }
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url: thread_url.or(Some(url)),
      approval,
    },
    other => other,
  }
}

/// Group reply plus its completeness proof. `complete: false` means
/// partial output collected before a timeout/disconnect while the
/// turn may still be generating: the caller must NOT solidify it as
/// Done or clear the receipt/unconfirmed marker — it keeps the
/// partial text visible, surfaces a sync-able error state, and the
/// full reply is pulled back read-only via
/// `sync_muse_reply_from_history` (never resent). Mirrors Dot's
/// `complete` flag in group execution.
#[derive(Debug, Clone)]
pub struct MuseGroupReply {
  pub reply: ProtocolReply,
  pub complete: bool,
}

fn muse_group_outcome(
  outcome: ProtocolOutcome<ProtocolReply>,
  complete: bool,
) -> ProtocolOutcome<MuseGroupReply> {
  match outcome {
    ProtocolOutcome::Ok(reply) => ProtocolOutcome::Ok(MuseGroupReply { reply, complete }),
    ProtocolOutcome::NeedsAuth(m) => ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    },
  }
}

fn attach_muse_group_thread_url(
  outcome: ProtocolOutcome<MuseGroupReply>,
  session_id: &str,
) -> ProtocolOutcome<MuseGroupReply> {
  let clean = session_id.trim();
  if clean.is_empty() {
    return outcome;
  }
  let url = format_muse_session_thread_url(clean);
  match outcome {
    ProtocolOutcome::Ok(mut group_reply) => {
      if group_reply.reply.thread_url.is_none() {
        group_reply.reply.thread_url = Some(url);
      }
      ProtocolOutcome::Ok(group_reply)
    }
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url: thread_url.or(Some(url)),
      approval,
    },
    other => other,
  }
}

/// Group-session send whose pre-send checkpoint also receives the
/// MuseReceipt (session id + node id + submit time) for durable
/// storage; see MuseSubmission.
#[allow(clippy::too_many_arguments)]
pub async fn send_group_session_stream_reply_with_receipt(
  account_uuid: &str,
  group_title: &str,
  bound_thread_url: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<MuseSubmissionCheckpoint<'_>>,
) -> ProtocolOutcome<MuseGroupReply> {
  send_group_session_stream_reply_inner(
    account_uuid,
    group_title,
    bound_thread_url,
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    MuseCheckpoint::Receipt(checkpoint),
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn send_group_session_stream_reply_inner(
  account_uuid: &str,
  group_title: &str,
  bound_thread_url: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: MuseCheckpoint<'_>,
) -> ProtocolOutcome<MuseGroupReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  if let Some(bound_sid) = bound_thread_url.and_then(parse_muse_session_id_from_thread_url) {
    let (res, complete) = send_on_connected_muse_with_completeness(
      &mut conn,
      proxy_url,
      cookie_header,
      Some(&bound_sid),
      prompt,
      attachments,
      progress_tx.clone(),
      auto_approve,
      checkpoint,
    )
    .await;
    match res {
      ProtocolOutcome::FallbackWebView(ref msg)
        if msg.contains("404") || msg.to_ascii_lowercase().contains("not found") => {}
      other => {
        return attach_muse_group_thread_url(muse_group_outcome(other, complete), &bound_sid)
      }
    }
  }

  let clean_title = group_title.trim();
  let cache_key = format!("{}::{}", account_uuid.trim().to_ascii_lowercase(), clean_title);

  for attempt in 0..2 {
    let sid = match ensure_side_chat_session(&mut conn, account_uuid, clean_title).await {
      Ok(s) => s,
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
    };
    let (res, complete) = send_on_connected_muse_with_completeness(
      &mut conn,
      proxy_url,
      cookie_header,
      Some(&sid),
      prompt,
      attachments,
      progress_tx.clone(),
      auto_approve,
      checkpoint,
    )
    .await;
    match res {
      ProtocolOutcome::FallbackWebView(ref msg)
        if attempt == 0 && (msg.contains("404") || msg.to_ascii_lowercase().contains("not found")) =>
      {
        if let Ok(mut map) = side_chat_cache().lock() {
          map.remove(&cache_key);
        }
        continue;
      }
      other => return attach_muse_group_thread_url(muse_group_outcome(other, complete), &sid),
    }
  }
  ProtocolOutcome::FallbackWebView("Muse 群聊专属会话重建失败".to_string())
}

/// Sessions the server has already told us are gone (404/410 on the
/// history probe or on chat.stream). Process-lifetime only: the durable
/// binding lives in the direct chat's thread_url, and a successful
/// rebind overwrites it. This set just avoids paying one doomed bound
/// attempt per message when rebinding keeps failing (e.g. /session/start
/// errors while the no-session path still works).
static MUSE_INVALID_DIRECT_SESSIONS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn muse_direct_session_known_invalid(session_id: &str) -> bool {
  MUSE_INVALID_DIRECT_SESSIONS
    .get()
    .and_then(|set| set.lock().ok())
    .is_some_and(|guard| guard.contains(session_id.trim()))
}

fn mark_muse_direct_session_invalid(session_id: &str) {
  let clean = session_id.trim();
  if clean.is_empty() {
    return;
  }
  let set = MUSE_INVALID_DIRECT_SESSIONS.get_or_init(|| Mutex::new(HashSet::new()));
  if let Ok(mut guard) = set.lock() {
    if guard.len() > 512 {
      guard.clear();
    }
    guard.insert(clean.to_string());
  }
}

/// True when an error message from a bound-session send indicates the
/// session itself is gone, as opposed to a transport/auth/generation
/// failure where resending could duplicate the user message. Deliberately
/// narrower than the group path's any-404 heuristic: chat.stream errors
/// are formatted as "Muse chat.stream 返回 HTTP <status>: <detail>", so
/// an HTTP 404/410 there, or an explicit session-gone detail, is the
/// signal. Attachment/fs 404s must not trigger a rebind-and-resend.
fn is_muse_session_invalid_message(msg: &str) -> bool {
  let low = msg.to_ascii_lowercase();
  if low.contains("http 404") || low.contains("http 410") {
    return true;
  }
  low.contains("session")
    && (low.contains("not found")
      || low.contains("invalid")
      || low.contains("expired")
      || low.contains("unknown")
      || low.contains("no such"))
}

/// Cheap liveness probe for a bound direct-chat session, mirroring the
/// side-chat baseline check: GET history (limit=1) for the session.
/// Only a definitive 404/410 (or an ok=false session-gone detail) counts
/// as dead; transport errors and other statuses are inconclusive and
/// the bound send is attempted anyway, guarded by the post-send
/// session-invalid classification. Probing before submitting means a
/// dead binding is detected without risking a duplicate user message.
async fn muse_direct_session_alive(conn: &mut MuseNoiseConn, session_id: &str) -> bool {
  let path = muse_history_path_with_limit(Some(session_id), 1);
  match conn
    .unary_json(SERVICE_DAEMON, "GET", &path, &[], Duration::from_secs(10))
    .await
  {
    Ok((st, val)) => {
      if matches!(st, 404 | 410) {
        return false;
      }
      if (200..300).contains(&st) {
        match unwrap_muse_api_result(&val) {
          Ok(_) => true,
          Err(detail) => {
            let low = detail.to_ascii_lowercase();
            !(low.contains("404")
              || low.contains("410")
              || low.contains("not found")
              || is_muse_session_invalid_message(&detail))
          }
        }
      } else {
        true
      }
    }
    Err(_) => true,
  }
}

/// Create a fresh persistent session for a direct chat. Same
/// /session/start payload as ensure_side_chat_session, but without the
/// title cache/rename: the binding is stored by the caller in the
/// chat's thread_url (muse://session/<id>), and an untitled session
/// cannot be mistaken for a named side/group session by the
/// title-based lookup in ensure_side_chat_session.
async fn start_muse_direct_session(conn: &mut MuseNoiseConn) -> Result<String, String> {
  let start_body = serde_json::json!({
    "method": "/api/session/start",
    "params": {
      "origin": "fresh",
      "lifecycle": "persistent"
    }
  })
  .to_string();
  let (st, start_val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/session/start",
      start_body.as_bytes(),
      Duration::from_secs(15),
    )
    .await?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&start_val);
    return Err(if detail.is_empty() {
      format!("创建 Muse 单聊会话失败 (HTTP {st})")
    } else {
      format!("创建 Muse 单聊会话失败 (HTTP {st}): {detail}")
    });
  }
  let _ = unwrap_muse_api_result(&start_val)
    .map_err(|detail| format!("创建 Muse 单聊会话失败: {detail}"))?;
  extract_muse_session_id(&start_val).ok_or_else(|| {
    let snippet: String = start_val.to_string().chars().take(200).collect();
    format!("Muse /session/start 未返回 session_id: {snippet}")
  })
}

/// Direct (single) chat send with server-session reuse.
///
/// The caller stores the binding in the chat record's thread_url as
/// muse://session/<id> (the same storage group chats use; topics
/// archive/restore it, a new topic clears it) and passes it back as
/// `bound_thread_url`, together with two prompt variants:
/// `prompt_fresh` (only the new message, plus whatever context
/// injections the caller applied) for a live bound session, and
/// `prompt_with_history` (the legacy history-spliced prompt) for a
/// first message or a rebind.
///
/// Behaviour:
/// - Bound session alive: send `prompt_fresh` in that session; the
///   server keeps the conversation context, no history splice.
/// - Bound session dead (history probe 404/410, or chat.stream
///   session-invalid with no progress emitted): mark it invalid,
///   create a new session, send `prompt_with_history` once, and
///   return the new binding in reply.thread_url for the caller to
///   persist over the stale one.
/// - No binding: create a session, send `prompt_with_history`, return
///   the binding.
/// - Session creation fails: degrade to the exact legacy behaviour
///   (no session_id, history-spliced prompt, no binding returned).
/// - Any other bound-send failure (auth, transport, generation) is
///   returned as-is without resending, so a user message is never
///   submitted twice.
///
/// A bound thread_url that is not our muse://session/ format (e.g. a
/// web-mode https://muse.ai/c/<id> captured when lightweight mode
/// was enabled) is still probed/reused if it parses to a session id,
/// but with `prompt_with_history`: local lightweight turns from before
/// this binding existed are not in that server session, so splicing
/// once is the safe conversion; the returned muse:// binding then
/// enables fresh-only sends from the next message.
#[allow(clippy::too_many_arguments)]
pub async fn send_direct_session_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  bound_thread_url: Option<&str>,
  prompt_fresh: &str,
  prompt_with_history: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let bound_sid = bound_thread_url.and_then(parse_muse_session_id_from_thread_url);
  if let Some(sid) = bound_sid.as_deref() {
    if muse_direct_session_known_invalid(sid) {
      eprintln!("[muse-direct-session] bound session known invalid, rebinding");
    } else if !muse_direct_session_alive(&mut conn, sid).await {
      eprintln!("[muse-direct-session] bound session probe 404/410, rebinding");
      mark_muse_direct_session_invalid(sid);
    } else {
      let own_binding = bound_thread_url
        .map(str::trim)
        .is_some_and(|u| u.starts_with("muse://session/"));
      let bound_prompt = if own_binding {
        prompt_fresh
      } else {
        prompt_with_history
      };
      // Relay progress so a session-invalid failure that already
      // streamed partial text is never resent into a new session.
      let progress_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
      let (relay_tx, relay_handle) = match progress_tx.clone() {
        Some(outer) => {
          let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
          let counter = Arc::clone(&progress_count);
          let handle = tokio::spawn(async move {
            while let Some(partial) = rx.recv().await {
              counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
              let _ = outer.send(partial);
            }
          });
          (Some(tx), Some(handle))
        }
        None => (None, None),
      };
      let res = send_on_connected_muse(
        &mut conn,
        proxy_url,
        cookie_header,
        Some(sid),
        bound_prompt,
        attachments,
        relay_tx,
        auto_approve,
        MuseCheckpoint::Bool(checkpoint),
      )
      .await;
      if let Some(handle) = relay_handle {
        let _ = handle.await;
      }
      match res {
        ProtocolOutcome::FallbackWebView(ref msg)
          if is_muse_session_invalid_message(msg)
            && progress_count.load(std::sync::atomic::Ordering::SeqCst) == 0 =>
        {
          eprintln!(
            "[muse-direct-session] bound session invalid on send ({msg}), rebinding with history splice"
          );
          mark_muse_direct_session_invalid(sid);
        }
        other => return attach_muse_thread_url(other, sid),
      }
    }
  }

  // First message, or rebind after a dead binding: new session +
  // history-spliced prompt, then hand the new binding back via
  // reply.thread_url. If session creation itself fails, fall back to
  // the legacy no-session send so the message still goes out exactly
  // as it did before session reuse existed.
  match start_muse_direct_session(&mut conn).await {
    Ok(new_sid) => {
      let res = send_on_connected_muse(
        &mut conn,
        proxy_url,
        cookie_header,
        Some(&new_sid),
        prompt_with_history,
        attachments,
        progress_tx,
        auto_approve,
        MuseCheckpoint::Bool(checkpoint),
      )
      .await;
      attach_muse_thread_url(res, &new_sid)
    }
    Err(err) => {
      eprintln!(
        "[muse-direct-session] session start failed ({err}), falling back to legacy no-session send"
      );
      send_on_connected_muse(
        &mut conn,
        proxy_url,
        cookie_header,
        None,
        prompt_with_history,
        attachments,
        progress_tx,
        auto_approve,
        MuseCheckpoint::Bool(checkpoint),
      )
      .await
    }
  }
}

#[allow(clippy::too_many_arguments)]
pub async fn send_side_chat_stream_reply(
  account_uuid: &str,
  title: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let clean_title = title.trim();
  let cache_key = format!("{}::{}", account_uuid.trim().to_ascii_lowercase(), clean_title);

  for attempt in 0..2 {
    let sid = match ensure_side_chat_session(&mut conn, account_uuid, clean_title).await {
      Ok(s) => s,
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
    };
    let res = send_on_connected_muse(
      &mut conn,
      proxy_url,
      cookie_header,
      Some(&sid),
      prompt,
      attachments,
      progress_tx.clone(),
      auto_approve,
      MuseCheckpoint::Bool(checkpoint),
    )
    .await;
    match res {
      ProtocolOutcome::FallbackWebView(ref msg)
        if attempt == 0 && (msg.contains("404") || msg.to_ascii_lowercase().contains("not found")) =>
      {
        if let Ok(mut map) = side_chat_cache().lock() {
          map.remove(&cache_key);
        }
        continue;
      }
      other => return other,
    }
  }
  ProtocolOutcome::FallbackWebView("Muse 旁聊会话重建失败".to_string())
}

async fn send_and_stream_reply_in_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  send_on_connected_muse(
    &mut conn,
    proxy_url,
    cookie_header,
    session_id,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    MuseCheckpoint::Bool(checkpoint),
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn send_on_connected_muse(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: MuseCheckpoint<'_>,
) -> ProtocolOutcome<ProtocolReply> {
  send_on_connected_muse_with_completeness(
    conn,
    proxy_url,
    cookie_header,
    session_id,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    checkpoint,
  )
  .await
  .0
}

/// Same send, plus whether an `Ok` reply is proven complete (see
/// `muse_stream_exit_is_complete`); pre-submit failures are never
/// complete. Only the group path consumes the flag.
#[allow(clippy::too_many_arguments)]
async fn send_on_connected_muse_with_completeness(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: MuseCheckpoint<'_>,
) -> (ProtocolOutcome<ProtocolReply>, bool) {
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    return (
      ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 发送失败: {e}")),
      false,
    );
  }
  // Wait for the subscribe ack before sending /chat/stream, matching
  // every other subscribe site; otherwise early delta events for this
  // turn can be missed because the subscription is not yet active.
  conn.await_subscribe_ack(Duration::from_secs(2)).await;

  let mut items = if attachments.is_empty() {
    Vec::new()
  } else {
    match upload_muse_attachments(conn, attachments).await {
      Ok(v) => v,
      Err(e) => return (ProtocolOutcome::FallbackWebView(e), false),
    }
  };
  let effective_prompt = if prompt.trim().is_empty() && !items.is_empty() {
    "请查看并处理我上传的附件。"
  } else {
    prompt
  };
  if !effective_prompt.trim().is_empty() || items.is_empty() {
    items.push(serde_json::json!({ "type": "text", "text": effective_prompt }));
  }

  let node_id = Uuid::new_v4().hyphenated().to_string();
  let mut chat_json = serde_json::json!({
    "items": items,
    "node_id": node_id,
    "capabilities": ["delta_stream"]
  });
  if let Some(sid) = clean_sid {
    chat_json["session_id"] = serde_json::Value::String(sid.to_string());
  }
  let chat_body = chat_json.to_string();
  let stream_sid = conn.alloc_stream_id();
  {
    // Persist submission_unconfirmed together with this turn's
    // receipt BEFORE writing /chat/stream: if the long connection
    // later times out with an empty reply, the group message can be
    // recovered read-only from /chat/history by node id.
    let submission = MuseSubmission {
      unconfirmed: true,
      receipt: clean_sid.map(|sid| MuseReceipt {
        session_id: sid.to_string(),
        node_id: node_id.clone(),
        submitted_at_ms: SystemTime::now()
          .duration_since(UNIX_EPOCH)
          .map(|d| d.as_millis() as u64)
          .unwrap_or(0),
        extra: Default::default(),
      }),
    };
    if let Err(error) = checkpoint.call(submission).await {
      return (ProtocolOutcome::FallbackWebView(error), false);
    }
  }
  if let Err(e) = conn
    .send_request_with_id(stream_sid, SERVICE_DAEMON, "POST", "/chat/stream", chat_body.as_bytes())
    .await
  {
    return (
      ProtocolOutcome::FallbackWebView(format!("Muse chat.stream 发送失败: {e}")),
      false,
    );
  }

  stream_muse_reply_with_session_completeness(
    conn,
    proxy_url,
    cookie_header,
    node_id,
    clean_sid.map(ToString::to_string),
    progress_tx,
    HashSet::new(),
    Some(stream_sid),
    auto_approve,
  )
  .await
}

pub async fn resolve_approval_and_resume_in_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  extra_ignored_ids: Option<&HashSet<String>>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_aid = approval_id.trim();
  if clean_aid.is_empty() {
    return ProtocolOutcome::FallbackWebView("Muse 审批缺少 approval_id".to_string());
  }
  if clean_aid.contains('/')
    || clean_aid.contains('?')
    || clean_aid.contains('#')
    || clean_aid.contains('\\')
    || clean_aid.contains("..")
  {
    return ProtocolOutcome::FallbackWebView("Muse 审批 ID 格式无效".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 发送失败: {e}"));
  }
  conn.await_subscribe_ack(Duration::from_secs(2)).await;

  let mut used_decision = decision.to_string();
  let mut res = conn
    .decide_approval(
      clean_aid,
      &used_decision,
      expected_message_revision,
      allow_always_scope,
      Duration::from_secs(15),
    )
    .await;
  if let Ok((st, _)) = &res {
    if matches!(*st, 400 | 422) && used_decision.to_ascii_lowercase().contains("always") {
      used_decision = "allow_once".to_string();
      res = conn
        .decide_approval(
          clean_aid,
          &used_decision,
          expected_message_revision,
          None,
          Duration::from_secs(15),
        )
        .await;
    }
  }
  let (status, resp_val) = match res {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 提交审批失败: {e}")),
  };
  if status == 401 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if !(200..300).contains(&status) && !matches!(status, 404 | 409 | 410) {
    return ProtocolOutcome::FallbackWebView(format!("Muse 审批提交返回 HTTP {status}: {resp_val}"));
  }

  let mut ignored_ids = extra_ignored_ids.cloned().unwrap_or_default();
  ignored_ids.insert(clean_aid.to_string());
  stream_muse_reply_with_session(
    &mut conn,
    proxy_url,
    cookie_header,
    String::new(),
    clean_sid.map(ToString::to_string),
    progress_tx,
    ignored_ids,
    None,
    None,
  )
  .await
}

#[allow(dead_code)]
pub async fn resolve_approval_and_resume(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  resolve_approval_and_resume_in_session(
    proxy_url,
    cookie_header,
    None,
    approval_id,
    decision,
    expected_message_revision,
    allow_always_scope,
    None,
    progress_tx,
  )
  .await
}

pub async fn poll_and_decide_pending_approvals<F>(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  pick_decision: F,
) -> Result<usize, String>
where
  F: Fn(&DirectApprovalRequest) -> Option<String>,
{
  if cookie_header.trim().is_empty() {
    return Ok(0);
  }
  let client = build_protocol_http_client(proxy_url, 15)?;
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => return Ok(0),
  };
  let pending = conn.fetch_all_pending_approvals().await;
  if pending.is_empty() {
    return Ok(0);
  }
  let mut resolved_count = 0usize;
  for req in pending {
    if crate::extensions::is_studio_manual_approval(
      &req.approval_id,
      req.conversation_id.as_deref(),
    ) {
      continue;
    }
    let Some(raw_decision) = pick_decision(&req) else {
      continue;
    };
    if let Ok((status, _)) = conn
      .decide_approval(
        &req.approval_id,
        &raw_decision,
        req.message_revision,
        req.allow_always_scope.as_deref(),
        Duration::from_secs(10),
      )
      .await
    {
      if (200..300).contains(&status) {
        resolved_count += 1;
      }
    }
  }
  Ok(resolved_count)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct MuseStudioSendParams {
  pub account_uuid: String,
  pub proxy_url: Option<url::Url>,
  pub cookie_header: String,
  pub session_id: Option<String>,
  pub session_title: String,
  pub request_node_id: String,
  pub prompt: String,
  pub attachments: Vec<DirectUploadAttachment>,
  pub hard_timeout_secs: u64,
  pub allow_thumbnail_fallback: bool,
  pub max_media_bytes: usize,
  pub auto_approve: bool,
  pub expected_media_kind: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct MuseStudioMediaItem {
  pub kind: String,
  pub name: Option<String>,
  pub mime_type: Option<String>,
  pub remote_path: Option<String>,
  pub remote_url: Option<String>,
  pub bytes: Option<Vec<u8>>,
  pub download_error: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum MuseStudioOutcome {
  Completed {
    session_id: String,
    request_node_id: String,
    text: String,
    media: Vec<MuseStudioMediaItem>,
  },
  NeedsApproval {
    session_id: String,
    request_node_id: String,
    approval: DirectApprovalRequest,
  },
  NeedsVerify {
    session_id: String,
    request_node_id: String,
    reason: String,
  },
  NeedsAuth(String),
  FailedBeforeSubmit(String),
}

fn format_isolated_session_start_body() -> String {
  serde_json::json!({
    "method": "/api/session/start",
    "params": {
      "origin": "fresh",
      "lifecycle": "persistent"
    }
  })
  .to_string()
}

async fn start_isolated_muse_session_on_conn(
  conn: &mut MuseNoiseConn,
  title: &str,
) -> Result<String, String> {
  let start_body = format_isolated_session_start_body();
  let (st, start_val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/session/start",
      start_body.as_bytes(),
      Duration::from_secs(15),
    )
    .await?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&start_val);
    return Err(if detail.is_empty() {
      format!("创建 Muse 独立工作会话失败 (HTTP {st})")
    } else {
      format!("创建 Muse 独立工作会话失败 (HTTP {st}): {detail}")
    });
  }
  let _ = unwrap_muse_api_result(&start_val)
    .map_err(|detail| format!("创建 Muse 独立工作会话失败: {detail}"))?;
  let sid = extract_muse_session_id(&start_val).ok_or_else(|| {
    let snippet: String = start_val.to_string().chars().take(200).collect();
    format!("Muse /session/start 未返回 session_id: {snippet}")
  })?;
  let clean_title = title.trim();
  if !clean_title.is_empty() {
    let rename_body = serde_json::json!({
      "session_id": sid,
      "title": clean_title,
    })
    .to_string();
    let _ = conn
      .unary_json(
        SERVICE_DAEMON,
        "POST",
        "/session/rename",
        rename_body.as_bytes(),
        Duration::from_secs(8),
      )
      .await;
  }
  Ok(sid)
}

#[allow(dead_code)]
pub(crate) async fn create_isolated_muse_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  title: &str,
) -> Result<String, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let client = build_protocol_http_client(proxy_url, 30)?;
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => {
      return Err("建立 Muse 连接前存在待审批请求".to_string());
    }
  };
  start_isolated_muse_session_on_conn(&mut conn, title).await
}

fn default_studio_approval_picker(approval: &DirectApprovalRequest) -> Option<String> {
  for want in ["allow_always", "allow_session", "allow_once", "allow", "approve"] {
    if let Some(opt) = approval
      .options
      .iter()
      .find(|o| !o.destructive && o.decision.eq_ignore_ascii_case(want))
    {
      return Some(opt.decision.clone());
    }
  }
  approval
    .options
    .iter()
    .find(|o| !o.destructive)
    .map(|o| o.decision.clone())
}

async fn resolve_studio_single_candidate(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  cand: &MuseMediaCandidate,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> MuseStudioMediaItem {
  let max_bytes = max_media_bytes.clamp(1024 * 1024, MUSE_MAX_LOCAL_STREAM_BYTES as usize);
  match &cand.source {
    MuseMediaSource::DataUrl(data_url) => {
      if let Some((meta, b64)) = data_url.strip_prefix("data:").and_then(|s| s.split_once(',')) {
        let mime = meta
          .split(';')
          .next()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string);
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
          Ok(bytes) if !bytes.is_empty() && bytes.len() <= max_bytes => MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: mime.or_else(|| cand.mime_type.clone()),
            remote_path: None,
            remote_url: None,
            bytes: Some(bytes),
            download_error: None,
          },
          Ok(_) => MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: mime.or_else(|| cand.mime_type.clone()),
            remote_path: None,
            remote_url: None,
            bytes: None,
            download_error: Some("内联媒体体积超限或为空".to_string()),
          },
          Err(e) => MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: mime.or_else(|| cand.mime_type.clone()),
            remote_path: None,
            remote_url: None,
            bytes: None,
            download_error: Some(format!("解码内联媒体失败: {e}")),
          },
        }
      } else {
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: cand.mime_type.clone(),
          remote_path: None,
          remote_url: None,
          bytes: None,
          download_error: Some("无效的 data URL".to_string()),
        }
      }
    }
    MuseMediaSource::DaemonPath(path) => {
      let mut fetched = conn
        .fetch_daemon_file_bytes(path, max_bytes, allow_thumbnail_fallback && cand.kind == "image")
        .await;
      if fetched.is_none() {
        if let Ok(client) = build_protocol_http_client(proxy_url, 30) {
          if let ProtocolOutcome::Ok(mut fresh_conn) =
            connect_muse_noise(&client, proxy_url, cookie_header).await
          {
            fetched = fresh_conn
              .fetch_daemon_file_bytes(
                path,
                max_bytes,
                allow_thumbnail_fallback && cand.kind == "image",
              )
              .await;
            *conn = fresh_conn;
          }
        }
      }
      if let Some((bytes, detected_mime)) = fetched {
        let mime = cand
          .mime_type
          .clone()
          .or(detected_mime)
          .or_else(|| infer_mime_from_ext(path).map(ToString::to_string));
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone().or_else(|| {
            path
              .split(['?', '#'])
              .next()
              .and_then(|s| s.rsplit('/').next())
              .filter(|s| !s.is_empty())
              .map(ToString::to_string)
          }),
          mime_type: mime,
          remote_path: Some(path.clone()),
          remote_url: cand.fallback_http_url.clone(),
          bytes: Some(bytes),
          download_error: None,
        }
      } else if let Some(ref fallback_url) = cand.fallback_http_url {
        let fallback_mime = cand
          .mime_type
          .as_deref()
          .or_else(|| infer_mime_from_ext(path))
          .unwrap_or("application/octet-stream");
        if let Some((bytes, mime)) =
          fetch_muse_http_bytes(proxy_url, cookie_header, fallback_url, fallback_mime, max_bytes).await
        {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: Some(mime),
            remote_path: Some(path.clone()),
            remote_url: Some(fallback_url.clone()),
            bytes: Some(bytes),
            download_error: None,
          }
        } else {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: cand.mime_type.clone(),
            remote_path: Some(path.clone()),
            remote_url: Some(fallback_url.clone()),
            bytes: None,
            download_error: Some(format!("拉取 Muse 远端原件失败: {path}")),
          }
        }
      } else {
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: cand.mime_type.clone(),
          remote_path: Some(path.clone()),
          remote_url: None,
          bytes: None,
          download_error: Some(format!("读取 Muse Daemon 原件失败: {path}")),
        }
      }
    }
    MuseMediaSource::HttpUrl(url) => {
      let fallback_mime = cand
        .mime_type
        .as_deref()
        .or_else(|| infer_mime_from_ext(url))
        .unwrap_or("application/octet-stream");
      if let Some((bytes, mime)) =
        fetch_muse_http_bytes(proxy_url, cookie_header, url, fallback_mime, max_bytes).await
      {
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: Some(mime),
          remote_path: None,
          remote_url: Some(url.clone()),
          bytes: Some(bytes),
          download_error: None,
        }
      } else {
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: cand.mime_type.clone(),
          remote_path: None,
          remote_url: Some(url.clone()),
          bytes: None,
          download_error: Some(format!("下载 HTTP 原件失败: {url}")),
        }
      }
    }
  }
}

async fn fetch_muse_http_bytes(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  url: &str,
  fallback_mime: &str,
  max_bytes: usize,
) -> Option<(Vec<u8>, String)> {
  let provider_id = crate::providers::ProviderId::muse();
  let try_once = |use_cookie: bool| {
    let pid = provider_id.clone();
    let ck = if use_cookie { cookie_header } else { "" };
    async move {
      crate::protocol_client::fetch_media_bytes_with_limit(
        proxy_url,
        &pid,
        ck,
        url,
        fallback_mime,
        max_bytes,
        180,
      )
      .await
    }
  };
  if url.contains("media_grant=") {
    if let Some(res) = try_once(false).await {
      return Some(res);
    }
    if cookie_header.trim().is_empty()
      || !crate::protocol_client::is_provider_first_party_media_url(&provider_id, url)
    {
      tokio::time::sleep(Duration::from_millis(600)).await;
      return try_once(false).await;
    }
  }
  if let Some(res) = try_once(true).await {
    return Some(res);
  }
  tokio::time::sleep(Duration::from_millis(600)).await;
  try_once(true).await
}

async fn collect_studio_media_items(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  candidates: &[MuseMediaCandidate],
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> Vec<MuseStudioMediaItem> {
  let mut out = Vec::with_capacity(candidates.len());
  for cand in candidates {
    out.push(
      resolve_studio_single_candidate(
        conn,
        proxy_url,
        cookie_header,
        cand,
        allow_thumbnail_fallback,
        max_media_bytes,
      )
      .await,
    );
  }
  out
}

fn collect_studio_candidates_and_text_from_entries(
  entries: Vec<&Value>,
) -> (String, Vec<MuseMediaCandidate>) {
  let text = extract_muse_reply_text_from_entries(&entries);
  let media_entries: Vec<&Value> = entries
    .into_iter()
    .filter(|e| history_entry_role(e) != "user")
    .collect();
  let mut cands = extract_muse_media_from_entries(&media_entries);
  let mut seen: HashMap<String, usize> = cands
    .iter()
    .enumerate()
    .map(|(i, c)| (c.dedup_key.clone(), i))
    .collect();
  for cand in collect_markdown_relative_daemon_images(&text) {
    push_or_update_muse_candidate(&mut cands, &mut seen, cand);
  }
  for cand in collect_muse_bracket_media_tags(&text) {
    push_or_update_muse_candidate(&mut cands, &mut seen, cand);
  }
  for cand in collect_plain_daemon_media_paths(&text) {
    push_or_update_muse_candidate(&mut cands, &mut seen, cand);
  }
  for item in crate::protocol_client::extract_markdown_media(&text) {
    let source = if is_muse_daemon_ref_str(&item.url) {
      let rel = normalize_muse_daemon_rel_path(&item.url).unwrap_or_else(|| item.url.clone());
      MuseMediaSource::DaemonPath(rel)
    } else {
      MuseMediaSource::HttpUrl(item.url.clone())
    };
    push_or_update_muse_candidate(
      &mut cands,
      &mut seen,
      MuseMediaCandidate {
        dedup_key: format!("md:{}", item.url),
        kind: item.kind,
        mime_type: item.mime_type,
        name: item.name,
        source,
        fallback_http_url: None,
      },
    );
  }
  let filtered_cands = filter_out_muse_uploaded_candidates(cands, &HashSet::new());
  (text, filtered_cands)
}

fn collect_studio_history_candidates_and_text(
  hist_val: &Value,
  request_node_id: &str,
) -> (String, Vec<MuseMediaCandidate>) {
  let entries = muse_studio_history_turn(hist_val, request_node_id);
  collect_studio_candidates_and_text_from_entries(entries)
}

fn collect_studio_latest_turn_candidates_and_text(
  hist_val: &Value,
) -> (String, Vec<MuseMediaCandidate>) {
  let entries = muse_studio_latest_history_turn(hist_val);
  collect_studio_candidates_and_text_from_entries(entries)
}

#[allow(dead_code)]
pub(crate) async fn send_studio_muse_request<F, Fut>(
  params: MuseStudioSendParams,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  on_before_send: F,
) -> MuseStudioOutcome
where
  F: FnOnce(String, String) -> Fut,
  Fut: std::future::Future<Output = Result<(), String>>,
{
  if params.cookie_header.trim().is_empty() {
    return MuseStudioOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let request_node_id = params.request_node_id.trim().to_string();
  if request_node_id.is_empty() {
    return MuseStudioOutcome::FailedBeforeSubmit("缺少 request_node_id".to_string());
  }
  let _side_chat_guard = side_chat_account_lock(&params.account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(params.proxy_url.as_ref(), 30) {
    Ok(c) => c,
    Err(e) => return MuseStudioOutcome::FailedBeforeSubmit(e),
  };
  let mut conn =
    match connect_muse_noise(&client, params.proxy_url.as_ref(), &params.cookie_header).await {
      ProtocolOutcome::Ok(c) => c,
      ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return MuseStudioOutcome::FailedBeforeSubmit(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };

  let sid = match params
    .session_id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  {
    Some(existing) => existing.to_string(),
    None => match start_isolated_muse_session_on_conn(&mut conn, &params.session_title).await {
      Ok(created) => created,
      Err(err) => return MuseStudioOutcome::FailedBeforeSubmit(err),
    },
  };

  let sub_body = serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string();
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    return MuseStudioOutcome::FailedBeforeSubmit(format!("Muse chat.subscribe 发送失败: {e}"));
  }
  conn.await_subscribe_ack(Duration::from_secs(2)).await;

  let mut items = if params.attachments.is_empty() {
    Vec::new()
  } else {
    match upload_muse_attachments(&mut conn, &params.attachments).await {
      Ok(v) => v,
      Err(e) => return MuseStudioOutcome::FailedBeforeSubmit(e),
    }
  };
  let uploaded_paths: HashSet<String> = items
    .iter()
    .filter_map(|item| item.get("path").and_then(|v| v.as_str()))
    .map(|s| s.trim().trim_start_matches('/').to_string())
    .filter(|s| !s.is_empty())
    .collect();
  let effective_prompt = if params.prompt.trim().is_empty() && !items.is_empty() {
    "请查看并处理我上传的参考素材。"
  } else {
    params.prompt.as_str()
  };
  if !effective_prompt.trim().is_empty() || items.is_empty() {
    items.push(serde_json::json!({ "type": "text", "text": effective_prompt }));
  }

  let chat_json = serde_json::json!({
    "items": items,
    "node_id": request_node_id,
    "session_id": sid,
    "capabilities": ["delta_stream"]
  });
  let chat_body = chat_json.to_string();
  let stream_sid = conn.alloc_stream_id();

  if let Err(err) = on_before_send(sid.clone(), request_node_id.clone()).await {
    return MuseStudioOutcome::FailedBeforeSubmit(err);
  }

  if let Err(e) = conn
    .send_request_with_id(stream_sid, SERVICE_DAEMON, "POST", "/chat/stream", chat_body.as_bytes())
    .await
  {
    return MuseStudioOutcome::NeedsVerify {
      session_id: sid,
      request_node_id,
      reason: format!("Muse chat.stream 写入中断（需核实是否已提交）: {e}"),
    };
  }

  let auto_flag = std::sync::atomic::AtomicBool::new(params.auto_approve);
  let inline_auto = MuseInlineAutoApprove {
    enabled: &auto_flag,
    max_rounds: 24,
    pick_decision: &default_studio_approval_picker,
  };
  let (outcome, cands, _complete) = stream_muse_reply_core(
    &mut conn,
    params.proxy_url.as_ref(),
    &params.cookie_header,
    request_node_id.clone(),
    Some(sid.clone()),
    progress_tx,
    HashSet::new(),
    Some(stream_sid),
    params.auto_approve.then_some(&inline_auto),
    params.hard_timeout_secs,
    !params.allow_thumbnail_fallback,
    params.expected_media_kind.as_deref(),
  )
  .await;

  match outcome {
    ProtocolOutcome::Ok(reply) => {
      let filtered_cands = filter_out_muse_uploaded_candidates(cands, &uploaded_paths);
      let media = collect_studio_media_items(
        &mut conn,
        params.proxy_url.as_ref(),
        &params.cookie_header,
        &filtered_cands,
        params.allow_thumbnail_fallback,
        params.max_media_bytes,
      )
      .await;
      MuseStudioOutcome::Completed {
        session_id: sid,
        request_node_id,
        text: strip_muse_sandbox_markdown_placeholders(&reply.text),
        media,
      }
    }
    ProtocolOutcome::NeedsApproval { approval, .. } => MuseStudioOutcome::NeedsApproval {
      session_id: sid,
      request_node_id,
      approval,
    },
    ProtocolOutcome::NeedsAuth(m) => MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(reason) => MuseStudioOutcome::NeedsVerify {
      session_id: sid,
      request_node_id,
      reason,
    },
  }
}

#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_studio_muse_approval_and_resume(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  hard_timeout_secs: u64,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
  expected_media_kind: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> MuseStudioOutcome {
  if cookie_header.trim().is_empty() {
    return MuseStudioOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid = session_id.trim();
  let clean_aid = approval_id.trim();
  if clean_sid.is_empty() || clean_aid.is_empty() {
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason: "审批缺少 session_id 或 approval_id".to_string(),
    };
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: e,
      };
    }
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: m,
      };
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let sub_body = serde_json::json!({ "delta_stream": true, "session_id": clean_sid }).to_string();
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason: format!("Muse chat.subscribe 失败: {e}"),
    };
  }
  conn.await_subscribe_ack(Duration::from_secs(2)).await;

  let mut used_decision = decision.to_string();
  let mut res = conn
    .decide_approval(
      clean_aid,
      &used_decision,
      expected_message_revision,
      allow_always_scope,
      Duration::from_secs(15),
    )
    .await;
  if let Ok((st, _)) = &res {
    if matches!(*st, 400 | 422) && used_decision.to_ascii_lowercase().contains("always") {
      used_decision = "allow_once".to_string();
      res = conn
        .decide_approval(
          clean_aid,
          &used_decision,
          expected_message_revision,
          None,
          Duration::from_secs(15),
        )
        .await;
    }
  }
  match res {
    Ok((st, _)) if st == 401 => {
      return MuseStudioOutcome::NeedsAuth("Muse 登录已过期".to_string());
    }
    Ok((st, val)) if !(200..300).contains(&st) && !matches!(st, 404 | 409 | 410) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: format!("Muse 审批提交返回 HTTP {st}: {val}"),
      };
    }
    Err(e) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: format!("Muse 提交审批失败: {e}"),
      };
    }
    Ok(_) => {}
  }

  let mut ignored = HashSet::new();
  ignored.insert(clean_aid.to_string());
  let (outcome, cands, _complete) = stream_muse_reply_core(
    &mut conn,
    proxy_url,
    cookie_header,
    request_node_id.to_string(),
    Some(clean_sid.to_string()),
    progress_tx,
    ignored,
    None,
    None,
    hard_timeout_secs,
    !allow_thumbnail_fallback,
    expected_media_kind,
  )
  .await;

  match outcome {
    ProtocolOutcome::Ok(reply) => {
      let filtered_cands = filter_out_muse_uploaded_candidates(cands, &HashSet::new());
      let media = collect_studio_media_items(
        &mut conn,
        proxy_url,
        cookie_header,
        &filtered_cands,
        allow_thumbnail_fallback,
        max_media_bytes,
      )
      .await;
      MuseStudioOutcome::Completed {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        text: strip_muse_sandbox_markdown_placeholders(&reply.text),
        media,
      }
    }
    ProtocolOutcome::NeedsApproval { approval, .. } => MuseStudioOutcome::NeedsApproval {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      approval,
    },
    ProtocolOutcome::NeedsAuth(m) => MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(reason) => MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason,
    },
  }
}

#[allow(dead_code)]
pub(crate) async fn sync_studio_muse_request_result(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> MuseStudioOutcome {
  if cookie_header.trim().is_empty() {
    return MuseStudioOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid = session_id.trim();
  let clean_nid = request_node_id.trim();
  if clean_sid.is_empty() || clean_nid.is_empty() {
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      reason: "缺少会话或请求标识，无法核对远端状态".to_string(),
    };
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        reason: e,
      };
    }
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        reason: m,
      };
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  if let Some(approval) =
    fetch_matching_pending_approval(&mut conn, &HashSet::new(), Some(clean_sid), None).await
  {
    return MuseStudioOutcome::NeedsApproval {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      approval,
    };
  }

  let hist_path = muse_history_path_with_limit(Some(clean_sid), 60);
  match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
    .await
  {
    Ok((st, _)) if st == 401 => {
      MuseStudioOutcome::NeedsAuth("Muse 登录已过期".to_string())
    }
    Ok((st, val)) if (200..300).contains(&st) => {
      let has_user_entry = muse_history_turn_window(&val, clean_nid).is_some();
      let (mut text, cands) = collect_studio_history_candidates_and_text(&val, clean_nid);
      let mut filtered_cands = filter_out_muse_uploaded_candidates(cands, &HashSet::new());
      if text.trim().is_empty() && filtered_cands.is_empty() && !has_user_entry {
        let (fallback_text, fallback_cands) =
          collect_studio_latest_turn_candidates_and_text(&val);
        text = fallback_text;
        filtered_cands = filter_out_muse_uploaded_candidates(fallback_cands, &HashSet::new());
      }
      if !text.trim().is_empty() || !filtered_cands.is_empty() {
        let media = collect_studio_media_items(
          &mut conn,
          proxy_url,
          cookie_header,
          &filtered_cands,
          allow_thumbnail_fallback,
          max_media_bytes,
        )
        .await;
        MuseStudioOutcome::Completed {
          session_id: clean_sid.to_string(),
          request_node_id: clean_nid.to_string(),
          text: strip_muse_sandbox_markdown_placeholders(&text),
          media,
        }
      } else {
        MuseStudioOutcome::NeedsVerify {
          session_id: clean_sid.to_string(),
          request_node_id: clean_nid.to_string(),
          reason: if has_user_entry {
            "远端会话已有该请求记录，暂未返回完成产物".to_string()
          } else {
            "原会话中暂未查到该请求回执，请稍后重试核实".to_string()
          },
        }
      }
    }
    Ok((st, val)) => MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      reason: format!("查询 Muse 会话历史返回 HTTP {st}: {val}"),
    },
    Err(e) => MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      reason: format!("查询 Muse 会话历史失败: {e}"),
    },
  }
}


/// Outcome of a read-only Muse group-reply history sync.
/// `NotReady` means a later sync may succeed: the turn is still
/// generating, waiting on approval, or the history pull itself
/// failed transiently (network/timeout/block/rate-limit/5xx).
/// `Failed` is reserved for conclusive terminal states (not logged
/// in, auth expired, session gone, unusable receipt). Callers
/// surface NotReady with the `sync_not_ready:` prefix so the
/// frontend auto-retries only that case; the receipt is kept either
/// way until a Completed reply lands.
pub enum MuseHistorySyncOutcome {
  Completed(ProtocolReply),
  NotReady(String),
  Failed(String),
}

/// Explicit completion signal carried by this turn's history window,
/// if any. 真机未知项 (unverified on a real device): whether
/// /chat/history replays stream events (`delta.message_done`,
/// `agent.status`, ...) or only role-shaped message entries, and
/// whether assistant entries carry a status field. So only
/// unambiguous signals are trusted, in window order (the last one
/// wins, so a follow-up bubble after a finished first bubble reads
/// as Generating again); anything else stays `Unknown` and
/// completion is proven by the settle re-pulls in
/// `sync_muse_reply_from_history` instead of guessed here. Mirrors
/// the Hark/Xiaodou history-sync benchmarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MuseFinishSignal {
  Finished,
  Generating,
  Unknown,
}

fn muse_history_entry_has_payload(entry: &Value, payload: &Value) -> bool {
  if history_entry_role(entry) != "assistant" {
    return false;
  }
  for container in [entry, payload] {
    for key in ["display_text", "content", "text"] {
      if container
        .get(key)
        .and_then(|v| v.as_str())
        .is_some_and(|t| !t.trim().is_empty())
      {
        return true;
      }
    }
    for key in ["resources", "images", "files", "attachments", "media"] {
      if container
        .get(key)
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
      {
        return true;
      }
    }
  }
  false
}

fn muse_history_turn_finish_signal(entries: &[&Value]) -> MuseFinishSignal {
  let mut signal = MuseFinishSignal::Unknown;
  let mut payload_seen = false;
  for entry in entries {
    let payload = entry.get("payload").unwrap_or(entry);
    if is_muse_subagent_event(entry, payload) {
      continue;
    }
    let ev_low = muse_event_name(entry).to_ascii_lowercase();
    if muse_history_entry_has_payload(entry, payload) {
      payload_seen = true;
    }
    if is_muse_terminal_error_event(&ev_low) {
      // The turn is over; whatever text landed is the final reply
      // (the stream path likewise delivers it with an interruption
      // note instead of waiting forever).
      signal = MuseFinishSignal::Finished;
      continue;
    }
    match ev_low.as_str() {
      "delta.message_start" => signal = MuseFinishSignal::Generating,
      "delta.text_append" => {
        if payload
          .get("text")
          .and_then(|v| v.as_str())
          .is_some_and(|t| !t.is_empty())
        {
          signal = MuseFinishSignal::Generating;
        }
      }
      "delta.message_done" | "message.assistant" => {
        signal = if muse_message_done_has_pending_work(payload) {
          MuseFinishSignal::Generating
        } else {
          MuseFinishSignal::Finished
        };
      }
      "agent.status" => {
        let count = payload
          .get("count")
          .or_else(|| payload.get("subagent_count"))
          .and_then(|v| v.as_u64())
          .unwrap_or(0);
        let code = payload
          .get("activity_code")
          .or_else(|| payload.get("status"))
          .or_else(|| payload.get("state"))
          .or_else(|| payload.get("phase"))
          .or_else(|| payload.get("activity"))
          .and_then(|v| v.as_str())
          .map(|v| v.trim().to_ascii_lowercase())
          .unwrap_or_default();
        if count > 0
          || is_muse_approval_activity(&code)
          || is_muse_waiting_activity(&code)
          || is_muse_active_activity(&code)
        {
          signal = MuseFinishSignal::Generating;
        } else if !code.is_empty() && is_muse_idle_activity(&code) && payload_seen {
          signal = MuseFinishSignal::Finished;
        }
      }
      _ => {
        if history_entry_role(entry) == "assistant" {
          if muse_message_done_has_pending_work(payload) {
            signal = MuseFinishSignal::Generating;
          } else {
            let status = [entry, payload]
              .iter()
              .find_map(|c| {
                c.get("status")
                  .or_else(|| c.get("state"))
                  .and_then(|v| v.as_str())
              })
              .map(|v| v.trim().to_ascii_lowercase())
              .unwrap_or_default();
            match status.as_str() {
              "streaming" | "generating" | "in_progress" | "running" | "pending" => {
                signal = MuseFinishSignal::Generating;
              }
              "completed" | "complete" | "finished" | "done" => {
                signal = MuseFinishSignal::Finished;
              }
              _ => {}
            }
          }
        }
      }
    }
  }
  signal
}

/// Settle signature over this turn's history window: extracted text,
/// media candidate keys, and per-entry (event/role, id, seq, text
/// length). Any new bubble/segment or text/media change between two
/// pulls changes the signature.
type MuseSyncSignature = (String, Vec<String>, Vec<(String, String, i64, usize)>);

fn muse_sync_signature(
  entries: &[&Value],
  text: &str,
  candidates: &[MuseMediaCandidate],
) -> MuseSyncSignature {
  let mut candidate_keys: Vec<String> =
    candidates.iter().map(|c| c.dedup_key.clone()).collect();
  candidate_keys.sort();
  let entry_keys = entries
    .iter()
    .map(|entry| {
      let payload = entry.get("payload").unwrap_or(entry);
      let kind = {
        let ev = muse_event_name(entry);
        if ev.is_empty() {
          history_entry_role(entry)
        } else {
          ev.to_ascii_lowercase()
        }
      };
      let id = muse_field(entry, "message_id")
        .or_else(|| muse_field(entry, "id"))
        .unwrap_or("")
        .to_string();
      let seq = entry.get("seq").and_then(|v| v.as_i64()).unwrap_or(0);
      let text_len = [entry, payload]
        .iter()
        .flat_map(|c| ["display_text", "content", "text"].iter().filter_map(|k| c.get(*k)))
        .filter_map(|v| v.as_str())
        .map(|t| t.len())
        .max()
        .unwrap_or(0);
      (kind, id, seq, text_len)
    })
    .collect();
  (text.to_string(), candidate_keys, entry_keys)
}

enum MuseHistoryTurnLookup {
  NotReady { has_user_entry: bool },
  /// Payload present but an explicit generating signal says the
  /// turn is still running: never settle-override this, a long
  /// task pausing with stable partial text is not completion.
  Generating,
  /// Payload present but completion unproven (no explicit finish
  /// signal): the caller must settle re-pull and compare
  /// signatures before claiming Completed, so a mid-generation
  /// snapshot is never backfilled as Done.
  NeedsSettle {
    text: String,
    candidates: Vec<MuseMediaCandidate>,
    signature: MuseSyncSignature,
  },
  Finished {
    text: String,
    candidates: Vec<MuseMediaCandidate>,
  },
}

/// Pure history lookup for one submitted turn, matched strictly by
/// node id (Studio history matching). Deliberately NO latest-turn
/// fallback: grabbing another turn's reply would corrupt the group
/// message, so an unmatched node is simply NotReady.
fn lookup_muse_history_turn(hist_val: &Value, node_id: &str) -> MuseHistoryTurnLookup {
  let window = muse_history_turn_window(hist_val, node_id);
  let has_user_entry = window.is_some();
  let entries: Vec<&Value> = window.map(|(_, w)| w).unwrap_or_default();
  let (text, candidates) = collect_studio_history_candidates_and_text(hist_val, node_id);
  let candidates = filter_out_muse_uploaded_candidates(candidates, &HashSet::new());
  if text.trim().is_empty() && candidates.is_empty() {
    return MuseHistoryTurnLookup::NotReady { has_user_entry };
  }
  match muse_history_turn_finish_signal(&entries) {
    MuseFinishSignal::Generating => MuseHistoryTurnLookup::Generating,
    MuseFinishSignal::Finished => MuseHistoryTurnLookup::Finished { text, candidates },
    MuseFinishSignal::Unknown => {
      let signature = muse_sync_signature(&entries, &text, &candidates);
      MuseHistoryTurnLookup::NeedsSettle {
        text,
        candidates,
        signature,
      }
    }
  }
}

enum MuseSettleStep {
  /// Explicit finish signal, or signature unchanged across this
  /// re-pull (same entries, same text/media, no new segment).
  Settled {
    text: String,
    candidates: Vec<MuseMediaCandidate>,
  },
  /// Content changed, a new segment appeared, an explicit
  /// generating signal showed up, or the payload vanished: still
  /// generating (or not yet visible), stay NotReady.
  StillGenerating,
}

fn muse_settle_step(
  first_signature: &MuseSyncSignature,
  second: MuseHistoryTurnLookup,
) -> MuseSettleStep {
  match second {
    MuseHistoryTurnLookup::Finished { text, candidates } => {
      MuseSettleStep::Settled { text, candidates }
    }
    MuseHistoryTurnLookup::NeedsSettle {
      text,
      candidates,
      signature,
    } if &signature == first_signature => MuseSettleStep::Settled { text, candidates },
    _ => MuseSettleStep::StillGenerating,
  }
}

/// Terminal HTTP statuses for a history pull: auth expiry and a
/// gone session (or another conclusive 4xx) will not heal by
/// retrying; block/rate-limit/timeout/conflict and 5xx are
/// transient and stay NotReady for the frontend's bounded
/// auto-retry. 403 is a block/challenge, never proof of expiry
/// (see `classify_muse_auth_http`).
fn muse_sync_http_is_terminal(status: u64) -> bool {
  match status {
    401 | 404 | 410 => true,
    403 | 408 | 409 | 425 | 429 => false,
    400..=499 => true,
    _ => false,
  }
}

/// Terminal `ok=false` detail from the daemon: explicit auth expiry
/// or a gone session. Anything else is treated as transient.
fn muse_sync_detail_is_terminal(detail: &str) -> bool {
  let low = detail.to_ascii_lowercase();
  low.contains("401")
    || low.contains("404")
    || low.contains("410")
    || low.contains("unauthorized")
    || low.contains("not found")
    || low.contains("登录已过期")
    || low.contains("登录过期")
    || (low.contains("session")
      && (low.contains("invalid") || low.contains("expired") || low.contains("no such")))
}

/// One read-only /chat/history pull for the sync path (with the
/// existing one-shot reconnect retry), classifying failures as
/// terminal `Failed` vs transient `NotReady`. Never resends the
/// original message.
async fn fetch_muse_sync_history(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  hist_path: &str,
) -> Result<Value, MuseHistorySyncOutcome> {
  let mut hist_res = conn
    .unary_json(SERVICE_DAEMON, "GET", hist_path, &[], Duration::from_secs(12))
    .await;
  if hist_res.is_err()
    && reconnect_and_resubscribe_muse(conn, proxy_url, cookie_header, Some(session_id)).await
  {
    hist_res = conn
      .unary_json(SERVICE_DAEMON, "GET", hist_path, &[], Duration::from_secs(12))
      .await;
  }
  match hist_res {
    Ok((st, _)) if st == 401 => Err(MuseHistorySyncOutcome::Failed(
      "Muse 登录已过期，请先重新登录该成员账号".to_string(),
    )),
    Ok((st, val)) if (200..300).contains(&st) => match unwrap_muse_api_result(&val) {
      Ok(_) => Ok(val),
      Err(detail) if muse_sync_detail_is_terminal(&detail) => {
        Err(MuseHistorySyncOutcome::Failed(format!(
          "查询 Muse 会话历史失败: {detail}"
        )))
      }
      Err(detail) => Err(MuseHistorySyncOutcome::NotReady(format!(
        "暂时无法拉取 Muse 会话记录（{detail}），稍后自动同步"
      ))),
    },
    Ok((st, _)) if muse_sync_http_is_terminal(st) => Err(MuseHistorySyncOutcome::Failed(
      if matches!(st, 404 | 410) {
        "Muse 原会话不存在或已失效，无法同步回复".to_string()
      } else {
        format!("查询 Muse 会话历史返回 HTTP {st}，请稍后重试同步")
      },
    )),
    Ok((st, _)) => Err(MuseHistorySyncOutcome::NotReady(format!(
      "暂时无法拉取 Muse 会话记录（HTTP {st}），稍后自动同步"
    ))),
    Err(e) => Err(MuseHistorySyncOutcome::NotReady(format!(
      "暂时无法拉取 Muse 会话记录（{e}），稍后自动同步"
    ))),
  }
}

/// Read-only recovery of a Muse group reply from /chat/history using
/// the persisted receipt (session id + node id). Never resends the
/// original message and never touches sync credentials.
///
/// Completion is claimed only on an explicit finish signal in the
/// history window, or — when the payload carries no reliable
/// signal （真机未知项， see `MuseFinishSignal`) — after two settle
/// re-pulls (2.5s apart, mirroring the Xiaodou content-settle)
/// whose window signature is unchanged: same entries, same
/// text/media, no new segment. Any change, or an explicit
/// generating signal, means the reply is still generating and
/// stays `NotReady` for the frontend auto-retry. 真机未知项： a
/// generation pause longer than the settle window with no text
/// change (e.g. deep thinking between bubbles) cannot be told
/// apart from completion this way; the explicit-signal path above
/// is the fix once the real payload fields are calibrated.
pub async fn sync_muse_reply_from_history(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  receipt: &MuseReceipt,
) -> MuseHistorySyncOutcome {
  if cookie_header.trim().is_empty() {
    return MuseHistorySyncOutcome::Failed(
      "该成员当前未登录，请先登录后再同步回复".to_string(),
    );
  }
  let clean_sid = receipt.session_id.trim();
  let clean_nid = receipt.node_id.trim();
  if clean_sid.is_empty() || clean_nid.is_empty() {
    return MuseHistorySyncOutcome::Failed(
      "原请求缺少 Muse 会话回执，无法同步回复".to_string(),
    );
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return MuseHistorySyncOutcome::Failed(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    // Conclusive auth expiry only; connect classifies everything
    // else (network/DNS/block/VM starting) as FallbackWebView.
    ProtocolOutcome::NeedsAuth(m) => return MuseHistorySyncOutcome::Failed(m),
    ProtocolOutcome::FallbackWebView(m) => {
      return MuseHistorySyncOutcome::NotReady(format!(
        "暂时无法拉取 Muse 会话记录（{m}），稍后自动同步"
      ));
    }
    ProtocolOutcome::NeedsApproval { .. } => {
      return MuseHistorySyncOutcome::Failed("建立 Muse 连接前存在待审批请求".to_string());
    }
  };

  let hist_path = muse_history_path_with_limit(Some(clean_sid), 60);
  let hist_val =
    match fetch_muse_sync_history(&mut conn, proxy_url, cookie_header, clean_sid, &hist_path)
      .await
    {
      Ok(val) => val,
      Err(outcome) => return outcome,
    };

  // A pending approval bound to this session/turn means the reply is
  // not complete yet, even if partial text already landed in history.
  let turn_started_ms = (receipt.submitted_at_ms > 0)
    .then(|| (receipt.submitted_at_ms as i64).saturating_sub(30_000));
  if fetch_matching_pending_approval(&mut conn, &HashSet::new(), Some(clean_sid), turn_started_ms)
    .await
    .is_some()
  {
    return MuseHistorySyncOutcome::NotReady(
      "回复等待审批确认，请在原会话处理审批后自动同步".to_string(),
    );
  }

  let (text, candidates) = match lookup_muse_history_turn(&hist_val, clean_nid) {
    MuseHistoryTurnLookup::NotReady { has_user_entry } => {
      return MuseHistorySyncOutcome::NotReady(if has_user_entry {
        "回复还在生成中，稍后自动同步".to_string()
      } else {
        "原会话中暂未查到该请求，回复可能还在生成中，稍后自动同步".to_string()
      });
    }
    MuseHistoryTurnLookup::Generating => {
      return MuseHistorySyncOutcome::NotReady("回复还在生成中，稍后自动同步".to_string());
    }
    MuseHistoryTurnLookup::Finished { text, candidates } => (text, candidates),
    MuseHistoryTurnLookup::NeedsSettle { signature, .. } => {
      let mut settled: Option<(String, Vec<MuseMediaCandidate>)> = None;
      for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        let hist_val = match fetch_muse_sync_history(
          &mut conn,
          proxy_url,
          cookie_header,
          clean_sid,
          &hist_path,
        )
        .await
        {
          Ok(val) => val,
          Err(outcome) => return outcome,
        };
        match muse_settle_step(&signature, lookup_muse_history_turn(&hist_val, clean_nid)) {
          MuseSettleStep::Settled { text, candidates } => settled = Some((text, candidates)),
          MuseSettleStep::StillGenerating => {
            return MuseHistorySyncOutcome::NotReady(
              "回复还在生成中，稍后自动同步".to_string(),
            );
          }
        }
      }
      let Some(settled) = settled else {
        return MuseHistorySyncOutcome::NotReady("回复还在生成中，稍后自动同步".to_string());
      };
      // An approval may have appeared while settling; it still
      // blocks completion even with stable text.
      if fetch_matching_pending_approval(
        &mut conn,
        &HashSet::new(),
        Some(clean_sid),
        turn_started_ms,
      )
      .await
      .is_some()
      {
        return MuseHistorySyncOutcome::NotReady(
          "回复等待审批确认，请在原会话处理审批后自动同步".to_string(),
        );
      }
      settled
    }
  };

  let mut media_state = MuseStreamState {
    reply_text: String::new(),
    media: Vec::new(),
    seen_media_keys: HashSet::new(),
    captured_candidates: Vec::new(),
    studio_no_thumb: false,
    expected_media_kind: None,
    sent_node_id: clean_nid.to_string(),
    session_id: Some(clean_sid.to_string()),
    execution_id: None,
    seen_message_ids: HashSet::new(),
    root_agent_id: None,
    active_subagent_count: 0,
    appended_msg_ids: HashSet::new(),
    last_emit_at: Instant::now(),
    last_emit_len: 0,
    last_text_at: Instant::now(),
    cur_msg_has_text: false,
    need_paragraph_sep: false,
    saw_message_done: true,
    last_activity_code: String::new(),
    chat_stream_ended: true,
    last_meaningful_event_at: Instant::now(),
    settle_deadline: None,
    root_completed_bubbles: 0,
    last_status_sig: None,
    had_progress_event: false,
    malformed_event_lines: 0,
    turn_started_unix_ms: turn_started_ms,
  };
  if !candidates.is_empty() {
    resolve_muse_media_candidates(&mut conn, proxy_url, cookie_header, candidates, &mut media_state)
      .await;
  }
  let text = strip_muse_sandbox_markdown_placeholders(&text);
  if text.trim().is_empty() && media_state.media.is_empty() {
    // Media may still be landing/fetchable later; keep the receipt
    // and let the auto-retry pull again instead of erroring out.
    return MuseHistorySyncOutcome::NotReady(
      "已找到该轮回复，但媒体拉取失败，稍后自动同步".to_string(),
    );
  }
  MuseHistorySyncOutcome::Completed(ProtocolReply {
    text,
    media: media_state.media,
    thread_url: Some(format_muse_session_thread_url(clean_sid)),
  })
}

#[allow(dead_code)]
pub(crate) async fn download_studio_muse_media(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  remote_path: Option<&str>,
  remote_url: Option<&str>,
  fallback_mime: Option<&str>,
  max_media_bytes: usize,
) -> Result<(Vec<u8>, String), String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let max_bytes = max_media_bytes.clamp(1024 * 1024, MUSE_MAX_LOCAL_STREAM_BYTES as usize);
  let fallback = fallback_mime.unwrap_or("application/octet-stream");
  if let Some(rp) = remote_path.map(str::trim).filter(|s| !s.is_empty()) {
    for attempt in 0..2 {
      if attempt > 0 {
        tokio::time::sleep(Duration::from_millis(500)).await;
      }
      if let Ok(client) = build_protocol_http_client(proxy_url, 30) {
        if let ProtocolOutcome::Ok(mut conn) =
          connect_muse_noise(&client, proxy_url, cookie_header).await
        {
          if let Some((bytes, detected_mime)) = conn.fetch_daemon_file_bytes(rp, max_bytes, false).await {
            let mime = fallback_mime
              .map(ToString::to_string)
              .or(detected_mime)
              .or_else(|| infer_mime_from_ext(rp).map(ToString::to_string))
              .unwrap_or_else(|| fallback.to_string());
            return Ok((bytes, mime));
          }
        }
      }
    }
  }
  if let Some(ru) = remote_url.map(str::trim).filter(|s| !s.is_empty()) {
    if let Some((bytes, mime)) =
      fetch_muse_http_bytes(proxy_url, cookie_header, ru, fallback, max_bytes).await
    {
      return Ok((bytes, mime));
    }
  }
  Err("无法从 Muse 远端拉取原件".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

    #[test]
  fn muse_side_chat_cache_cleared_per_account_on_sync_invalidate() {
    // Side-chat sessions have no TTL; a sync cookie write must drop
    // this account's cached session ids (only this account's).
    {
      let mut map = side_chat_cache().lock().unwrap();
      map.insert("acct-a::title".to_string(), "sid-a".to_string());
      map.insert("acct-b::title".to_string(), "sid-b".to_string());
    }
    invalidate_account_caches("acct-a");
    let map = side_chat_cache().lock().unwrap();
    assert!(!map.contains_key("acct-a::title"));
    assert_eq!(map.get("acct-b::title").map(String::as_str), Some("sid-b"));
  }

  #[test]
  fn muse_403_is_blocked_not_expired() {
    assert_eq!(classify_muse_auth_http(403, None), MuseAuthClass::Blocked);
    assert_eq!(classify_muse_auth_http(401, None), MuseAuthClass::NeedsAuth);
    assert_eq!(classify_muse_auth_http(200, Some(true)), MuseAuthClass::Ok);
    assert_eq!(classify_muse_auth_http(200, Some(false)), MuseAuthClass::NeedsAuth);
    assert_eq!(classify_muse_auth_http(200, None), MuseAuthClass::Blocked);
  }

  #[test]
  fn muse_header_sanitize_newest_wins_keeps_unknown_and_equals() {
    let h = sanitize_muse_cookie_header(
      "session_token=old; _ga=1; session_token=new=with=equals; empty=; badseg; theme=dark",
    );
    assert!(h.contains("session_token=new=with=equals"), "{h}");
    assert!(!h.contains("old"), "{h}");
    assert!(h.contains("_ga=1"), "{h}");
    assert!(h.contains("theme=dark"), "{h}");
    assert!(!h.contains("empty="), "{h}");
    assert!(has_muse_key_cookie(&h));
    assert!(!has_muse_key_cookie("_ga=1; theme=dark"));
  }

  #[test]
  fn muse_specs_filter_foreign_domains() {
    let spec = |name: &str, domain: &str, value: &str| crate::platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    };
    let out = normalize_muse_cookie_specs(vec![
      spec("session_token", ".facebook.com", "foreign"),
      spec("session_token", ".muse.ai", "old"),
      spec("session_token", "muse.ai", "new"),
      spec("c_user", ".facebook.com", "x"),
    ]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].value, "new");
    assert!(muse_specs_have_key_cookie(&out));
    // Scope-order enumeration: a stale subdomain copy listed last
    // must not beat the host-only muse.ai cookie (Gemini parity).
    let out = normalize_muse_cookie_specs(vec![
      spec("session_token", "muse.ai", "live"),
      spec("session_token", "app.muse.ai", "stale"),
    ]);
    assert_eq!(out[0].value, "live");
  }


  #[test]
  fn lease_payload_nested_and_status_kinds() {
    let v = serde_json::json!({"result": {"data": {
      "status": "Running", "gateway_url": "https://gw.example.com",
      "vm_name": "vm-1", "vm_id": "id-1"
    }}});
    let payload = lease_payload(&v);
    assert_eq!(lease_field(payload, &["gatewayUrl", "gateway_url"]), "https://gw.example.com");
    assert_eq!(lease_field(payload, &["vmName", "vm_name"]), "vm-1");
    assert_eq!(lease_status_kind("running"), "ready");
    assert_eq!(lease_status_kind("provisioning"), "pending");
    assert_eq!(lease_status_kind("banned"), "fatal");
    assert_eq!(lease_status_kind("whatever"), "unknown");
  }

  #[test]
  fn lease_error_message_surfaces_real_cause() {
    let mut diag = LeaseDiag {
      http_code: Some(429),
      vm_type: "standard".into(),
      round: 2,
      rate_limited: true,
      ..Default::default()
    };
    assert!(lease_error_message(&diag).contains("限流（429）"));
    diag.rate_limited = false;
    diag.http_code = Some(200);
    diag.status = "provisioning".into();
    assert!(lease_error_message(&diag).contains("启动中（provisioning）"));
    diag.status = String::new();
    diag.http_code = Some(502);
    assert!(lease_error_message(&diag).contains("HTTP 502"));
    assert!(!lease_error_message(&diag).contains("WebView"));
  }

  #[test]
  fn pb_codec_roundtrip_and_noise_pattern_valid() {
    let encoded = PbWriter::new()
      .uint(1, 42)
      .string(2, "/chat/stream")
      .bool(5, true)
      .finish();
    let decoded = pb_decode(&encoded).unwrap();
    assert_eq!(pb_get(&decoded, 1).unwrap().int, Some(42));
    assert_eq!(pb_get(&decoded, 2).unwrap().bytes, Some(b"/chat/stream".as_slice()));
    assert_eq!(pb_get(&decoded, 5).unwrap().int, Some(1));
    assert!(snow::Builder::new(NOISE_PATTERN.parse().unwrap()).generate_keypair().is_ok());

    assert_eq!(
      resolve_noise_ws_url("https://us-east.metaaivm.com").as_str(),
      "wss://us-east.metaaivm.com/v1/noise"
    );
    assert_eq!(
      resolve_noise_ws_url("gw2.metaaivm.com:8443").as_str(),
      "wss://gw2.metaaivm.com:8443/v1/noise"
    );
    assert_eq!(resolve_noise_ws_url("vm-123.internal").as_str(), DEFAULT_MUSE_NOISE_WS);
    assert_eq!(resolve_noise_ws_url("10.0.0.5:8080").as_str(), DEFAULT_MUSE_NOISE_WS);
    assert_eq!(resolve_noise_ws_url("").as_str(), DEFAULT_MUSE_NOISE_WS);
    // Trailing root dot / case normalise to a resolvable host.
    assert_eq!(
      resolve_noise_ws_url("https://US-East.MetaAiVM.com./").as_str(),
      "wss://us-east.metaaivm.com/v1/noise"
    );
    // Underscore / empty labels cannot resolve on Android: fall back.
    assert_eq!(
      resolve_noise_ws_url("https://vm_123.metaaivm.com").as_str(),
      DEFAULT_MUSE_NOISE_WS
    );
    assert!(is_dns_lookup_error(
      "直连目标主机失败: failed to lookup address information: No address associated with hostname"
    ));
    assert!(!is_dns_lookup_error("直连目标主机失败: Connection refused"));
  }

  #[test]
  fn parse_muse_subscription_rsc_extracts_usage_and_topup() {
    let rsc = "0:[\"$\",\"$L1\",null,{}]\n1:{\"subscription\":{\"subscriptionType\":\"PAID\",\"tier\":{\"name\":\"Plus\"},\"usage\":{\"state\":\"ACTIVE\",\"percentUsed\":42.4,\"quotaStatus\":\"NORMAL\"},\"topupBalance\":30,\"topupTotal\":100}}\n";
    let (qt, rem, detail) = parse_muse_subscription_response(rsc).expect("should parse rsc");
    assert_eq!(qt.as_deref(), Some("已使用 42%"));
    assert_eq!(rem, Some(58));
    assert_eq!(detail.plan_label, "Plus");
    assert_eq!(detail.plan_used_percent, Some(42));
    assert_eq!(detail.extra_label.as_deref(), Some("额外的使用额度"));
    assert_eq!(detail.extra_value.as_deref(), Some("已使用 70%"));
    assert_eq!(detail.extra_used_percent, Some(70));
    assert_eq!(
      extract_muse_sub_action_id_from_script("createServerReference)(\"40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63\",\"x\",\"fetchSubscriptionAction\")").as_deref(),
      Some("40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63")
    );
  }

  #[test]
  fn detect_mime_and_collect_multi_bubble_transcript_media() {
    assert_eq!(
      detect_mime_from_magic(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
      Some("image/png")
    );
    assert_eq!(detect_mime_from_magic(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
    assert_eq!(detect_mime_from_magic(b"%PDF-1.7"), Some("application/pdf"));

    let transcript = serde_json::json!({
      "messages": [
        { "role": "user", "content": [{ "type": "text", "text": "画一张南极图" }] },
        { "role": "assistant", "content": [{ "type": "text", "text": "生成好了，南极的冰原风光。" }] },
        {
          "role": "assistant",
          "content": [
            { "type": "image", "data_base64": "aGVsbG8=", "mime_type": "image/png", "filename": "antarctica.png" }
          ]
        },
        {
          "role": "tool",
          "content": [
            { "type": "image_url", "image_url": { "url": "/fs/raw/workspace/out.jpg" } }
          ]
        },
        { "role": "assistant", "content": [{ "type": "text", "text": "想要换个风格的话跟我说一声。" }] }
      ]
    });
    let msgs = transcript.get("messages").and_then(|v| v.as_array()).unwrap();
    let start_idx = msgs
      .iter()
      .rposition(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
      .map(|idx| idx + 1)
      .unwrap_or(0);
    let mut cands = Vec::new();
    for m in &msgs[start_idx..] {
      cands.extend(collect_muse_media_candidates(m));
    }
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0].kind, "image");
    assert!(matches!(cands[0].source, MuseMediaSource::DataUrl(ref u) if u == "data:image/png;base64,aGVsbG8="));
    assert_eq!(cands[1].kind, "image");
    assert!(matches!(cands[1].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/out.jpg"));
  }

  #[test]
  fn normalize_daemon_path_and_extract_resources_and_tool_call_metadata() {
    assert_eq!(
      normalize_muse_daemon_rel_path("sandbox://workspace/antarctica.png?v=1").as_deref(),
      Some("workspace/antarctica.png")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("https://vm.metaaivm.com/media/raw/workspace/a/b.jpg?w=800").as_deref(),
      Some("workspace/a/b.jpg")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("/home/hatch/workspace/img.webp").as_deref(),
      Some("workspace/img.webp")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("/fs/raw/workspace/pic.png").as_deref(),
      Some("workspace/pic.png")
    );

    let top_ev = serde_json::json!({
      "event": "delta.message_done",
      "resources": [
        { "kind": "image", "uri": "sandbox://workspace/top_res.png", "mime_type": "image/png" }
      ],
      "display_text": "完成：![南极](sandbox://workspace/display_img.png)"
    });
    let mut top_cands = collect_muse_media_candidates(top_ev.get("resources").unwrap());
    top_cands.extend(collect_markdown_relative_daemon_images(
      top_ev.get("display_text").unwrap().as_str().unwrap(),
    ));
    assert_eq!(top_cands.len(), 2);
    assert!(matches!(top_cands[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/top_res.png"));
    assert!(matches!(top_cands[1].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/display_img.png"));

    let transcript_str = serde_json::json!({
      "messages": [
        {
          "role": "assistant",
          "content": [
            {
              "type": "tool_call",
              "result": {
                "metadata": {
                  "file_type": "image",
                  "file_paths": ["/home/hatch/workspace/file_path_img.png"],
                  "output": "{\"media_paths\":[\"workspace/out_media.jpg\"],\"media_type\":\"image\"}"
                }
              },
              "resources": [
                { "kind": "image", "uri": "sandbox://workspace/tool_res.png", "mime_type": "image/png" }
              ]
            },
            {
              "type": "text",
              "text": "图片如下：![preview](sandbox://workspace/md_sandbox.png)"
            }
          ]
        }
      ]
    })
    .to_string();
    let parsed_t = parse_muse_transcript(Some(&Value::String(transcript_str))).unwrap();
    let t_cands = collect_muse_media_candidates(&parsed_t);
    let paths: Vec<&str> = t_cands
      .iter()
      .filter_map(|c| match &c.source {
        MuseMediaSource::DaemonPath(p) => Some(p.as_str()),
        _ => None,
      })
      .collect();
    assert!(paths.contains(&"workspace/file_path_img.png"));
    assert!(paths.contains(&"workspace/out_media.jpg"));
    assert!(paths.contains(&"workspace/tool_res.png"));
    assert!(paths.contains(&"workspace/md_sandbox.png"));
    assert_eq!(
      strip_muse_sandbox_markdown_placeholders("生成好了\n\n![img](sandbox://workspace/a.png)\n\n\n想要换个风格吗"),
      "生成好了\n\n想要换个风格吗"
    );
  }

  #[test]
  fn extract_variants_bracket_tags_subagent_and_history_turn_scoping() {
    let media_grant_url = "https://vm.metaaivm.com/media/raw/workspace/rain.png?media_grant=abc.def";
    let res_obj = serde_json::json!({
      "event": "delta.presentation",
      "payload": {
        "data": {
          "resources": [{
            "kind": "image",
            "uri": "sandbox://workspace/rain.png",
            "mime_type": "image/png",
            "metadata": serde_json::json!({
              "media": {
                "resource_id": "res_1",
                "version": "1",
                "path": "workspace/rain.png",
                "kind": "image",
                "mime_type": "image/png",
                "variants": {
                  "original": media_grant_url
                }
              }
            }).to_string()
          }]
        }
      }
    });
    let cands = collect_muse_media_candidates(&res_obj);
    assert_eq!(cands.len(), 1);
    assert!(matches!(cands[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/rain.png"));
    assert_eq!(cands[0].fallback_http_url.as_deref(), Some(media_grant_url));

    let variants_only = serde_json::json!({
      "media": {
        "variants": { "thumbnail": "https://cdn.example.com/thumb.webp?media_grant=xyz" }
      }
    });
    let vc = collect_muse_media_candidates(&variants_only);
    assert_eq!(vc.len(), 1);
    assert!(matches!(vc[0].source, MuseMediaSource::HttpUrl(ref u) if u == "https://cdn.example.com/thumb.webp?media_grant=xyz"));

    let tagged = "生成好了 [image:image/png workspace/gen/a.png] [0123456789abcdef01.jpg] [file:application/pdf workspace/doc.pdf] [普通括号]";
    let bc = collect_muse_bracket_media_tags(tagged);
    assert_eq!(bc.len(), 3);
    assert!(matches!(bc[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/gen/a.png"));
    assert!(matches!(bc[1].source, MuseMediaSource::DaemonPath(ref p) if p == "0123456789abcdef01.jpg"));
    assert_eq!(bc[2].kind, "document");
    assert_eq!(strip_muse_sandbox_markdown_placeholders(tagged), "生成好了    [普通括号]".trim());

    let nested_sub = serde_json::json!({
      "event": "delta.message_done",
      "payload": {
        "transcript": {
          "messages": [{
            "role": "assistant",
            "content": [{
              "type": "sub_agent",
              "content": [{
                "type": "tool_call",
                "result": {
                  "metadata": {
                    "output": serde_json::json!({
                      "stdout": serde_json::json!({
                        "media_paths": ["workspace/sub/final.png"]
                      }).to_string()
                    }).to_string()
                  }
                }
              }]
            }]
          }]
        }
      }
    });
    let sc = collect_muse_media_candidates(&nested_sub);
    assert_eq!(sc.len(), 1);
    assert!(matches!(sc[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/sub/final.png"));

    let hist = serde_json::json!({
      "chat_events": [
        { "event": "message.user", "payload": { "node_id": "old-node", "content": "旧图" } },
        { "event": "message.assistant", "payload": { "resources": [{ "kind": "image", "uri": "sandbox://workspace/old_turn.png" }] } },
        { "event": "message.user", "payload": { "node_id": "cur-node", "content": "热带雨林" } },
        { "event": "message.assistant", "payload": { "message_id": "m-cur", "resources": [{ "kind": "image", "uri": "sandbox://workspace/cur_turn.png" }] } }
      ]
    });
    let mut seen_ids = HashSet::new();
    seen_ids.insert("m-cur".to_string());
    let hc = extract_current_turn_history_media_candidates(&hist, "cur-node", &seen_ids);
    assert_eq!(hc.len(), 1);
    assert!(matches!(hc[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/cur_turn.png"));
  }

  #[test]
  fn waiting_for_subagents_and_multi_bubble_accumulation() {
    assert!(is_muse_active_activity("waiting_for_subagents"));
    assert!(is_muse_active_activity("working"));
    assert!(!is_muse_active_activity("idle"));
    assert!(!is_muse_active_activity("completed"));

    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "background_job_id": "job-123"
    })));
    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "is_background": true
    })));
    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-1", "resolved": false }]
    })));
    assert!(!muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-1", "resolved": true }]
    })));

    let sub_ev = serde_json::json!({ "event": "delta.text_append", "stream_lane": "subagent" });
    let sub_payload = serde_json::json!({ "text": "internal thought" });
    assert!(is_muse_subagent_event(&sub_ev, &sub_payload));

    let mut state = MuseStreamState {
      reply_text: String::new(),
      media: Vec::new(),
      seen_media_keys: HashSet::new(),
      captured_candidates: Vec::new(),
      studio_no_thumb: false,
      expected_media_kind: None,
      sent_node_id: "n1".to_string(),
      session_id: None,
      execution_id: None,
      seen_message_ids: HashSet::new(),
      root_agent_id: Some("root-agent".to_string()),
      active_subagent_count: 1,
      appended_msg_ids: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: false,
      saw_message_done: true,
      last_activity_code: "waiting_for_subagents".to_string(),
      chat_stream_ended: false,
      last_meaningful_event_at: Instant::now(),
      settle_deadline: None,
      root_completed_bubbles: 0,
      last_status_sig: None,
      had_progress_event: false,
      malformed_event_lines: 0,
      turn_started_unix_ms: None,
    };

    assert!(append_muse_bubble_text(&mut state, Some("m1"), "做好了发给你。", &None));
    assert!(muse_turn_still_working(&serde_json::json!({}), &state));
    // Re-sending same bubble id must not duplicate
    assert!(!append_muse_bubble_text(&mut state, Some("m1"), "做好了发给你。", &None));

    // Root agent idle status omitting count resets active_subagent_count back to 0
    assert!(muse_turn_still_working(&serde_json::json!({}), &state));
    let next_code = apply_root_agent_status_update(
      &mut state,
      &serde_json::json!({ "activity_code": "idle" }),
    );
    assert_eq!(next_code, "idle");
    assert_eq!(state.active_subagent_count, 0);
    assert!(append_muse_bubble_text(&mut state, Some("m2"), "做好了，简单单页 PDF。", &None));
    assert!(!muse_turn_still_working(&serde_json::json!({}), &state));
    assert_eq!(state.reply_text, "做好了发给你。\n\n做好了，简单单页 PDF。");

    // Non-waiting activity_code (e.g. "responding") with active_subagent_count == 0 must not hang turn
    state.last_activity_code = "responding".to_string();
    assert!(!muse_turn_still_working(&serde_json::json!({}), &state));

    // Placeholders without explicit resolved:false / active status must not block settle
    assert!(!muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-pdf", "kind": "file" }]
    })));
    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-pdf", "status": "generating" }]
    })));

    // Completed tool_call in transcript must NOT block completion
    let finished_tool = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{
            "type": "tool_call",
            "status": "completed",
            "result": { "ok": true }
          }]
        }]
      }
    });
    assert!(!muse_message_done_has_pending_work(&finished_tool));

    // Pending/running tool_call without result MUST keep waiting
    let running_tool = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{
            "type": "tool_call",
            "status": "running"
          }]
        }]
      }
    });
    assert!(muse_message_done_has_pending_work(&running_tool));
  }

  #[test]
  fn stale_subagent_state_resets_on_new_root_bubble_and_terminal_tool_keeps_settle() {
    let mut state = MuseStreamState {
      reply_text: "正在做，好了发给你。".to_string(),
      media: Vec::new(),
      seen_media_keys: HashSet::new(),
      captured_candidates: Vec::new(),
      studio_no_thumb: false,
      expected_media_kind: None,
      sent_node_id: "n2".to_string(),
      session_id: None,
      execution_id: None,
      seen_message_ids: HashSet::new(),
      root_agent_id: Some("root".to_string()),
      active_subagent_count: 1,
      appended_msg_ids: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: true,
      saw_message_done: true,
      last_activity_code: "waiting_for_subagents".to_string(),
      chat_stream_ended: false,
      last_meaningful_event_at: Instant::now(),
      settle_deadline: None,
      root_completed_bubbles: 1,
      last_status_sig: Some((Some("root".to_string()), "waiting_for_subagents".to_string(), 1)),
      had_progress_event: false,
      malformed_event_lines: 0,
      turn_started_unix_ms: None,
    };

    // Simulate new root bubble start clearing stale subagent wait state
    if state.saw_message_done {
      state.active_subagent_count = 0;
      if is_muse_waiting_activity(&state.last_activity_code) {
        state.last_activity_code = "responding".to_string();
      }
    }
    assert_eq!(state.active_subagent_count, 0);
    assert_eq!(state.last_activity_code, "responding");
    assert!(!muse_turn_still_working(&serde_json::json!({}), &state));

    // Terminal vs non-terminal tool event classification
    assert!(is_muse_terminal_tool_event("tool.completed"));
    assert!(is_muse_terminal_tool_event("tool.result"));
    assert!(!is_muse_terminal_tool_event("tool.start"));
    assert!(!is_muse_terminal_tool_event("tool.call"));

    // Duplicate identical agent.status must NOT trigger status_sig_changed
    let same_sig = (Some("root".to_string()), "waiting_for_subagents".to_string(), 1);
    assert_eq!(state.last_status_sig.as_ref(), Some(&same_sig));
  }

  #[test]
  fn extract_current_turn_history_reply_text_matches_sent_node_only() {
    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "node-old", "display_text": "上一轮问题" },
          { "role": "assistant", "message_id": "msg-old", "display_text": "上一轮旧回复" },
          { "role": "user", "node_id": "node-cur", "display_text": "这一轮问题" },
          { "role": "assistant", "message_id": "msg-cur-1", "payload": { "display_text": "第一段回复" } },
          {
            "role": "assistant",
            "message_id": "msg-cur-2",
            "content": [
              { "type": "thinking", "text": "内部思考忽略" },
              { "type": "text", "text": "第二段结论" }
            ]
          }
        ]
      }
    });

    assert_eq!(
      extract_current_turn_history_reply_text(&hist, "node-cur"),
      "第一段回复\n\n第二段结论"
    );
    assert_eq!(extract_current_turn_history_reply_text(&hist, "node-missing"), "");
    assert_eq!(extract_current_turn_history_reply_text(&hist, ""), "");
  }

  #[test]
  fn muse_user_matches_checks_all_identifier_fields() {
    let entry_msg_id = serde_json::json!({
      "node_id": "other-node",
      "message_id": "target-123"
    });
    assert!(muse_user_matches(&entry_msg_id, "target-123"));
    assert!(!muse_user_matches(&entry_msg_id, "missing"));

    let entry_id = serde_json::json!({
      "origin_id": "x",
      "payload": { "id": "id-456" }
    });
    assert!(muse_user_matches(&entry_id, "id-456"));
  }

  #[test]
  fn build_muse_approval_request_ignores_deny_always_scope() {
    let item = serde_json::json!({
      "approval_id": "ap-scope-1",
      "session_id": "side-sess-99",
      "decision_options": [
        { "kind": "deny_always", "label": { "scope": "wrong_deny_scope" } },
        { "kind": "allow_always", "label": { "scope": "entity" } }
      ]
    });
    let req = build_muse_approval_request(&item, "ap-scope-1".to_string());
    assert_eq!(req.allow_always_scope.as_deref(), Some("entity"));
    assert_eq!(req.conversation_id.as_deref(), Some("side-sess-99"));
  }

  #[test]
  fn studio_history_extraction_and_isolated_session_payload_work() {
    let start_body: Value = serde_json::from_str(&format_isolated_session_start_body()).unwrap();
    assert_eq!(start_body["params"]["origin"], "fresh");
    assert_eq!(start_body["params"]["lifecycle"], "persistent");

    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "req-1", "display_text": "画一只猫" },
          {
            "role": "assistant",
            "message_id": "a-1",
            "display_text": "已生成图片 ![cat](/fs/raw/workspace/cat.png)",
            "images": [{ "path": "/workspace/cat.png", "url": "https://cdn.example.com/cat.png" }]
          }
        ]
      }
    });
    let (txt, cands) = collect_studio_history_candidates_and_text(&hist, "req-1");
    assert!(txt.contains("已生成图片"));
    assert!(!cands.is_empty());
  }

  #[test]
  fn muse_history_turn_lookup_is_strict_by_node_id() {
    // Another turn's reply must never be picked up for a missing node.
    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "node-other", "display_text": "别的问题" },
          { "role": "assistant", "message_id": "a-other", "display_text": "别的回复" }
        ]
      }
    });
    assert!(matches!(
      lookup_muse_history_turn(&hist, "node-missing"),
      MuseHistoryTurnLookup::NotReady { has_user_entry: false }
    ));

    // User entry landed but no assistant reply yet: still generating.
    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "node-cur", "display_text": "问题" }
        ]
      }
    });
    assert!(matches!(
      lookup_muse_history_turn(&hist, "node-cur"),
      MuseHistoryTurnLookup::NotReady { has_user_entry: true }
    ));

    // Role-shaped reply with no explicit finish signal: exact text
    // for this node only, but completion is unproven until the
    // settle re-pulls confirm the signature is stable — a single
    // snapshot must never claim Finished (mid-generation text would
    // be backfilled as Done and clear the receipt).
    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "node-cur", "display_text": "问题" },
          { "role": "assistant", "message_id": "a-cur", "display_text": "本轮回复" },
          { "role": "user", "node_id": "node-next", "display_text": "下一问" },
          { "role": "assistant", "message_id": "a-next", "display_text": "下一轮回复" }
        ]
      }
    });
    match lookup_muse_history_turn(&hist, "node-cur") {
      MuseHistoryTurnLookup::NeedsSettle { text, .. } => assert_eq!(text, "本轮回复"),
      _ => panic!("expected needs-settle turn"),
    }
  }

  #[test]
  fn muse_history_finish_signal_matrix() {
    let hist = |events: serde_json::Value| {
      serde_json::json!({ "data": { "chat_events": events } })
    };
    let user = serde_json::json!({ "role": "user", "node_id": "n1", "display_text": "问题" });

    // Explicit message_done after the reply: Finished, no settle.
    let h = hist(serde_json::json!([
      user.clone(),
      { "event": "message.assistant", "payload": { "message_id": "a1", "display_text": "回复" } }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Finished { .. }
    ));

    // First bubble done, follow-up bubble started: Generating wins
    // (last signal), partial text must not complete.
    let h = hist(serde_json::json!([
      user.clone(),
      { "event": "message.assistant", "payload": { "message_id": "a1", "display_text": "第一段" } },
      { "event": "delta.message_start", "payload": {} },
      { "role": "assistant", "message_id": "a2", "display_text": "第二段生成中" }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Generating
    ));

    // Active agent status after the reply: Generating.
    let h = hist(serde_json::json!([
      user.clone(),
      { "role": "assistant", "message_id": "a1", "display_text": "部分回复" },
      { "event": "agent.status", "payload": { "activity_code": "responding", "count": 0 } }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Generating
    ));

    // Idle agent status after payload: Finished.
    let h = hist(serde_json::json!([
      user.clone(),
      { "role": "assistant", "message_id": "a1", "display_text": "完整回复" },
      { "event": "agent.status", "payload": { "activity_code": "idle", "count": 0 } }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Finished { .. }
    ));

    // message_done with pending work (tool_use stop): Generating.
    let h = hist(serde_json::json!([
      user.clone(),
      { "role": "assistant", "message_id": "a1", "display_text": "调用工具中" },
      { "event": "delta.message_done", "payload": { "stop_reason": "tool_use" } }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Generating
    ));

    // Explicit streaming status on the assistant entry: Generating;
    // explicit completed status: Finished.
    let h = hist(serde_json::json!([
      user.clone(),
      { "role": "assistant", "message_id": "a1", "display_text": "部分", "status": "streaming" }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Generating
    ));
    let h = hist(serde_json::json!([
      user,
      { "role": "assistant", "message_id": "a1", "display_text": "完整", "status": "completed" }
    ]));
    assert!(matches!(
      lookup_muse_history_turn(&h, "n1"),
      MuseHistoryTurnLookup::Finished { .. }
    ));
  }

  #[test]
  fn muse_sync_settle_requires_unchanged_signature() {
    let first = serde_json::json!({
      "data": { "chat_events": [
        { "role": "user", "node_id": "n1", "display_text": "问题" },
        { "role": "assistant", "message_id": "a1", "display_text": "回复" }
      ] }
    });
    let signature = match lookup_muse_history_turn(&first, "n1") {
      MuseHistoryTurnLookup::NeedsSettle { signature, .. } => signature,
      _ => panic!("expected needs-settle"),
    };
    // Unchanged re-pull settles with the same text.
    match muse_settle_step(&signature, lookup_muse_history_turn(&first, "n1")) {
      MuseSettleStep::Settled { text, .. } => assert_eq!(text, "回复"),
      MuseSettleStep::StillGenerating => panic!("unchanged signature must settle"),
    }
    // Text grew between pulls: still generating.
    let grown = serde_json::json!({
      "data": { "chat_events": [
        { "role": "user", "node_id": "n1", "display_text": "问题" },
        { "role": "assistant", "message_id": "a1", "display_text": "回复变长了" }
      ] }
    });
    assert!(matches!(
      muse_settle_step(&signature, lookup_muse_history_turn(&grown, "n1")),
      MuseSettleStep::StillGenerating
    ));
    // New segment appeared: still generating.
    let segmented = serde_json::json!({
      "data": { "chat_events": [
        { "role": "user", "node_id": "n1", "display_text": "问题" },
        { "role": "assistant", "message_id": "a1", "display_text": "回复" },
        { "role": "assistant", "message_id": "a2", "display_text": "第二段" }
      ] }
    });
    assert!(matches!(
      muse_settle_step(&signature, lookup_muse_history_turn(&segmented, "n1")),
      MuseSettleStep::StillGenerating
    ));
    // Explicit finish signal on the re-pull settles immediately.
    let finished = serde_json::json!({
      "data": { "chat_events": [
        { "role": "user", "node_id": "n1", "display_text": "问题" },
        { "event": "message.assistant", "payload": { "message_id": "a1", "display_text": "回复" } }
      ] }
    });
    assert!(matches!(
      muse_settle_step(&signature, lookup_muse_history_turn(&finished, "n1")),
      MuseSettleStep::Settled { .. }
    ));
    // Generating signal on the re-pull never settles.
    let generating = serde_json::json!({
      "data": { "chat_events": [
        { "role": "user", "node_id": "n1", "display_text": "问题" },
        { "role": "assistant", "message_id": "a1", "display_text": "回复" },
        { "event": "delta.message_start", "payload": {} }
      ] }
    });
    assert!(matches!(
      muse_settle_step(&signature, lookup_muse_history_turn(&generating, "n1")),
      MuseSettleStep::StillGenerating
    ));
  }

  #[test]
  fn muse_sync_transient_vs_terminal_classification() {
    // Terminal: auth expiry, gone session, conclusive 4xx.
    for st in [401, 404, 410, 400, 422] {
      assert!(muse_sync_http_is_terminal(st), "HTTP {st} must be terminal");
    }
    // Transient: block/rate-limit/timeout/conflict/5xx stay
    // NotReady so the auto-retry chain is not broken.
    for st in [403, 408, 409, 425, 429, 500, 502, 503] {
      assert!(!muse_sync_http_is_terminal(st), "HTTP {st} must be transient");
    }
    assert!(muse_sync_detail_is_terminal("session not found"));
    assert!(muse_sync_detail_is_terminal("Unauthorized"));
    assert!(muse_sync_detail_is_terminal("登录已过期"));
    assert!(!muse_sync_detail_is_terminal("daemon busy, try again"));
    assert!(!muse_sync_detail_is_terminal("upstream timeout"));
  }

  #[test]
  fn muse_stream_exit_complete_matrix() {
    // Normal complete path: done + idle/no activity.
    assert!(muse_stream_exit_is_complete(true, 0, "", None, false));
    assert!(muse_stream_exit_is_complete(true, 0, "idle", None, false));
    // Timeout with no done signal: partial.
    assert!(!muse_stream_exit_is_complete(false, 0, "", None, false));
    assert!(!muse_stream_exit_is_complete(false, 0, "idle", None, false));
    // First bubble done but follow-up/subagent still working: partial.
    assert!(!muse_stream_exit_is_complete(true, 1, "idle", None, false));
    assert!(!muse_stream_exit_is_complete(true, 0, "responding", None, false));
    assert!(!muse_stream_exit_is_complete(
      true,
      0,
      "waiting_for_subagents",
      None,
      false
    ));
    assert!(!muse_stream_exit_is_complete(
      true,
      0,
      "waiting_approval",
      None,
      false
    ));
    // Studio: expected media arrived completes; missing media does not.
    assert!(muse_stream_exit_is_complete(false, 0, "responding", Some("image"), true));
    assert!(!muse_stream_exit_is_complete(false, 0, "", Some("image"), false));
  }

  #[test]
  fn filters_user_uploaded_png_and_extracts_muse_video_outputs() {
    let mut uploaded = HashSet::new();
    uploaded.insert("workspace/user/files/ref_0_abcd12.png".to_string());

    let msg_payload = serde_json::json!({
      "messages": [
        {
          "role": "user",
          "content": [
            { "type": "file_ref", "path": "workspace/user/files/ref_0_abcd12.png", "filename": "ref.png" },
            { "type": "text", "text": "生成视频" }
          ]
        },
        {
          "role": "assistant",
          "content": [
            { "type": "text", "text": "视频已生成 [video:video/mp4 workspace/output/shot1.mp4] 并保存到 `workspace/output/shot1.mp4`" },
            { "type": "video", "video_path": "workspace/output/shot2.mp4" },
            { "type": "video", "video_url": "https://cdn.example.com/shot3.mp4" }
          ]
        }
      ]
    });

    let cands = filter_out_muse_uploaded_candidates(
      collect_muse_media_candidates(&msg_payload),
      &uploaded,
    );
    assert!(cands.iter().all(|c| match &c.source {
      MuseMediaSource::DaemonPath(p) => !p.contains("workspace/user/files/"),
      _ => true,
    }));
    assert!(cands.iter().any(|c| c.kind == "video" && matches!(&c.source, MuseMediaSource::DaemonPath(p) if p == "workspace/output/shot1.mp4")));
    assert!(cands.iter().any(|c| c.kind == "video" && matches!(&c.source, MuseMediaSource::DaemonPath(p) if p == "workspace/output/shot2.mp4")));
    assert!(cands.iter().any(|c| c.kind == "video" && matches!(&c.source, MuseMediaSource::HttpUrl(u) if u == "https://cdn.example.com/shot3.mp4")));

    let plain = collect_plain_daemon_media_paths(
      "排除上传文件 `workspace/user/files/input_0_123456.png`，导出视频 `workspace/renders/final.mp4`"
    );
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].kind, "video");
    assert!(matches!(
      plain[0].source,
      MuseMediaSource::DaemonPath(ref p) if p == "workspace/renders/final.mp4"
    ));
  }

  #[test]
  fn studio_history_captures_followup_async_video_across_execution_id() {
    let hist = serde_json::json!({
      "data": {
        "messages": [
          {
            "role": "user",
            "node_id": "req-node-1",
            "message_id": "u1",
            "metadata": { "root_message_execution_id": "exec-1" },
            "content": "生成一段5秒高清视频"
          },
          {
            "role": "assistant",
            "message_id": "a1",
            "metadata": { "root_message_execution_id": "exec-1" },
            "content": "好，这次重新生成一版，生成好我直接把新的视频附件发到这里。"
          },
          {
            "role": "assistant",
            "message_id": "a2",
            "metadata": { "root_message_execution_id": "exec-async-2" },
            "origin": "background-job",
            "attachments": [
              { "type": "video", "video_path": "workspace/output/rain_train.mp4" }
            ],
            "content": "视频已经生成完成。"
          }
        ]
      }
    });

    assert!(muse_text_promises_async_media(
      "好，这次重新生成一版，生成好我直接把新的视频附件发到这里。"
    ));
    let (text, cands) = collect_studio_history_candidates_and_text(&hist, "req-node-1");
    assert!(text.contains("视频已经生成完成"));
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].kind, "video");
    assert!(matches!(
      &cands[0].source,
      MuseMediaSource::DaemonPath(p) if p == "workspace/output/rain_train.mp4"
    ));
  }

  #[test]
  fn studio_history_handles_desc_seq_and_missing_node_id_fallback() {
    let desc_hist = serde_json::json!({
      "data": {
        "chat_events": [
          {
            "seq": 30,
            "event": "message.assistant",
            "payload": {
              "attachments": [{ "type": "video", "video_path": "workspace/output/final_clip.mp4" }],
              "content": "新视频已生成。"
            }
          },
          {
            "seq": 20,
            "event": "message.user",
            "payload": {
              "client_node_id": "req-desc-1",
              "content": "生成新视频"
            }
          },
          {
            "seq": 10,
            "event": "message.assistant",
            "payload": {
              "content": "旧轮次回复"
            }
          }
        ]
      }
    });
    let (text, cands) = collect_studio_history_candidates_and_text(&desc_hist, "req-desc-1");
    assert_eq!(text, "新视频已生成。");
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].kind, "video");
    assert!(matches!(
      &cands[0].source,
      MuseMediaSource::DaemonPath(p) if p == "workspace/output/final_clip.mp4"
    ));

    let no_node_hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "seq": 1, "role": "user", "node_id": "earlier", "content": "旧请求" },
          { "seq": 2, "role": "assistant", "content": "旧回复" },
          { "seq": 3, "role": "user", "content": "当前无 node_id 回显的请求" },
          {
            "seq": 4,
            "role": "assistant",
            "attachments": [{ "type": "video", "video_path": "workspace/output/latest_clip.mp4" }],
            "content": "最新版本已送达。"
          }
        ]
      }
    });
    assert!(muse_history_turn_window(&no_node_hist, "unmatched-req-id").is_none());
    let (latest_text, latest_cands) = collect_studio_latest_turn_candidates_and_text(&no_node_hist);
    assert_eq!(latest_text, "最新版本已送达。");
    assert_eq!(latest_cands.len(), 1);
    assert_eq!(latest_cands[0].kind, "video");
  }
  #[test]
  fn muse_session_invalid_message_classification() {
    // chat.stream HTTP errors are the definitive dead-session signal.
    assert!(is_muse_session_invalid_message(
      "Muse chat.stream 返回 HTTP 404: session not found"
    ));
    assert!(is_muse_session_invalid_message(
      "Muse chat.stream 返回 HTTP 410"
    ));
    assert!(is_muse_session_invalid_message("invalid session id"));
    assert!(is_muse_session_invalid_message("Session expired"));
    // Failures that must NOT trigger rebind-and-resend (duplicate risk
    // or unrelated): auth, transport, generation timeout, fs errors.
    assert!(!is_muse_session_invalid_message(
      "Muse chat.stream 返回 HTTP 401: unauthorized"
    ));
    assert!(!is_muse_session_invalid_message(
      "Muse chat.stream 返回 HTTP 500: internal error"
    ));
    assert!(!is_muse_session_invalid_message(
      "Muse 原生协议暂未收到完整回复（可能服务端处理超时或长连接中断），请点击「同步回复」或稍后重试"
    ));
    assert!(!is_muse_session_invalid_message(
      "上传附件失败: file not found (404)"
    ));
    assert!(!is_muse_session_invalid_message("Muse Noise WS 连接超时"));
  }

  #[test]
  fn muse_direct_session_binding_roundtrip_and_invalid_marking() {
    let url = format_muse_session_thread_url("sess-direct-1");
    assert_eq!(url, "muse://session/sess-direct-1");
    assert_eq!(
      parse_muse_session_id_from_thread_url(&url).as_deref(),
      Some("sess-direct-1")
    );
    assert!(!muse_direct_session_known_invalid("sess-direct-1"));
    mark_muse_direct_session_invalid("sess-direct-1");
    assert!(muse_direct_session_known_invalid("sess-direct-1"));
    assert!(!muse_direct_session_known_invalid("sess-direct-2"));
    mark_muse_direct_session_invalid("  ");
    assert!(!muse_direct_session_known_invalid(""));
  }

  #[test]
  fn parse_muse_set_cookie_rotation_and_deletion() {
    let now = 1_700_000_000i64;
    let rotated = parse_muse_set_cookie(
      "session=abc; Domain=.muse.ai; Path=/; Max-Age=7776000; Secure; HttpOnly; SameSite=Lax",
      now,
    )
    .expect("rotation parses");
    assert_eq!(rotated.name, "session");
    assert_eq!(rotated.domain, ".muse.ai");
    assert_eq!(rotated.max_age_secs, Some(7_776_000));
    assert!(rotated.secure && rotated.http_only);
    // Deletion directives survive as max_age 0, not dropped/clamped.
    let deleted = parse_muse_set_cookie("session=; Domain=.muse.ai; Path=/; Max-Age=0", now)
      .expect("deletion parses");
    assert_eq!(deleted.max_age_secs, Some(0));
    let expired = parse_muse_set_cookie(
      "session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
      now,
    )
    .expect("past expires parses");
    assert_eq!(expired.max_age_secs, Some(0));
    assert_eq!(expired.domain, "muse.ai");
    // Foreign domains are rejected.
    assert!(parse_muse_set_cookie("x=1; Domain=.evil.com; Path=/", now).is_none());
    assert!(parse_muse_set_cookie("x=1; Domain=muse.ai.evil.com; Path=/", now).is_none());
  }

  #[test]
  fn push_sub_bytes_split_multibyte_and_concatenated_json() {
    let mut buf: Vec<u8> = Vec::new();
    let mut queued: VecDeque<String> = VecDeque::new();
    // Multi-byte chars split across chunks must not corrupt.
    let line = "{\"event\":\"delta.text_append\",\"payload\":{\"text\":\"你好世界\"}}\n";
    let bytes = line.as_bytes();
    let split = bytes.len() - 5; // inside the last multi-byte char / brace area
    push_sub_bytes_into(&mut buf, &mut queued, &bytes[..split]);
    assert!(queued.is_empty());
    push_sub_bytes_into(&mut buf, &mut queued, &bytes[split..]);
    assert_eq!(queued.len(), 1);
    let v: Value = serde_json::from_str(&queued[0]).unwrap();
    assert_eq!(v["payload"]["text"], "你好世界");

    // Concatenated JSON objects without newlines are both queued.
    queued.clear();
    push_sub_bytes_into(
      &mut buf,
      &mut queued,
      b"{\"event\":\"a\"}{\"event\":\"b\"}",
    );
    assert_eq!(queued.len(), 2);
    assert!(buf.is_empty());

    // A partial object stays buffered until completed.
    queued.clear();
    push_sub_bytes_into(&mut buf, &mut queued, b"{\"event\":\"c\",\"payl");
    assert!(queued.is_empty());
    push_sub_bytes_into(&mut buf, &mut queued, b"oad\":{}}");
    assert_eq!(queued.len(), 1);
    assert!(buf.is_empty());

    // Complete object followed by a partial one: only the first queues.
    queued.clear();
    push_sub_bytes_into(&mut buf, &mut queued, b"{\"event\":\"d\"}{\"eve");
    assert_eq!(queued.len(), 1);
    push_sub_bytes_into(&mut buf, &mut queued, b"nt\":\"e\"}\n");
    assert_eq!(queued.len(), 2);

    // Concatenated objects on a single newline-terminated line split.
    queued.clear();
    push_sub_bytes_into(&mut buf, &mut queued, b"{\"event\":\"f\"}{\"event\":\"g\"}\n");
    assert_eq!(queued.len(), 2);
  }

  #[test]
  fn terminal_error_event_classification_and_reason() {
    assert!(is_muse_terminal_error_event("delta.error"));
    assert!(is_muse_terminal_error_event("turn.failed"));
    assert!(is_muse_terminal_error_event("error"));
    assert!(!is_muse_terminal_error_event("tool.failed"));
    assert!(!is_muse_terminal_error_event("subagent.error"));
    assert!(!is_muse_terminal_error_event("delta.text_append"));
    let ev = serde_json::json!({"event": "turn.failed"});
    let payload = serde_json::json!({"error": {"message": "model overloaded"}});
    let reason = muse_error_event_reason(&ev, &payload, "turn.failed");
    assert!(reason.contains("model overloaded"));
    assert!(reason.contains("turn.failed"));
  }

  #[test]
  fn approval_turn_binding_rules() {
    let start = 1_700_000_000_000i64;
    // Conversation mismatch is rejected even if freshly created.
    assert_eq!(
      muse_approval_turn_binding(Some("other"), Some(start + 1000), Some("sess"), Some(start)),
      MuseApprovalBinding::Rejected
    );
    // Created before the turn is rejected even in the same conversation.
    assert_eq!(
      muse_approval_turn_binding(Some("sess"), Some(start - 60_000), Some("sess"), Some(start)),
      MuseApprovalBinding::Rejected
    );
    // Matching conversation binds; fresh creation binds.
    assert_eq!(
      muse_approval_turn_binding(Some("sess"), None, Some("sess"), Some(start)),
      MuseApprovalBinding::Bound
    );
    assert_eq!(
      muse_approval_turn_binding(None, Some(start + 1000), None, Some(start)),
      MuseApprovalBinding::Bound
    );
    // No verifiable signal either way: unbound, not rejected.
    assert_eq!(
      muse_approval_turn_binding(None, None, Some("sess"), Some(start)),
      MuseApprovalBinding::Unbound
    );
    assert_eq!(
      muse_approval_turn_binding(None, None, None, Some(start)),
      MuseApprovalBinding::Unbound
    );
  }

  #[test]
  fn approval_created_time_parsing() {
    assert_eq!(
      muse_approval_created_unix_ms(&serde_json::json!({"created_at": 1_700_000_000})),
      Some(1_700_000_000_000)
    );
    assert_eq!(
      muse_approval_created_unix_ms(&serde_json::json!({"createdAt": 1_700_000_000_123i64})),
      Some(1_700_000_000_123)
    );
    assert_eq!(
      muse_approval_created_unix_ms(&serde_json::json!({"created_at": "2023-11-14T22:13:20Z"})),
      Some(1_700_000_000_000)
    );
    assert_eq!(
      muse_approval_created_unix_ms(
        &serde_json::json!({"created_at": "2023-11-15T06:13:20.500+08:00"})
      ),
      Some(1_700_000_000_500)
    );
    assert_eq!(
      muse_approval_created_unix_ms(&serde_json::json!({"created_at": "not-a-time"})),
      None
    );
    assert_eq!(muse_approval_created_unix_ms(&serde_json::json!({})), None);
  }
}
