use crate::protocol_client::{
  build_protocol_http_client, extract_markdown_media, fetch_media_as_data_url, ProtocolOutcome,
  ProtocolReply, SubmissionCheckpoint,
};
use crate::storage::{CueReceipt, GroupMediaAttachment, QuotaDetail};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_tungstenite::tungstenite::{
  client::IntoClientRequest, http::HeaderValue, Message,
};
use uuid::Uuid;

const CUE_WEB_ORIGIN: &str = "https://cue.im";
const CUE_API_ORIGIN: &str = "https://api.manus.im";
const CUE_WS_URL: &str = "wss://api.manus.im/socket.io/";
const CUE_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CueIdentity {
  pub user_id: String,
  pub email: Option<String>,
  pub name: Option<String>,
  pub avatar: Option<String>,
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

fn gen_cue_id22() -> String {
  use rand::Rng;
  const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  let mut rng = rand::thread_rng();
  (0..22)
    .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
    .collect()
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn decode_cookie_value(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
        if let Ok(val) = u8::from_str_radix(hex, 16) {
          out.push(val);
          i += 3;
          continue;
        }
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

pub fn extract_cookie_value(cookie_header: &str, target_name: &str) -> Option<String> {
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    let Some((name, val)) = trimmed.split_once('=') else {
      continue;
    };
    if name.trim().eq_ignore_ascii_case(target_name) {
      let clean = val.trim().trim_matches('"');
      if !clean.is_empty() {
        return Some(decode_cookie_value(clean));
      }
    }
  }
  None
}

pub fn extract_cue_token(cookie_header: &str) -> Option<String> {
  extract_cookie_value(cookie_header, "cue_session_id")
    .or_else(|| extract_cookie_value(cookie_header, "session_id"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CueCallbackCredential {
  SessionToken(String),
  LoginCode(String),
}

pub fn extract_cue_callback_credential(
  callback_url: &str,
  expected_nonce: Option<&str>,
) -> Result<CueCallbackCredential, String> {
  let parsed = url::Url::parse(callback_url.trim())
    .map_err(|_| "Cue 回调地址格式无效".to_string())?;
  if !matches!(parsed.scheme(), "cue" | "cuedev") {
    return Err("Cue 回调协议不匹配".to_string());
  }
  if let Some(err) = parsed
    .query_pairs()
    .find(|(k, _)| k == "error")
    .map(|(_, v)| v.trim().to_string())
    .filter(|s| !s.is_empty())
  {
    return Err(format!("Cue 登录未完成: {err}"));
  }
  if let Some(expected) = expected_nonce.filter(|s| !s.is_empty()) {
    if let Some(actual) = parsed
      .query_pairs()
      .find(|(k, _)| k == "nonce")
      .map(|(_, v)| v.trim().to_string())
      .filter(|s| !s.is_empty())
    {
      if actual != expected {
        return Err("Cue 登录回调 nonce 校验失败".to_string());
      }
    }
  }
  for (k, v) in parsed.query_pairs() {
    let val = decode_cookie_value(v.trim());
    if val.is_empty() {
      continue;
    }
    match k.as_ref() {
      "token" | "cue_session_id" | "session_id" => {
        return Ok(CueCallbackCredential::SessionToken(val));
      }
      "login_code" => {
        return Ok(CueCallbackCredential::LoginCode(val));
      }
      _ => {}
    }
  }
  if let Some(frag) = parsed.fragment() {
    let frag_query = frag.split('#').next().unwrap_or(frag).trim_start_matches('?');
    for (k, v) in url::form_urlencoded::parse(frag_query.as_bytes()) {
      let val = decode_cookie_value(v.trim());
      if val.is_empty() {
        continue;
      }
      match k.as_ref() {
        "token" | "cue_session_id" | "session_id" => {
          return Ok(CueCallbackCredential::SessionToken(val));
        }
        "login_code" => {
          return Ok(CueCallbackCredential::LoginCode(val));
        }
        _ => {}
      }
    }
  }
  Err("Cue 登录回调缺少 token".to_string())
}

pub fn extract_cue_callback_token(callback_url: &str, expected_nonce: Option<&str>) -> Result<String, String> {
  match extract_cue_callback_credential(callback_url, expected_nonce)? {
    CueCallbackCredential::SessionToken(tok) | CueCallbackCredential::LoginCode(tok) => Ok(tok),
  }
}

#[cfg_attr(not(any(desktop, mobile)), allow(dead_code))]
pub async fn exchange_login_code_for_token(
  proxy_url: Option<&url::Url>,
  login_code: &str,
) -> Result<String, String> {
  let clean_code = login_code.trim();
  if clean_code.is_empty() {
    return Err("Cue 登录授权码为空".to_string());
  }
  let client = build_protocol_http_client(proxy_url, 20)?;
  let data = match cue_rpc_post(
    &client,
    "",
    None,
    "user.v1.UserAuthPublicService/ExchangeTokenByCode",
    serde_json::json!({ "token": clean_code }),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => {
      return Err(format!("Cue 授权码换取登录态失败: {m}"));
    }
    ProtocolOutcome::NeedsApproval { approval, .. } => {
      return Err(approval.summary);
    }
  };
  data
    .get("token")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| s.to_string())
    .ok_or_else(|| "Cue 授权码换取结果缺少 token".to_string())
}

pub fn extract_cue_credential_from_input(raw: &str) -> Option<CueCallbackCredential> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if trimmed.starts_with("cue://") || trimmed.starts_with("cuedev://") {
    return extract_cue_callback_credential(trimmed, None).ok();
  }
  if trimmed.starts_with("intent://") {
    let normalized = format!("https://{}", trimmed.trim_start_matches("intent://"));
    if let Ok(parsed) = url::Url::parse(&normalized) {
      if let Some(cred) = extract_credential_from_url(&parsed) {
        return Some(cred);
      }
    }
  }
  if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
    if let Ok(parsed) = url::Url::parse(trimmed) {
      if let Some(cred) = extract_credential_from_url(&parsed) {
        return Some(cred);
      }
    }
    return None;
  }
  if let Some(tok) = extract_cue_token(trimmed) {
    return Some(CueCallbackCredential::SessionToken(tok));
  }
  if !trimmed.starts_with('[')
    && !trimmed.starts_with('{')
    && !trimmed.contains('\n')
    && !trimmed.contains('\t')
    && !trimmed.contains(' ')
    && !trimmed.contains(';')
    && !trimmed.contains('=')
    && trimmed.len() >= 16
  {
    return Some(CueCallbackCredential::SessionToken(trimmed.to_string()));
  }
  None
}

pub fn extract_cue_token_from_input(raw: &str) -> Option<String> {
  match extract_cue_credential_from_input(raw)? {
    CueCallbackCredential::SessionToken(tok) | CueCallbackCredential::LoginCode(tok) => Some(tok),
  }
}

fn extract_credential_from_url(parsed: &url::Url) -> Option<CueCallbackCredential> {
  let mut login_code: Option<String> = None;
  for (k, v) in parsed.query_pairs() {
    let val = decode_cookie_value(v.trim());
    if val.is_empty() {
      continue;
    }
    match k.as_ref() {
      "token" | "cue_session_id" | "session_id" => {
        return Some(CueCallbackCredential::SessionToken(val));
      }
      "login_code" if login_code.is_none() => {
        login_code = Some(val);
      }
      _ => {}
    }
  }
  if let Some(frag) = parsed.fragment() {
    let frag_query = frag.split('#').next().unwrap_or(frag);
    let clean_query = frag_query.trim_start_matches('?');
    for (k, v) in url::form_urlencoded::parse(clean_query.as_bytes()) {
      let val = decode_cookie_value(v.trim());
      if val.is_empty() {
        continue;
      }
      match k.as_ref() {
        "token" | "cue_session_id" | "session_id" => {
          return Some(CueCallbackCredential::SessionToken(val));
        }
        "login_code" if login_code.is_none() => {
          login_code = Some(val);
        }
        _ => {}
      }
    }
  }
  login_code.map(CueCallbackCredential::LoginCode)
}

pub fn build_cue_cookie_specs(token: &str) -> Vec<crate::platform::ImportedCookieSpec> {
  let clean = token.trim().to_string();
  let max_age = Some(90 * 86_400);
  vec![
    crate::platform::ImportedCookieSpec {
      name: "cue_session_id".to_string(),
      value: clean.clone(),
      domain: ".cue.im".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: Some("lax".to_string()),
      max_age_secs: max_age,
    },
    crate::platform::ImportedCookieSpec {
      name: "session_id".to_string(),
      value: clean.clone(),
      domain: ".manus.im".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: Some("lax".to_string()),
      max_age_secs: max_age,
    },
    crate::platform::ImportedCookieSpec {
      name: "session_id".to_string(),
      value: clean,
      domain: "api.manus.im".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: Some("lax".to_string()),
      max_age_secs: max_age,
    },
  ]
}

pub fn extract_session_uid_from_url(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Ok(parsed) = url::Url::parse(trimmed) {
    let segs: Vec<&str> = parsed
      .path_segments()
      .map(|s| s.filter(|p| !p.is_empty()).collect())
      .unwrap_or_default();
    if let Some(pos) = segs.iter().position(|s| *s == "chat" || *s == "session") {
      if let Some(uid) = segs.get(pos + 1) {
        if !uid.trim().is_empty() {
          return Some(uid.trim().to_string());
        }
      }
    }
    if let Some(q_uid) = parsed
      .query_pairs()
      .find(|(k, _)| k == "sessionId" || k == "sessionUid")
      .map(|(_, v)| v.trim().to_string())
      .filter(|v| !v.is_empty())
    {
      return Some(q_uid);
    }
  }
  if !trimmed.contains('/') && !trimmed.contains(':') && trimmed.len() >= 6 {
    return Some(trimmed.to_string());
  }
  None
}

fn cue_rpc_headers(cookie_header: &str, token: Option<&str>) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if !cookie_header.trim().is_empty() {
    if let Ok(v) = reqwest::header::HeaderValue::from_str(cookie_header) {
      h.insert(reqwest::header::COOKIE, v);
    }
  }
  if let Some(tok) = token.filter(|s| !s.trim().is_empty()) {
    if let Ok(v) = reqwest::header::HeaderValue::from_str(&format!("Bearer {tok}")) {
      h.insert(reqwest::header::AUTHORIZATION, v);
    }
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static(CUE_WEB_ORIGIN),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://cue.im/"),
  );
  h.insert(
    reqwest::header::CONTENT_TYPE,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::USER_AGENT,
    reqwest::header::HeaderValue::from_static(CUE_UA),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("connect-protocol-version"),
    reqwest::header::HeaderValue::from_static("1"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("x-product-name"),
    reqwest::header::HeaderValue::from_static("manus-agents"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("x-client-type"),
    reqwest::header::HeaderValue::from_static("web"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("x-client-locale"),
    reqwest::header::HeaderValue::from_static("zh-CN"),
  );
  if let Ok(cid) = reqwest::header::HeaderValue::from_str(&Uuid::new_v4().to_string()) {
    h.insert(reqwest::header::HeaderName::from_static("x-client-id"), cid);
  }
  h
}


/// permission_denied = authenticated but not allowed (workspace/role),
/// never logout. Only unauthenticated / 401 is conclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CueAuthClass { Ok, NeedsAuth, Blocked }
pub fn classify_cue_rpc_http(status: u16, code: &str) -> CueAuthClass {
  if status == 401 || code == "unauthenticated" {
    CueAuthClass::NeedsAuth
  } else if (200..300).contains(&status) {
    CueAuthClass::Ok
  } else {
    CueAuthClass::Blocked
  }
}

/// User-facing copy for a transient Cue status-check failure.
/// Deliberately free of failure/error wording: the frontend
/// classifies backend notices by wording, and this must stay an
/// auto-dismissing info notice, never a sticky error banner.
/// The raw transport/HTTP detail is logged, not shown.
pub const CUE_TRANSIENT_NOTICE: &str = "Cue 网络暂时连不上，稍后自动重试";

/// Read-only Cue RPCs that are safe to retry after a transport
/// failure: repeating them has no server-side effect. Everything
/// else defaults to no retry — ExchangeTokenByCode consumes a
/// one-time login code and InitManusAgent creates/initializes an
/// agent session, so a blind retry after a lost response could
/// burn the code or duplicate the session.
fn cue_rpc_is_readonly_retryable(service_method: &str) -> bool {
  matches!(
    service_method,
    "user.v1.UserService/UserInfo"
      | "user.v1.UserService/GetAvailableCredits"
      | "user.v1.UserService/GetFreeQuota"
      | "agents.v1.AgentsService/ListAgentsV2"
  )
}

/// Transport failures worth a short-backoff retry (same
/// classification as the Xiaodou recent_conv pull): connect /
/// timeout / request-send. HTTP statuses — including 401/403 —
/// and business errors are conclusive server answers and are
/// never retried here.
fn cue_rpc_transport_retryable(err: &reqwest::Error) -> bool {
  err.is_connect() || err.is_timeout() || err.is_request()
}

fn cue_rpc_retry_jitter(base: Duration) -> Duration {
  let span = (base.as_millis() / 4).max(1) as u64;
  let nanos = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.subsec_nanos() as u64)
    .unwrap_or(0);
  Duration::from_millis(nanos % span)
}

async fn cue_rpc_post(
  client: &reqwest::Client,
  cookie_header: &str,
  token: Option<&str>,
  service_method: &str,
  body: Value,
) -> ProtocolOutcome<Value> {
  let url = format!("{CUE_API_ORIGIN}/{service_method}");
  // Read-only RPCs get up to two short-backoff retries so a
  // transient transport jitter self-heals instead of surfacing;
  // non-idempotent calls keep single-attempt semantics.
  let max_attempts = if cue_rpc_is_readonly_retryable(service_method) {
    3
  } else {
    1
  };
  let backoffs = [Duration::from_millis(250), Duration::from_millis(1_000)];
  let mut attempt = 0usize;
  let resp = loop {
    match client
      .post(&url)
      .headers(cue_rpc_headers(cookie_header, token))
      .json(&body)
      .send()
      .await
    {
      Ok(r) => break r,
      Err(e) => {
        attempt += 1;
        if attempt >= max_attempts || !cue_rpc_transport_retryable(&e) {
          return ProtocolOutcome::FallbackWebView(format!("Cue RPC 请求失败: {e}"));
        }
        let base = backoffs
          .get(attempt - 1)
          .copied()
          .unwrap_or(Duration::from_millis(1_000));
        tokio::time::sleep(base + cue_rpc_retry_jitter(base)).await;
      }
    }
  };

  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
  if !status.is_success() {
    let code = parsed
      .get("code")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    let msg = parsed
      .get("message")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    if classify_cue_rpc_http(status.as_u16(), code) == CueAuthClass::NeedsAuth {
      return ProtocolOutcome::NeedsAuth(if msg.is_empty() {
        format!("Cue 登录已失效 (HTTP {})", status.as_u16())
      } else {
        format!("Cue 认证失效: {msg}")
      });
    }
    return ProtocolOutcome::FallbackWebView(if msg.is_empty() {
      format!(
        "Cue RPC {service_method} 返回 HTTP {}，未判定登录失效",
        status.as_u16()
      )
    } else {
      format!("Cue RPC {service_method}: {msg}（未判定登录失效）")
    });
  }

  ProtocolOutcome::Ok(parsed)
}

#[cfg_attr(not(any(desktop, mobile)), allow(dead_code))]
pub async fn check_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<CueIdentity> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let data = match cue_rpc_post(
    &client,
    cookie_header,
    token.as_deref(),
    "user.v1.UserService/UserInfo",
    serde_json::json!({}),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let user_id = data
    .get("userId")
    .or_else(|| data.get("user_id"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let Some(user_id) = user_id else {
    return ProtocolOutcome::NeedsAuth("Cue 用户登录态无效".to_string());
  };

  let email = data
    .get("email")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_lowercase())
    .filter(|s| s.contains('@'));
  let name = data
    .get("displayname")
    .or_else(|| data.get("nickname"))
    .or_else(|| data.get("firstname"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let avatar = data
    .get("avatar")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| s.starts_with("http://") || s.starts_with("https://") || s.starts_with("data:"));

  let trace = std::env::var("MAAM_CUE_TRACE").as_deref() == Ok("1");
  let credits_val = match cue_rpc_post(
    &client,
    cookie_header,
    token.as_deref(),
    "user.v1.UserService/GetAvailableCredits",
    serde_json::json!({}),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => Some(v),
    _ => None,
  };
  let free_quota_val = if credits_val.is_none() {
    match cue_rpc_post(
      &client,
      cookie_header,
      token.as_deref(),
      "user.v1.UserService/GetFreeQuota",
      serde_json::json!({}),
    )
    .await
    {
      ProtocolOutcome::Ok(v) => Some(v),
      _ => None,
    }
  } else {
    None
  };
  if trace {
    eprintln!("[cue-trace] UserInfo={data}");
    if let Some(ref cv) = credits_val {
      eprintln!("[cue-trace] GetAvailableCredits={cv}");
    }
    if let Some(ref fq) = free_quota_val {
      eprintln!("[cue-trace] GetFreeQuota={fq}");
    }
  }

  let (quota_text, quota_percent, quota_detail) =
    build_cue_quota(&data, credits_val.as_ref(), free_quota_val.as_ref());

  ProtocolOutcome::Ok(CueIdentity {
    user_id,
    email,
    name,
    avatar,
    quota_text,
    quota_percent,
    quota_detail,
  })
}

fn json_num(val: &Value, keys: &[&str]) -> Option<f64> {
  for k in keys {
    if let Some(v) = val.get(*k) {
      if let Some(n) = v.as_f64() {
        return Some(n);
      }
      if let Some(s) = v.as_str() {
        if let Ok(n) = s.trim().parse::<f64>() {
          return Some(n);
        }
      }
    }
  }
  None
}

fn build_cue_quota(
  user_info: &Value,
  credits: Option<&Value>,
  free_quota: Option<&Value>,
) -> (Option<String>, Option<u8>, Option<QuotaDetail>) {
  let Some(c) = credits else {
    if let Some(fq) = free_quota {
      if let Some(left) = json_num(fq, &["leftQuota", "left_quota"]) {
        let left_i = left.max(0.0).round() as i64;
        let used_pct = if left_i <= 0 { Some(100) } else { None };
        let plan_value = if left_i <= 0 {
          "已用尽（剩余 0）".to_string()
        } else {
          format!("余 {left_i} 积分")
        };
        let detail = QuotaDetail {
          plan_label: "免费额度".to_string(),
          plan_value: plan_value.clone(),
          plan_subtext: Some(format!("剩余 {left_i}")),
          plan_used_percent: used_pct,
          extra_label: None,
          extra_value: None,
          extra_subtext: None,
          extra_used_percent: None,
        };
        return (Some(plan_value), if left_i <= 0 { Some(0) } else { None }, Some(detail));
      }
    }
    return (None, None, None);
  };
  let total = json_num(c, &["totalCredits", "total_credits"]);
  let refresh = json_num(c, &["refreshCredits", "refresh_credits"]);
  let max_refresh = json_num(c, &["maxRefreshCredits", "max_refresh_credits"]);
  let periodic = json_num(
    c,
    &[
      "periodicCredits",
      "periodic_credits",
      "proMonthlyCredits",
      "pro_monthly_credits",
    ],
  );
  let free = json_num(c, &["freeCredits", "free_credits"]);
  let addon = json_num(
    c,
    &[
      "addonCredits",
      "addon_credits",
      "eventCredits",
      "event_credits",
      "giftCardCredits",
      "gift_card_credits",
    ],
  );
  let refresh_interval = c
    .get("refreshInterval")
    .or_else(|| c.get("refresh_interval"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .trim();
  let membership = user_info
    .get("membershipVersion")
    .or_else(|| user_info.get("membership_version"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .trim();

  let cap_daily = max_refresh.unwrap_or(0.0).max(0.0);
  if cap_daily > 0.0 {
    let rem_daily = refresh.unwrap_or(0.0).max(0.0);
    let used_pct = (((cap_daily - rem_daily).max(0.0) / cap_daily) * 100.0)
      .round()
      .clamp(0.0, 100.0) as u8;
    let rem_pct = 100u8.saturating_sub(used_pct);
    let rem_i = rem_daily.round() as i64;
    let cap_i = cap_daily.round() as i64;
    let plan_label = if refresh_interval == "daily" {
      "每日积分".to_string()
    } else if !membership.is_empty() {
      format!("{} 积分", membership.to_ascii_uppercase())
    } else {
      "周期积分".to_string()
    };
    let extra_pool = total
      .map(|t| (t - rem_daily).max(0.0))
      .unwrap_or_else(|| {
        (free.unwrap_or(0.0) + periodic.unwrap_or(0.0) + addon.unwrap_or(0.0)).max(0.0)
      });
    let extra_i = extra_pool.round() as i64;
    let plan_value = if rem_i <= 0 {
      "已用尽（剩余 0）".to_string()
    } else {
      format!("{used_pct}%（剩余 {rem_i}）")
    };
    let (extra_label, extra_value, extra_used_percent) = if extra_i > 0 {
      (
        Some("额外积分".to_string()),
        Some(format!("余 {extra_i}")),
        None,
      )
    } else {
      (None, None, None)
    };
    let detail = QuotaDetail {
      plan_label,
      plan_value: plan_value.clone(),
      plan_subtext: Some(format!("余 {rem_i}/{cap_i} 积分")),
      plan_used_percent: Some(used_pct),
      extra_label,
      extra_value,
      extra_subtext: total.map(|t| format!("总可用 {} 积分", t.round() as i64)),
      extra_used_percent,
    };
    return (Some(plan_value), Some(rem_pct), Some(detail));
  }

  let rem_total = total
    .unwrap_or_else(|| free.unwrap_or(0.0) + periodic.unwrap_or(0.0) + addon.unwrap_or(0.0))
    .max(0.0);
  if total.is_none() && free.is_none() && periodic.is_none() && addon.is_none() {
    return (None, None, None);
  }
  let rem_i = rem_total.round() as i64;
  let plan_label = if !membership.is_empty() {
    format!("{} 积分", membership.to_ascii_uppercase())
  } else {
    "可用积分".to_string()
  };
  let (plan_value, used_pct, rem_pct) = if rem_i <= 0 {
    ("已用尽（剩余 0）".to_string(), Some(100), Some(0))
  } else {
    (format!("余 {rem_i} 积分"), None, None)
  };
  let detail = QuotaDetail {
    plan_label,
    plan_value: plan_value.clone(),
    plan_subtext: Some(format!("剩余 {rem_i} 积分")),
    plan_used_percent: used_pct,
    extra_label: None,
    extra_value: None,
    extra_subtext: None,
    extra_used_percent: None,
  };
  (Some(plan_value), rem_pct, Some(detail))
}

fn parse_cue_agent_object(a: &Value) -> Option<crate::storage::CueAgentProfile> {
  let obj = a.as_object()?;
  let session_uid = obj
    .get("sessionUid")
    .or_else(|| obj.get("session_uid"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();
  let agent_uid = obj
    .get("uid")
    .or_else(|| obj.get("agentUid"))
    .or_else(|| obj.get("agent_uid"))
    .or_else(|| obj.get("id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(&session_uid)
    .to_string();
  let is_manus = obj
    .get("isManus")
    .or_else(|| obj.get("is_manus"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let name = obj
    .get("name")
    .or_else(|| obj.get("displayName"))
    .or_else(|| obj.get("display_name"))
    .or_else(|| obj.get("title"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| s.chars().take(48).collect::<String>())
    .unwrap_or_else(|| {
      if is_manus {
        "Manus".to_string()
      } else {
        "Cue Agent".to_string()
      }
    });
  let description = obj
    .get("description")
    .or_else(|| obj.get("bio"))
    .or_else(|| obj.get("role"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| s.chars().take(160).collect::<String>());
  let avatar_url = obj
    .get("avatarUrl")
    .or_else(|| obj.get("avatar_url"))
    .or_else(|| obj.get("avatar"))
    .or_else(|| obj.get("iconUrl"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| s.starts_with("http://") || s.starts_with("https://") || s.starts_with("data:"))
    .map(ToString::to_string);
  Some(crate::storage::CueAgentProfile {
    agent_uid,
    session_uid,
    name,
    description,
    avatar_url,
    is_manus,
    is_custom: false,
    role_prompt: None,
  })
}

pub fn parse_cue_agents_list(list_val: &Value) -> Vec<crate::storage::CueAgentProfile> {
  let mut out: Vec<crate::storage::CueAgentProfile> = Vec::new();
  let mut seen_sessions = HashSet::new();
  if let Some(arr) = list_val.get("agents").and_then(|v| v.as_array()) {
    for item in arr {
      if let Some(prof) = parse_cue_agent_object(item) {
        if seen_sessions.insert(prof.agent_uid.clone()) {
          out.push(prof);
        }
      }
    }
  }
  out.sort_by_key(|p| !p.is_manus);
  out
}

pub async fn list_cue_agents(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<Vec<crate::storage::CueAgentProfile>> {
  let token = extract_cue_token(cookie_header);
  if token.is_none() && cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("未找到有效的 Cue 登录凭据".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let list_val = match cue_rpc_post(
    &client,
    cookie_header,
    token.as_deref(),
    "agents.v1.AgentsService/ListAgentsV2",
    serde_json::json!({
      "agentsOffset": 0,
      "agentsLimit": 100,
      "channelsOffset": 0,
      "channelsLimit": 1
    }),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let mut agents = parse_cue_agents_list(&list_val);
  if agents.is_empty() {
    if let ProtocolOutcome::Ok(init_val) = cue_rpc_post(
      &client,
      cookie_header,
      token.as_deref(),
      "agents.v1.AgentsService/InitManusAgent",
      serde_json::json!({}),
    )
    .await
    {
      if let Some(prof) = init_val.get("agent").and_then(parse_cue_agent_object) {
        agents.push(prof);
      }
    }
  }
  ProtocolOutcome::Ok(agents)
}

async fn resolve_session_uid(
  client: &reqwest::Client,
  cookie_header: &str,
  token: Option<&str>,
  bound_thread_url: Option<&str>,
) -> ProtocolOutcome<(String, String)> {
  if let Some(bound) = bound_thread_url.and_then(extract_session_uid_from_url) {
    let url = format!("{CUE_WEB_ORIGIN}/chat/{bound}");
    return ProtocolOutcome::Ok((bound, url));
  }

  let list_val = match cue_rpc_post(
    client,
    cookie_header,
    token,
    "agents.v1.AgentsService/ListAgentsV2",
    serde_json::json!({
      "agentsOffset": 0,
      "agentsLimit": 100,
      "channelsOffset": 0,
      "channelsLimit": 1
    }),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let agents = list_val
    .get("agents")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  let preferred = agents
    .iter()
    .find(|a| {
      a.get("isManus").and_then(|v| v.as_bool()).unwrap_or(false)
        && a
          .get("sessionUid")
          .and_then(|v| v.as_str())
          .map(|s| !s.trim().is_empty())
          .unwrap_or(false)
    })
    .or_else(|| {
      agents.iter().find(|a| {
        a.get("sessionUid")
          .and_then(|v| v.as_str())
          .map(|s| !s.trim().is_empty())
          .unwrap_or(false)
      })
    });

  if let Some(uid) = preferred
    .and_then(|a| a.get("sessionUid"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
  {
    let url = format!("{CUE_WEB_ORIGIN}/chat/{uid}");
    return ProtocolOutcome::Ok((uid, url));
  }

  let init_val = match cue_rpc_post(
    client,
    cookie_header,
    token,
    "agents.v1.AgentsService/InitManusAgent",
    serde_json::json!({}),
  )
  .await
  {
    ProtocolOutcome::Ok(v) => v,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  if let Some(uid) = init_val
    .get("agent")
    .and_then(|a| a.get("sessionUid"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
  {
    let url = format!("{CUE_WEB_ORIGIN}/chat/{uid}");
    return ProtocolOutcome::Ok((uid, url));
  }

  ProtocolOutcome::FallbackWebView("Cue 未找到可用 Agent 会话".to_string())
}

#[derive(Debug, Clone)]
pub struct CueRemoteMessage {
  pub id: String,
  pub role: String,
  pub content: String,
  pub created_at_ms: u64,
  pub attachments: Vec<(String, Option<String>, Option<String>)>,
}

/// Pre-send checkpoint payload for group chat: carries the durable
/// receipt (session uid + client user_message id + submit time) so
/// the caller can persist it together with `submission_unconfirmed`
/// before the frame is written. Direct chat passes no checkpoint.
#[derive(Debug, Clone)]
pub struct CueSubmission {
  pub unconfirmed: bool,
  pub receipt: Option<CueReceipt>,
}

pub type CueSubmissionCheckpoint<'a> = SubmissionCheckpoint<'a, CueSubmission>;

#[derive(Debug, Clone)]
pub struct CueSendResult {
  pub reply: ProtocolReply,
  pub last_event_id: Option<String>,
  pub user_remote_id: Option<String>,
  /// Last assistant server id (delta target or final chat segment).
  /// Kept for callers that bind a single remote_id to the placeholder.
  pub assistant_remote_id: Option<String>,
  /// Every assistant server id seen for this reply, in arrival order:
  /// each chatDelta targetEventId plus each chat segment id. A reply
  /// can span several ids while the local placeholder binds only one,
  /// so history/listener merges must skip the whole set or the
  /// non-bound segments re-import as duplicate bubbles.
  pub assistant_remote_ids: Vec<String>,
  /// Proven-complete flag for group chat, mirroring Muse/Dot:
  /// `settled && error_msg.is_none()`. `false` means partial output
  /// collected before the stream settled (timeout / WS close / idle
  /// break) while the turn may still be generating: the group caller
  /// must NOT solidify it as Done or clear the receipt/unconfirmed
  /// marker — it keeps the partial visible, surfaces a sync-able
  /// error state, and the full reply is pulled back read-only
  /// (never resent). Direct/side chat ignores this flag.
  pub complete: bool,
}

/// A Cue send is proven complete only when the stream settled
/// (terminal `stopped`) with no terminal error recorded.
fn cue_send_is_complete(settled: bool, error_msg: Option<&str>) -> bool {
  settled && error_msg.is_none()
}

/// Terminal error with a partial payload already collected (the
/// caller guarantees text/attachments are non-empty): group sends
/// (checkpoint present) report Fallback, never Ok, so the partial
/// is not frozen as Done and the receipt/marker stay for read-only
/// sync. Direct/side chat (no checkpoint) keeps the legacy Ok
/// partial return unchanged.
fn cue_terminal_error_partial(
  settled: bool,
  error_msg: Option<&str>,
  group_checkpoint: bool,
) -> bool {
  settled && error_msg.is_some() && group_checkpoint
}

fn extract_event_content(ev: &serde_json::Map<String, Value>) -> String {
  let raw = ev.get("content").and_then(|v| v.as_str()).unwrap_or("");
  if !raw.is_empty() {
    return raw.to_string();
  }
  if let Some(arr) = ev.get("contents").and_then(|v| v.as_array()) {
    let mut parts = Vec::new();
    for item in arr {
      if item.get("noRender").and_then(|v| v.as_bool()).unwrap_or(false) {
        continue;
      }
      if let Some(val) = item.get("value").or_else(|| item.get("text")).and_then(|v| v.as_str()) {
        let clean = val.trim();
        if !clean.is_empty() {
          parts.push(clean);
        }
      }
    }
    if !parts.is_empty() {
      return parts.join("\n");
    }
  }
  String::new()
}

fn extract_event_attachments(
  ev: &serde_json::Map<String, Value>,
) -> Vec<(String, Option<String>, Option<String>)> {
  let mut out = Vec::new();
  let Some(atts) = ev.get("attachments").and_then(|v| v.as_array()) else {
    return out;
  };
  for att in atts {
    let url = att
      .get("publicUrl")
      .or_else(|| att.get("url"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| s.starts_with("http://") || s.starts_with("https://"));
    if let Some(u) = url {
      let name = att
        .get("filename")
        .or_else(|| att.get("fileName"))
        .or_else(|| att.get("name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .map(ToString::to_string);
      let mime = att
        .get("mimeType")
        .or_else(|| att.get("contentType"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .map(ToString::to_string);
      out.push((u.to_string(), mime, name));
    }
  }
  out
}

#[derive(Debug, Default)]
pub(crate) struct CueStreamAccumulator {
  streams: BTreeMap<String, String>,
  active_order: Vec<String>,
  seen_deltas: HashSet<String>,
  seen_attachments: HashSet<String>,
  attachments: Vec<(String, Option<String>, Option<String>)>,
  expected_user_msg_id: Option<String>,
  send_started_ms: u64,
  user_msg_acked: bool,
  user_msg_ack_ts: Option<u64>,
  last_event_id: Option<String>,
  assistant_msg_ids: Vec<String>,
  seen_running: bool,
  settled: bool,
  error_msg: Option<String>,
}

impl CueStreamAccumulator {
  fn record_event_id(&mut self, ev: &serde_json::Map<String, Value>, top_id: Option<&str>) {
    if let Some(eid) = ev
      .get("id")
      .and_then(|v| v.as_str())
      .or(top_id)
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      self.last_event_id = Some(eid.to_string());
    }
  }

  fn push_single_event(&mut self, ev: &serde_json::Map<String, Value>, top_id: Option<&str>) -> bool {
    let ev_type = ev.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let ev_ts = ev.get("timestamp").and_then(|v| v.as_u64());
    let awaiting_ack = self.expected_user_msg_id.is_some() && !self.user_msg_acked;
    let stale_before_send = self.send_started_ms > 0
      && ev_ts.is_some_and(|ts| ts < self.send_started_ms.saturating_sub(2_000));
    match ev_type {
      "chatDelta" => {
        if awaiting_ack || stale_before_send {
          return false;
        }
        if let (Some(ack_ts), Some(ts)) = (self.user_msg_ack_ts, ev_ts) {
          if ts < ack_ts {
            return false;
          }
        }
        let delta_id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if !delta_id.is_empty() && !self.seen_deltas.insert(delta_id.to_string()) {
          return false;
        }
        let sender = ev.get("sender").and_then(|v| v.as_str()).unwrap_or("assistant");
        if sender != "assistant" {
          return false;
        }
        let target_id = ev
          .get("targetEventId")
          .and_then(|v| v.as_str())
          .unwrap_or("_default")
          .to_string();
        let chunk = ev
          .get("delta")
          .and_then(|d| d.get("content"))
          .and_then(|c| c.as_str())
          .unwrap_or("");
        if chunk.is_empty() {
          return false;
        }
        self.seen_running = true;
        self.settled = false;
        if target_id != "_default" && !self.assistant_msg_ids.contains(&target_id) {
          self.assistant_msg_ids.push(target_id.clone());
        }
        if !self.streams.contains_key(&target_id) {
          self.active_order.push(target_id.clone());
        }
        self.streams.entry(target_id).or_default().push_str(chunk);
        true
      }
      "chat" => {
        let sender = ev.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        if sender == "user" {
          let ev_id = ev.get("id").and_then(|v| v.as_str()).unwrap_or("");
          if self.expected_user_msg_id.as_deref() == Some(ev_id) && !ev_id.is_empty() {
            self.user_msg_acked = true;
            if let Some(ts) = ev_ts {
              self.user_msg_ack_ts = Some(ts);
            }
            self.record_event_id(ev, top_id);
          } else if !awaiting_ack && !stale_before_send {
            self.record_event_id(ev, top_id);
          }
          return false;
        }
        if awaiting_ack || stale_before_send || sender != "assistant" {
          return false;
        }
        self.record_event_id(ev, top_id);
        if ev.get("noRender").and_then(|v| v.as_bool()).unwrap_or(false)
          || ev.get("userCanceled").and_then(|v| v.as_bool()).unwrap_or(false)
          || ev.get("fromSnapshot").and_then(|v| v.as_bool()).unwrap_or(false)
        {
          return false;
        }
        if let (Some(ack_ts), Some(ts)) = (self.user_msg_ack_ts, ev_ts) {
          if ts < ack_ts {
            return false;
          }
        }
        let msg_id = ev
          .get("id")
          .and_then(|v| v.as_str())
          .or(top_id)
          .unwrap_or("_default")
          .to_string();
        let content = extract_event_content(ev);
        let mut changed = false;
        if !content.is_empty() {
          self.seen_running = true;
          self.settled = false;
          if msg_id != "_default" && !self.assistant_msg_ids.contains(&msg_id) {
            self.assistant_msg_ids.push(msg_id.clone());
          }
          if !self.streams.contains_key(&msg_id) {
            self.active_order.push(msg_id.clone());
          }
          let entry = self.streams.entry(msg_id).or_default();
          if content != entry.as_str() {
            *entry = content;
            changed = true;
          }
        }
        for (u, mime, name) in extract_event_attachments(ev) {
          if self.seen_attachments.insert(u.clone()) {
            self.settled = false;
            self.attachments.push((u, mime, name));
            changed = true;
          }
        }
        if let Some(err_type) = ev.get("errorType").and_then(|v| v.as_str()) {
          if !err_type.trim().is_empty() && self.error_msg.is_none() {
            self.error_msg = Some(format!("Cue 响应异常: {err_type}"));
          }
        }
        changed
      }
      "statusUpdate" => {
        if awaiting_ack || stale_before_send {
          return false;
        }
        self.record_event_id(ev, top_id);
        if ev.get("fromSnapshot").and_then(|v| v.as_bool()).unwrap_or(false) {
          return false;
        }
        let st = ev.get("agentStatus").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(st, "running" | "thinking" | "working" | "pending") {
          self.seen_running = true;
          self.settled = false;
          return false;
        }
        if matches!(st, "stopped" | "error") {
          if let (Some(ack_ts), Some(ts)) = (self.user_msg_ack_ts, ev_ts) {
            if ts < ack_ts {
              return false;
            }
          }
          if st == "error" {
            let desc = ev
              .get("description")
              .and_then(|v| v.as_str())
              .unwrap_or("Cue 任务运行出错")
              .trim()
              .to_string();
            if !desc.is_empty() {
              self.error_msg = Some(desc);
            }
            self.settled = true;
            return true;
          }
          if self.seen_running
            || self.user_msg_acked
            || !self.streams.is_empty()
            || !self.attachments.is_empty()
          {
            self.settled = true;
            return true;
          }
          return false;
        }
        false
      }
      _ => false,
    }
  }

  pub fn push_frame(&mut self, json_payload: &Value, target_session_id: &str) -> bool {
    let Some(obj) = json_payload.as_object() else {
      return false;
    };
    if let Some(sid) = obj.get("sessionId").and_then(|v| v.as_str()) {
      if !sid.is_empty() && sid != target_session_id {
        return false;
      }
    }

    let top_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if top_type == "agent_error" {
      let msg = obj
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("Cue Agent 返回错误")
        .trim()
        .to_string();
      if !msg.is_empty() {
        self.error_msg = Some(msg);
      }
      self.settled = true;
      return true;
    }

    if top_type != "event" {
      return false;
    }

    let top_id = obj.get("id").and_then(|v| v.as_str());
    let Some(ev) = obj.get("event").and_then(|v| v.as_object()) else {
      return false;
    };
    let ev_type = ev.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if ev_type == "eventsNotifyEventsAfter" {
      let mut any_changed = false;
      if let Some(arr) = ev
        .get("events")
        .or_else(|| ev.get("items"))
        .and_then(|v| v.as_array())
      {
        for item in arr {
          let inner_obj = item
            .get("event")
            .and_then(|v| v.as_object())
            .or_else(|| item.as_object());
          if let Some(inner) = inner_obj {
            let inner_top_id = item.get("id").and_then(|v| v.as_str());
            if self.push_single_event(inner, inner_top_id) {
              any_changed = true;
            }
          }
        }
      }
      return any_changed;
    }
    self.push_single_event(ev, top_id)
  }

  pub fn combined_text(&self) -> String {
    let parts: Vec<&str> = self
      .active_order
      .iter()
      .filter_map(|id| self.streams.get(id))
      .map(|s| s.trim())
      .filter(|s| !s.is_empty())
      .collect();
    parts.join("\n\n")
  }
}

pub(crate) fn parse_socketio_event_payload(text: &str) -> Option<(&str, Value)> {
  let rest = text.strip_prefix("42")?;
  let json_start = rest.find('[')?;
  let arr = serde_json::from_str::<Vec<Value>>(&rest[json_start..]).ok()?;
  if arr.len() >= 2 {
    let ev_name = arr[0].as_str()?;
    let ev_box = match ev_name {
      "message" => ("message", arr[1].clone()),
      _ => return None,
    };
    return Some(ev_box);
  }
  None
}

type CueWsStream = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn cue_should_send_cookie(target_url: &str) -> bool {
  crate::protocol_client::is_provider_first_party_media_url(&crate::providers::ProviderId::cue(), target_url)
}

fn classify_cue_attachment_kind(
  url: &str,
  mime: Option<&str>,
  name: Option<&str>,
) -> &'static str {
  let classified = crate::protocol_client::classify_media_kind(url, mime, name);
  if classified != "file" {
    return classified;
  }
  let has_non_image_mime = mime
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .is_some_and(|m| !m.to_ascii_lowercase().starts_with("image/"));
  let path_low = url.split(['?', '#']).next().unwrap_or(url).to_ascii_lowercase();
  let name_low = name.unwrap_or("").trim().to_ascii_lowercase();
  let has_known_non_image_ext = [
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".md", ".csv",
    ".json", ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar",
  ]
  .iter()
  .any(|ext| path_low.ends_with(ext) || name_low.ends_with(ext));
  if has_non_image_mime || has_known_non_image_ext {
    "file"
  } else {
    "image"
  }
}

pub async fn convert_attachments_to_media(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  text: &str,
  attachments: Vec<(String, Option<String>, Option<String>)>,
) -> Vec<GroupMediaAttachment> {
  let mut media: Vec<GroupMediaAttachment> = Vec::new();
  for (url, mut mime, name) in attachments {
    let kind = classify_cue_attachment_kind(&url, mime.as_deref(), name.as_deref());
    let final_url = if kind == "image" {
      let fetch_cookie = if cue_should_send_cookie(&url) {
        cookie_header
      } else {
        ""
      };
      fetch_media_as_data_url(
        proxy_url,
        &crate::providers::ProviderId::cue(),
        fetch_cookie,
        &url,
        mime.as_deref().unwrap_or("image/png"),
        12 * 1024 * 1024,
      )
      .await
      .unwrap_or_else(|| url.clone())
    } else {
      url.clone()
    };
    if mime.is_none() {
      if let Some(rest) = final_url.strip_prefix("data:") {
        if let Some((ct, _)) = rest.split_once(";base64,") {
          let ct = ct.trim();
          if !ct.is_empty() {
            mime = Some(ct.to_string());
          }
        }
      }
    }
    media.push(GroupMediaAttachment {
      kind: kind.to_string(),
      url: final_url,
      mime_type: mime,
      name,
      local_path: None,
      text_preview: None,
      size_bytes: None,
      sync_blob_sha256: None,
      content_sha256: None,
    });
  }
  for item in extract_markdown_media(text) {
    if !media.iter().any(|m| m.url == item.url) {
      media.push(item);
    }
  }
  media
}

fn format_ws_handshake_error(
  err: &tokio_tungstenite::tungstenite::Error,
) -> (Option<u16>, String) {
  match err {
    tokio_tungstenite::tungstenite::Error::Http(resp) => {
      let status_code = resp.status().as_u16();
      let reason = resp.status().canonical_reason().unwrap_or("");
      let body_snippet = resp
        .body()
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| {
          if s.chars().count() > 240 {
            format!("{}…", s.chars().take(240).collect::<String>())
          } else {
            s
          }
        });
      let base = if reason.is_empty() {
        format!("HTTP error: {status_code}")
      } else {
        format!("HTTP error: {status_code} {reason}")
      };
      let detail = match body_snippet {
        Some(body) => format!("{base} ({body})"),
        None => base,
      };
      let msg = if status_code == 409 {
        format!(
          "Cue WS 握手失败: {detail}（该 Cue 账号可能在其他设备/浏览器中存在冲突连接，或旧连接尚未释放，请稍后重试）"
        )
      } else {
        format!("Cue WS 握手失败: {detail}")
      };
      (Some(status_code), msg)
    }
    _ => (None, format!("Cue WS 握手失败: {err}")),
  }
}

async fn open_cue_socketio_ws(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  token: Option<&str>,
  timezone: Option<&str>,
  session_uid: &str,
  last_remote_event_id: Option<&str>,
) -> ProtocolOutcome<CueWsStream> {
  let mut ws_url = url::Url::parse(CUE_WS_URL).unwrap();
  {
    let tz = timezone
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("Asia/Shanghai");
    let mut q = ws_url.query_pairs_mut();
    q.append_pair("EIO", "4");
    q.append_pair("transport", "websocket");
    q.append_pair("locale", "zh-CN");
    q.append_pair("tz", tz);
    q.append_pair("clientType", "web");
    q.append_pair("x-product-name", "manus-agents");
    q.append_pair("branch", "");
    q.append_pair("maxSessionSubscriptions", "16");
    q.append_pair("sessionViewUpdates", "1");
  }

  let retry_delays_ms = [600u64, 1500];
  let mut ws_opt = None;
  for attempt in 0..=retry_delays_ms.len() {
    let mut req = match ws_url.as_str().into_client_request() {
      Ok(r) => r,
      Err(e) => return ProtocolOutcome::FallbackWebView(format!("Cue WS 请求构造失败: {e}")),
    };
    {
      let headers = req.headers_mut();
      if let Ok(v) = HeaderValue::from_str(cookie_header) {
        headers.insert("Cookie", v);
      }
      headers.insert("Origin", HeaderValue::from_static(CUE_WEB_ORIGIN));
      headers.insert("User-Agent", HeaderValue::from_static(CUE_UA));
      if let Ok(cid) = HeaderValue::from_str(&Uuid::new_v4().to_string()) {
        headers.insert("x-client-id", cid);
      }
    }

    let tcp_stream = match crate::proxy_bridge::connect_proxied_tcp(proxy_url, "api.manus.im", 443).await
    {
      Ok(s) => s,
      Err(e) => return ProtocolOutcome::FallbackWebView(format!("Cue WS 代理连接失败: {e}")),
    };

    match tokio::time::timeout(
      Duration::from_secs(15),
      tokio_tungstenite::client_async_tls(req, tcp_stream),
    )
    .await
    {
      Ok(Ok((ws_stream, _))) => {
        ws_opt = Some(ws_stream);
        break;
      }
      Ok(Err(e)) => {
        let (status_opt, err_msg) = format_ws_handshake_error(&e);
        let retryable = matches!(status_opt, Some(409 | 429 | 502 | 503));
        if retryable && attempt < retry_delays_ms.len() {
          tokio::time::sleep(Duration::from_millis(retry_delays_ms[attempt])).await;
          continue;
        }
        return ProtocolOutcome::FallbackWebView(err_msg);
      }
      Err(_) => return ProtocolOutcome::FallbackWebView("Cue WS 握手超时".to_string()),
    }
  }
  let mut ws = match ws_opt {
    Some(s) => s,
    None => return ProtocolOutcome::FallbackWebView("Cue WS 握手失败".to_string()),
  };

  let open_deadline = Instant::now() + Duration::from_secs(10);
  loop {
    let rem = open_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
      return ProtocolOutcome::FallbackWebView("Cue Engine.IO open 超时".to_string());
    }
    match tokio::time::timeout(rem, ws.next()).await {
      Ok(Some(Ok(Message::Text(t)))) => {
        if t.starts_with('0') {
          break;
        }
        if t == "2" {
          let _ = ws.send(Message::Text("3".into())).await;
        }
      }
      Ok(Some(Ok(Message::Ping(p)))) => {
        let _ = ws.send(Message::Pong(p)).await;
      }
      Ok(Some(Ok(_))) => continue,
      _ => return ProtocolOutcome::FallbackWebView("Cue Engine.IO open 读取失败".to_string()),
    }
  }

  let connect_pkt = if let Some(tok) = token {
    format!("40{}", serde_json::json!({ "token": tok }))
  } else {
    "40".to_string()
  };
  if ws.send(Message::Text(connect_pkt.into())).await.is_err() {
    return ProtocolOutcome::FallbackWebView("Cue Socket.IO CONNECT 发送失败".to_string());
  }

  let ack_deadline = Instant::now() + Duration::from_secs(10);
  loop {
    let rem = ack_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
      return ProtocolOutcome::FallbackWebView("Cue Socket.IO CONNECT 确认超时".to_string());
    }
    match tokio::time::timeout(rem, ws.next()).await {
      Ok(Some(Ok(Message::Text(t)))) => {
        if t == "2" {
          let _ = ws.send(Message::Text("3".into())).await;
          continue;
        }
        if t.starts_with("40") {
          break;
        }
        if t.starts_with("44") {
          return ProtocolOutcome::NeedsAuth(format!("Cue Socket.IO 鉴权失败: {t}"));
        }
      }
      Ok(Some(Ok(Message::Ping(p)))) => {
        let _ = ws.send(Message::Pong(p)).await;
      }
      Ok(Some(Ok(_))) => continue,
      _ => return ProtocolOutcome::FallbackWebView("Cue Socket.IO CONNECT Ack 失败".to_string()),
    }
  }

  let last_msg_id = last_remote_event_id
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("new_session");
  let join_pkt = serde_json::json!([
    "message",
    {
      "id": gen_cue_id22(),
      "type": "join_session",
      "sessionId": session_uid,
      "lastMessageId": last_msg_id,
      "version": 2,
      "timestamp": now_ms()
    }
  ]);
  if ws
    .send(Message::Text(format!("42{join_pkt}").into()))
    .await
    .is_err()
  {
    return ProtocolOutcome::FallbackWebView("Cue join_session 发送失败".to_string());
  }

  ProtocolOutcome::Ok(ws)
}

pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  match send_and_stream_reply_with_meta(
    proxy_url,
    cookie_header,
    timezone,
    prompt,
    bound_thread_url,
    None,
    progress_tx,
    None,
  )
  .await
  {
    ProtocolOutcome::Ok(res) => ProtocolOutcome::Ok(res.reply),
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

pub async fn send_and_stream_reply_with_meta(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  bound_thread_url: Option<&str>,
  last_remote_event_id: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<CueSubmissionCheckpoint<'_>>,
) -> ProtocolOutcome<CueSendResult> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let (session_uid, thread_url) =
    match resolve_session_uid(&client, cookie_header, token.as_deref(), bound_thread_url).await {
      ProtocolOutcome::Ok(pair) => pair,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };
  let trace = std::env::var("MAAM_CUE_TRACE").as_deref() == Ok("1");
  if trace {
    eprintln!(
      "[cue-trace] session_uid={} thread_url={} token_len={}",
      session_uid,
      thread_url,
      token.as_deref().map_or(0, |s| s.len())
    );
  }

  let mut ws = match open_cue_socketio_ws(
    proxy_url,
    cookie_header,
    token.as_deref(),
    timezone,
    &session_uid,
    last_remote_event_id,
  )
  .await
  {
    ProtocolOutcome::Ok(s) => s,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let msg_id = gen_cue_id22();
  let sent_at_ms = now_ms();
  let user_msg_pkt = serde_json::json!([
    "message",
    {
      "id": msg_id,
      "type": "user_message",
      "sessionId": session_uid,
      "timestamp": sent_at_ms,
      "agentVersion": "agent",
      "messageType": "text",
      "content": prompt
    }
  ]);
  let group_checkpoint = checkpoint.is_some();
  if let Some(checkpoint) = checkpoint {
    let submission = CueSubmission {
      unconfirmed: true,
      receipt: Some(CueReceipt {
        session_uid: session_uid.clone(),
        user_msg_id: msg_id.clone(),
        submitted_at_ms: sent_at_ms,
        extra: Default::default(),
      }),
    };
    if let Err(error) = checkpoint(submission).await {
      return ProtocolOutcome::FallbackWebView(error);
    }
  }
  if ws
    .send(Message::Text(format!("42{user_msg_pkt}").into()))
    .await
    .is_err()
  {
    return ProtocolOutcome::FallbackWebView("Cue user_message 发送失败".to_string());
  }

  let mut acc = CueStreamAccumulator {
    expected_user_msg_id: Some(msg_id.clone()),
    send_started_ms: sent_at_ms,
    ..CueStreamAccumulator::default()
  };
  let total_deadline = Instant::now() + Duration::from_secs(600);
  let mut settle_grace_deadline: Option<Instant> = None;
  let mut last_activity = Instant::now();
  let mut last_emitted = String::new();

  loop {
    let now = Instant::now();
    if now >= total_deadline {
      break;
    }
    let step_timeout = if let Some(grace) = settle_grace_deadline {
      if now >= grace {
        break;
      }
      grace.saturating_duration_since(now)
    } else {
      total_deadline.saturating_duration_since(now).min(Duration::from_secs(30))
    };

    match tokio::time::timeout(step_timeout, ws.next()).await {
      Ok(Some(Ok(Message::Text(t)))) => {
        last_activity = Instant::now();
        if trace {
          eprintln!("[cue-trace] ws-in: {}", &t[..t.len().min(500)]);
        }
        if t == "2" {
          let _ = ws.send(Message::Text("3".into())).await;
          continue;
        }
        if let Some(("message", payload)) = parse_socketio_event_payload(&t) {
          let changed = acc.push_frame(&payload, &session_uid);
          if changed {
            let cur = acc.combined_text();
            if !cur.is_empty() && cur != last_emitted {
              last_emitted = cur.clone();
              if let Some(ref tx) = progress_tx {
                let _ = tx.send(cur);
              }
            }
          }
          if acc.settled {
            if settle_grace_deadline.is_none() {
              let cur = acc.combined_text();
              if cur.is_empty() && acc.attachments.is_empty() {
                settle_grace_deadline = Some(Instant::now() + Duration::from_millis(800));
              } else {
                settle_grace_deadline = Some(Instant::now() + Duration::from_millis(600));
              }
            }
          } else {
            settle_grace_deadline = None;
          }
        }
      }
      Ok(Some(Ok(Message::Ping(p)))) => {
        last_activity = Instant::now();
        let _ = ws.send(Message::Pong(p)).await;
      }
      Ok(Some(Ok(Message::Pong(_)))) => {
        last_activity = Instant::now();
        continue;
      }
      Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
      Ok(Some(Ok(_))) => continue,
      Ok(Some(Err(_))) => break,
      Err(_) => {
        if settle_grace_deadline.is_some() {
          break;
        }
        if last_activity.elapsed() >= Duration::from_secs(90) {
          break;
        }
      }
    }
  }

  let _ = ws.close(None).await;

  let text = acc.combined_text();
  if text.is_empty() && acc.attachments.is_empty() {
    if let Some(err) = acc.error_msg {
      return ProtocolOutcome::FallbackWebView(err);
    }
    eprintln!(
      "[cue-ws] empty reply for session={} user_acked={} seen_running={} settled={}",
      session_uid, acc.user_msg_acked, acc.seen_running, acc.settled
    );
    return ProtocolOutcome::FallbackWebView("Cue 未返回有效回复".to_string());
  }

  // Terminal error with partial payload: never report Ok to group
  // chat (see `cue_terminal_error_partial`); the marker + receipt
  // persisted at the checkpoint stay put for read-only sync.
  if cue_terminal_error_partial(acc.settled, acc.error_msg.as_deref(), group_checkpoint) {
    let err = acc
      .error_msg
      .clone()
      .unwrap_or_else(|| "Cue 任务运行出错".to_string());
    return ProtocolOutcome::FallbackWebView(format!(
      "{err}；原请求可能已提交，请点击「同步回复」拉取原请求结果或等待自动同步，不要重发"
    ));
  }
  let complete = cue_send_is_complete(acc.settled, acc.error_msg.as_deref());

  let last_event_id = acc.last_event_id.clone();
  let assistant_remote_ids = acc.assistant_msg_ids.clone();
  let assistant_remote_id = assistant_remote_ids.last().cloned();
  let media = convert_attachments_to_media(proxy_url, cookie_header, &text, acc.attachments).await;

  ProtocolOutcome::Ok(CueSendResult {
    reply: ProtocolReply {
      text,
      media,
      thread_url: Some(thread_url),
    },
    last_event_id,
    user_remote_id: acc.expected_user_msg_id,
    assistant_remote_id,
    assistant_remote_ids,
    complete,
  })
}

/// Terminal `messageStatus` values for a chat segment. 真机未知项：
/// only `pending` is observed in the wild so far; these are the
/// unambiguous failure spellings, trusted only on the history-sync
/// path (`collect_failed`), never on direct import / listener.
fn cue_message_status_is_terminal_failure(status: &str) -> bool {
  matches!(
    status.trim().to_ascii_lowercase().as_str(),
    "failed" | "error" | "cancelled" | "canceled" | "timeout" | "timed_out" | "aborted"
  )
}

fn scan_session_view_node(
  node: &Value,
  msgs: &mut BTreeMap<String, CueRemoteMessage>,
  latest_event_id: &mut Option<String>,
  latest_ts: &mut u64,
  pending_parent: bool,
  pending_chat: &mut Vec<(String, u64)>,
  failed_chat: &mut Vec<(String, u64, String)>,
  collect_failed: bool,
) {
  match node {
    Value::Array(arr) => {
      for item in arr {
        scan_session_view_node(
          item,
          msgs,
          latest_event_id,
          latest_ts,
          pending_parent,
          pending_chat,
          failed_chat,
          collect_failed,
        );
      }
    }
    Value::Object(map) => {
      let msg_status = map
        .get("messageStatus")
        .and_then(|v| v.as_str())
        .unwrap_or("");
      let is_pending = pending_parent || msg_status == "pending";
      let is_failed = collect_failed
        && !is_pending
        && cue_message_status_is_terminal_failure(msg_status);
      let ev_type = map.get("type").and_then(|v| v.as_str()).unwrap_or("");
      let ev_ts = map.get("timestamp").and_then(|v| v.as_u64()).unwrap_or(0);
      if let Some(id) = map
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        if ev_type != "chatDelta" && ev_ts >= *latest_ts && ev_type != "" {
          *latest_ts = ev_ts;
          *latest_event_id = Some(id.to_string());
        }
      }
      if ev_type == "chat" && is_pending {
        // Still-generating segment: excluded from the message list
        // (existing behavior), but recorded so history sync can tell
        // "reply in progress" apart from "reply finished".
        if let Some(id) = map
          .get("id")
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          pending_chat.push((id.to_string(), ev_ts));
        }
      }
      if ev_type == "chat" && is_failed {
        // Explicit terminal failure: excluded from the message
        // list (its partial content must not be frozen as a
        // completed reply) and recorded so history sync can
        // surface a real failure instead of retrying forever.
        if let Some(id) = map
          .get("id")
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          failed_chat.push((id.to_string(), ev_ts, msg_status.trim().to_string()));
        }
      }
      if ev_type == "chat" && !is_pending && !is_failed {
        let sender = map.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        let role = if sender == "user" {
          Some("user")
        } else if sender == "assistant" {
          Some("assistant")
        } else {
          None
        };
        let hidden = map.get("noRender").and_then(|v| v.as_bool()).unwrap_or(false)
          || map.get("userCanceled").and_then(|v| v.as_bool()).unwrap_or(false);
        if let (Some(role_str), Some(id)) = (
          role,
          map
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        ) {
          if !hidden {
            let content = extract_event_content(map);
            let attachments = extract_event_attachments(map);
            if !content.trim().is_empty() || !attachments.is_empty() {
              let replace = match msgs.get(id) {
                None => true,
                Some(prev) => {
                  content.len() > prev.content.len()
                    || attachments.len() > prev.attachments.len()
                    || ev_ts > prev.created_at_ms
                }
              };
              if replace {
                msgs.insert(
                  id.to_string(),
                  CueRemoteMessage {
                    id: id.to_string(),
                    role: role_str.to_string(),
                    content,
                    created_at_ms: ev_ts,
                    attachments,
                  },
                );
              }
            }
          }
        }
      }
      for (k, v) in map {
        if k == "turns" || k == "events" || k == "event" || k == "blocks" || k == "items" || k == "page" || k == "result" || k == "results" {
          scan_session_view_node(
            v,
            msgs,
            latest_event_id,
            latest_ts,
            is_pending,
            pending_chat,
            failed_chat,
            collect_failed,
          );
        }
      }
    }
    _ => {}
  }
}

pub fn parse_session_view_messages(root: &Value) -> (Vec<CueRemoteMessage>, Option<String>) {
  let (list, latest_event_id, _pending) = parse_session_view_full(root);
  (list, latest_event_id)
}

/// Like `parse_session_view_messages`, plus the (id, timestamp) of
/// chat segments still marked pending (generating) in the payload.
pub fn parse_session_view_full(
  root: &Value,
) -> (Vec<CueRemoteMessage>, Option<String>, Vec<(String, u64)>) {
  let (list, latest_event_id, _latest_ts, pending_chat) =
    parse_session_view_full_with_latest_ts(root);
  (list, latest_event_id, pending_chat)
}

fn parse_session_view_full_with_latest_ts(
  root: &Value,
) -> (Vec<CueRemoteMessage>, Option<String>, u64, Vec<(String, u64)>) {
  let (list, latest_event_id, latest_ts, pending_chat, _failed_chat) =
    parse_session_view_full_with_latest_ts_ex(root, false);
  (list, latest_event_id, latest_ts, pending_chat)
}

/// Like `parse_session_view_full_with_latest_ts`, plus the
/// (id, timestamp, status) of chat segments carrying an explicit
/// terminal-failure `messageStatus`. Only the history-sync path
/// passes `collect_failed = true`; direct import and the listener
/// keep the legacy behavior (failed segments with content are
/// ordinary messages there).
fn parse_session_view_full_with_latest_ts_ex(
  root: &Value,
  collect_failed: bool,
) -> (
  Vec<CueRemoteMessage>,
  Option<String>,
  u64,
  Vec<(String, u64)>,
  Vec<(String, u64, String)>,
) {
  let mut by_id: BTreeMap<String, CueRemoteMessage> = BTreeMap::new();
  let mut latest_event_id: Option<String> = None;
  let mut latest_ts: u64 = 0;
  let mut pending_chat: Vec<(String, u64)> = Vec::new();
  let mut failed_chat: Vec<(String, u64, String)> = Vec::new();
  scan_session_view_node(
    root,
    &mut by_id,
    &mut latest_event_id,
    &mut latest_ts,
    false,
    &mut pending_chat,
    &mut failed_chat,
    collect_failed,
  );
  let mut list: Vec<CueRemoteMessage> = by_id.into_values().collect();
  list.sort_by(|a, b| {
    a.created_at_ms
      .cmp(&b.created_at_ms)
      .then_with(|| a.id.cmp(&b.id))
  });
  (list, latest_event_id, latest_ts, pending_chat, failed_chat)
}

/// Union one layout's messages into the accumulator, deduped by id.
/// The same segment can appear in both layouts with different
/// completeness (one truncated, one carrying the attachments), so
/// keep the longer content, union the attachments, and keep a real
/// timestamp over a missing (0) one instead of letting whichever
/// layout came last win wholesale.
pub(crate) fn union_cue_layout_messages(
  by_id: &mut BTreeMap<String, CueRemoteMessage>,
  msgs: Vec<CueRemoteMessage>,
) {
  for msg in msgs {
    match by_id.get_mut(&msg.id) {
      None => {
        by_id.insert(msg.id.clone(), msg);
      }
      Some(prev) => {
        if msg.content.len() > prev.content.len() {
          prev.content = msg.content;
        }
        for att in msg.attachments {
          if !prev.attachments.contains(&att) {
            prev.attachments.push(att);
          }
        }
        if prev.created_at_ms == 0 {
          prev.created_at_ms = msg.created_at_ms;
        }
      }
    }
  }
}

/// Union pending segments from both layouts, deduped by id, keeping
/// the largest timestamp seen (a layout missing the timestamp
/// reports 0 and must not erase the real one).
pub(crate) fn union_cue_pending_chat(
  pending_chat: &mut Vec<(String, u64)>,
  pending: Vec<(String, u64)>,
) {
  for (id, ts) in pending {
    match pending_chat.iter_mut().find(|(pid, _)| *pid == id) {
      Some((_, prev_ts)) => *prev_ts = (*prev_ts).max(ts),
      None => pending_chat.push((id, ts)),
    }
  }
}

/// Union terminal-failure segments from both layouts, deduped by
/// id, keeping the largest timestamp seen (same rule as pending).
pub(crate) fn union_cue_failed_chat(
  failed_chat: &mut Vec<(String, u64, String)>,
  failed: Vec<(String, u64, String)>,
) {
  for (id, ts, status) in failed {
    match failed_chat.iter_mut().find(|(fid, _, _)| *fid == id) {
      Some((_, prev_ts, _)) => *prev_ts = (*prev_ts).max(ts),
      None => failed_chat.push((id, ts, status)),
    }
  }
}

/// Keep the newest (by event timestamp) latest-event id across
/// layouts: a truncated second layout must not move the watcher
/// replay cursor backwards.
pub(crate) fn pick_latest_cue_event(
  current: &mut Option<(String, u64)>,
  candidate: Option<String>,
  candidate_ts: u64,
) {
  let Some(candidate) = candidate.filter(|id| !id.trim().is_empty()) else {
    return;
  };
  let replace = match current {
    None => true,
    Some((_, ts)) => candidate_ts >= *ts,
  };
  if replace {
    *current = Some((candidate, candidate_ts));
  }
}

pub async fn fetch_session_messages(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  bound_thread_url: Option<&str>,
) -> ProtocolOutcome<(String, String, Vec<CueRemoteMessage>, Option<String>)> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let (session_uid, thread_url) =
    match resolve_session_uid(&client, cookie_header, token.as_deref(), bound_thread_url).await {
      ProtocolOutcome::Ok(pair) => pair,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };

  // Always fetch BOTH layouts and union by id: either layout alone
  // can truncate a multi-segment reply, and returning the first
  // non-empty layout silently drops the segments only the other
  // layout carries. A layout failure only fails the fetch when no
  // layout succeeded.
  let mut by_id: BTreeMap<String, CueRemoteMessage> = BTreeMap::new();
  let mut latest_event: Option<(String, u64)> = None;
  let mut any_success = false;
  let mut auth_err: Option<String> = None;
  let mut last_err = None;
  for suffix in ["&layout=events", ""] {
    let url = format!(
      "{CUE_API_ORIGIN}/api/chat/getSessionView?sessionId={session_uid}&type=private{suffix}"
    );
    let resp = match client
      .get(&url)
      .headers(cue_rpc_headers(cookie_header, token.as_deref()))
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => {
        last_err = Some(format!("Cue 会话拉取失败: {e}"));
        continue;
      }
    };
    let status = resp.status();
    if classify_cue_rpc_http(status.as_u16(), "") == CueAuthClass::NeedsAuth {
      // Still try the other layout; only surface NeedsAuth when
      // neither layout succeeded (one success proves auth is fine).
      auth_err = Some(format!("Cue 登录已失效 (HTTP {})", status.as_u16()));
      continue;
    }
    if status.as_u16() == 403 {
      // Blocked / permission, not logout: try the next layout, then
      // surface Fallback (never NeedsAuth) if both are blocked.
      last_err = Some(
        "Cue getSessionView 被拦截或无权限（HTTP 403），未判定登录过期".to_string(),
      );
      continue;
    }
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
      last_err = Some(format!("Cue getSessionView HTTP {}", status.as_u16()));
      continue;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
      last_err = Some("Cue getSessionView JSON 无效".to_string());
      continue;
    };
    any_success = true;
    let (msgs, latest_event_id, latest_ts, _pending) =
      parse_session_view_full_with_latest_ts(&parsed);
    pick_latest_cue_event(&mut latest_event, latest_event_id, latest_ts);
    union_cue_layout_messages(&mut by_id, msgs);
  }
  if any_success {
    let mut list: Vec<CueRemoteMessage> = by_id.into_values().collect();
    list.sort_by(|a, b| {
      a.created_at_ms
        .cmp(&b.created_at_ms)
        .then_with(|| a.id.cmp(&b.id))
    });
    return ProtocolOutcome::Ok((
      session_uid,
      thread_url,
      list,
      latest_event.map(|(id, _)| id),
    ));
  }
  if let Some(err) = auth_err {
    return ProtocolOutcome::NeedsAuth(err);
  }
  ProtocolOutcome::FallbackWebView(last_err.unwrap_or_else(|| "Cue getSessionView 请求失败".to_string()))
}

/// Outcome of a read-only Cue history sync for one submitted turn.
#[derive(Debug)]
pub enum CueHistorySyncOutcome {
  Completed(CueHistoryReply),
  /// Reply not complete yet (anchor not in history yet, no assistant
  /// segment yet, a segment is still pending, the segment signature
  /// has not settled across a re-pull, or the history pull itself
  /// hit a transient failure: network jitter, timeout, 403 block,
  /// 429, 5xx, unparseable body, or only one of the two layouts
  /// could be pulled). Caller surfaces this with the
  /// `sync_not_ready:` prefix for auto-retry and keeps the receipt.
  NotReady(String),
  /// Conclusive failure only: auth expiry, session gone, explicit
  /// terminal-failure segment status, unusable receipt.
  Failed(String),
}

#[derive(Debug)]
pub struct CueHistoryReply {
  pub text: String,
  pub media: Vec<GroupMediaAttachment>,
  /// Every assistant segment id of this turn, in history order.
  pub assistant_remote_ids: Vec<String>,
  pub latest_event_id: Option<String>,
}

/// Result of matching one submitted turn in a history snapshot.
/// `Segments` is only a candidate completion: the sync path still
/// applies the settle gate (signature unchanged across a re-pull)
/// before claiming `Completed`, because the history payload has
/// no explicit finished flag -- absence of a pending segment alone
/// does not prove the last segment stopped growing.
#[derive(Debug)]
enum CueTurnMatch {
  Segments(Vec<CueRemoteMessage>),
  NotReady(String),
  Failed(String),
}

/// Whether a pending/failed status entry belongs to the anchored
/// turn's window. The turn ends at the next user message: an entry
/// from the NEXT turn must not block/fail this (already complete)
/// turn. Boundary cases:
/// - ts == 0 (timestamp missing in the payload): its turn cannot be
///   proven, so it counts -- treating 0 as "before the anchor"
///   leaked a premature completion with partial segments.
/// - the entry id already has a completed copy in the unioned
///   messages (one layout stale, the other settled): it no longer
///   counts, whatever its timestamp (dual-layout union invariant).
fn cue_status_entry_in_turn_window(
  msgs: &[CueRemoteMessage],
  id: &str,
  ts: u64,
  anchor_ts: u64,
  next_user_ts: Option<u64>,
) -> bool {
  if msgs.iter().any(|m| m.id == id) {
    return false;
  }
  if ts == 0 {
    return true;
  }
  if ts < anchor_ts {
    return false;
  }
  match next_user_ts {
    // At/before the next user message it can still belong to this
    // turn (next prompt sent while this reply generates, or
    // same-millisecond placeholder); strictly after it is the
    // next turn's. A next-user ts of 0 proves nothing, so count it.
    Some(next_ts) if next_ts > 0 => ts <= next_ts,
    _ => true,
  }
}

/// Pure turn matcher: anchor on the client user_message id, collect
/// the assistant segments after it up to the next user message.
/// Strictly by id -- never falls back to prompt/content matching, so
/// a repeated identical prompt can never pull the wrong turn.
fn match_cue_history_turn_outcome(
  msgs: &[CueRemoteMessage],
  pending_chat: &[(String, u64)],
  failed_chat: &[(String, u64, String)],
  user_msg_id: &str,
) -> CueTurnMatch {
  let Some(anchor) = msgs
    .iter()
    .position(|m| m.role == "user" && m.id == user_msg_id)
  else {
    return CueTurnMatch::NotReady("回复还在生成中，稍后自动同步".to_string());
  };
  let anchor_ts = msgs[anchor].created_at_ms;
  let next_user_ts = msgs[anchor + 1..]
    .iter()
    .find(|m| m.role == "user")
    .map(|m| m.created_at_ms);
  // A pending segment inside this turn's window means generation
  // is still running; segments already visible may only be
  // intermediate. Checked before terminal failure: while another
  // segment is still generating, a failed sibling may yet be
  // superseded, so stay NotReady and let the next round decide.
  if pending_chat.iter().any(|(id, ts)| {
    cue_status_entry_in_turn_window(msgs, id, *ts, anchor_ts, next_user_ts)
  }) {
    return CueTurnMatch::NotReady("回复还在生成中，稍后自动同步".to_string());
  }
  // Explicit terminal failure inside the window (and no completed
  // copy in either layout): a real failure, not a retry candidate.
  if let Some((_, _, status)) = failed_chat.iter().find(|(id, ts, _)| {
    cue_status_entry_in_turn_window(msgs, id, *ts, anchor_ts, next_user_ts)
  }) {
    return CueTurnMatch::Failed(format!(
      "Cue 回复生成失败（状态 {status}），请前往原会话查看"
    ));
  }
  let mut segments = Vec::new();
  for msg in &msgs[anchor + 1..] {
    if msg.role == "user" {
      break;
    }
    if msg.role == "assistant" {
      segments.push(msg.clone());
    }
  }
  if segments.is_empty() {
    return CueTurnMatch::NotReady("回复还在生成中，稍后自动同步".to_string());
  }
  // Placeholder-only segments (no text, no attachments) are a
  // partial, never a completion.
  if segments
    .iter()
    .all(|seg| seg.content.trim().is_empty() && seg.attachments.is_empty())
  {
    return CueTurnMatch::NotReady("回复还在生成中，稍后自动同步".to_string());
  }
  CueTurnMatch::Segments(segments)
}

/// Legacy wrapper keeping the original signature for existing
/// callers/tests; the sync path uses the outcome form so a
/// terminal failure is not flattened into NotReady.
pub fn match_cue_history_turn(
  msgs: &[CueRemoteMessage],
  pending_chat: &[(String, u64)],
  user_msg_id: &str,
) -> Result<Vec<CueRemoteMessage>, String> {
  match match_cue_history_turn_outcome(msgs, pending_chat, &[], user_msg_id) {
    CueTurnMatch::Segments(segments) => Ok(segments),
    CueTurnMatch::NotReady(reason) | CueTurnMatch::Failed(reason) => Err(reason),
  }
}

/// Segment signature for the settle gate: ids in order, full
/// content, attachments and timestamps. Any growth, new segment
/// or attachment change across the re-pull changes the signature.
type CueTurnSignature = Vec<(
  String,
  String,
  Vec<(String, Option<String>, Option<String>)>,
  u64,
)>;

fn cue_turn_signature(segments: &[CueRemoteMessage]) -> CueTurnSignature {
  segments
    .iter()
    .map(|seg| {
      (
        seg.id.clone(),
        seg.content.clone(),
        seg.attachments.clone(),
        seg.created_at_ms,
      )
    })
    .collect()
}

/// Settle decision for the second snapshot: completion is claimed
/// only when the segment signature is byte-identical to the first
/// snapshot (and the second match itself is not pending/failed).
/// A changed signature means the reply was still generating when
/// first pulled -- stay NotReady for the next auto-retry round
/// instead of freezing a partial as Done. With no generating
/// signal at all this is one bounded re-pull, so a finished long
/// task is not held back beyond it.
fn cue_settle_decision(
  first_signature: &CueTurnSignature,
  second: CueTurnMatch,
) -> CueTurnMatch {
  match second {
    CueTurnMatch::Segments(segments) => {
      if &cue_turn_signature(&segments) == first_signature {
        CueTurnMatch::Segments(segments)
      } else {
        CueTurnMatch::NotReady("回复还在生成中，稍后自动同步".to_string())
      }
    }
    other => other,
  }
}

/// Classification of a non-2xx getSessionView response for the
/// sync path. Only 401 conclusively proves auth expiry; a 403
/// block, 408/425, 429 and 5xx are transient; 404/410 (session
/// gone) and other 4xx are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CueSyncHttpClass {
  Auth,
  Transient,
  Terminal,
}

fn classify_cue_sync_http(status: u16) -> CueSyncHttpClass {
  if status == 401 {
    CueSyncHttpClass::Auth
  } else if matches!(status, 403 | 408 | 425 | 429) || status >= 500 {
    CueSyncHttpClass::Transient
  } else {
    CueSyncHttpClass::Terminal
  }
}

/// Aggregate outcome when neither layout could be pulled. Auth
/// expiry is conclusive; a terminal error is conclusive only when
/// no layout failed transiently (a transiently-failed layout might
/// still hold the session); anything else stays NotReady so the
/// auto-retry chain does not break on network jitter.
fn cue_sync_no_success_outcome(
  auth_err: Option<String>,
  transient_err: Option<String>,
  terminal_err: Option<String>,
) -> CueHistorySyncOutcome {
  if let Some(err) = auth_err {
    return CueHistorySyncOutcome::Failed(err);
  }
  if transient_err.is_none() {
    if let Some(err) = terminal_err {
      return CueHistorySyncOutcome::Failed(err);
    }
  }
  let detail = transient_err
    .or(terminal_err)
    .unwrap_or_else(|| "Cue getSessionView 请求失败".to_string());
  CueHistorySyncOutcome::NotReady(format!(
    "暂时无法拉取 Cue 会话记录（{detail}），稍后自动同步"
  ))
}

struct CueSyncSnapshot {
  list: Vec<CueRemoteMessage>,
  pending_chat: Vec<(String, u64)>,
  failed_chat: Vec<(String, u64, String)>,
  latest_event_id: Option<String>,
  /// One layout succeeded but the other failed transiently, so
  /// segment completeness is unproven this round: a candidate
  /// completion (or terminal failure, whose settled copy may sit
  /// in the missing layout) must not be claimed yet. An auth or
  /// terminal error on the other layout does not set this: the
  /// successful layout proves auth, and a permanently-gone layout
  /// keeps the legacy any-layout fallback.
  incomplete_transient: bool,
}

/// One read-only getSessionView snapshot for the sync path:
/// fetches BOTH layouts and unions by id (the events layout can
/// truncate a multi-segment reply), collecting pending and
/// terminal-failure segments. Never resends.
async fn fetch_cue_sync_snapshot(
  client: &reqwest::Client,
  cookie_header: &str,
  token: Option<&str>,
  session_uid: &str,
) -> Result<CueSyncSnapshot, CueHistorySyncOutcome> {
  let mut by_id: BTreeMap<String, CueRemoteMessage> = BTreeMap::new();
  let mut pending_chat: Vec<(String, u64)> = Vec::new();
  let mut failed_chat: Vec<(String, u64, String)> = Vec::new();
  let mut latest_event: Option<(String, u64)> = None;
  let mut any_success = false;
  let mut auth_err: Option<String> = None;
  let mut transient_err: Option<String> = None;
  let mut terminal_err: Option<String> = None;
  for suffix in ["&layout=events", ""] {
    let url = format!(
      "{CUE_API_ORIGIN}/api/chat/getSessionView?sessionId={session_uid}&type=private{suffix}"
    );
    let resp = match client
      .get(&url)
      .headers(cue_rpc_headers(cookie_header, token))
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => {
        transient_err = Some(format!("Cue 会话拉取失败: {e}"));
        continue;
      }
    };
    let status = resp.status();
    if !status.is_success() {
      match classify_cue_sync_http(status.as_u16()) {
        CueSyncHttpClass::Auth => {
          // Still try the other layout; only surface the auth
          // failure when neither layout succeeded (one success
          // proves auth is fine).
          auth_err = Some(format!("Cue 登录已失效 (HTTP {})", status.as_u16()));
        }
        CueSyncHttpClass::Transient if status.as_u16() == 403 => {
          transient_err = Some(
            "Cue getSessionView 被拦截或无权限（HTTP 403），未判定登录过期".to_string(),
          );
        }
        CueSyncHttpClass::Transient => {
          transient_err = Some(format!("Cue getSessionView HTTP {}", status.as_u16()));
        }
        CueSyncHttpClass::Terminal if matches!(status.as_u16(), 404 | 410) => {
          terminal_err = Some(format!(
            "原 Cue 会话不存在或已被删除（HTTP {}），无法同步回复，请前往原会话查看",
            status.as_u16()
          ));
        }
        CueSyncHttpClass::Terminal => {
          terminal_err = Some(format!("Cue getSessionView HTTP {}", status.as_u16()));
        }
      }
      continue;
    }
    let text = match resp.text().await {
      Ok(t) => t,
      Err(e) => {
        transient_err = Some(format!("Cue 会话拉取失败: {e}"));
        continue;
      }
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&text) else {
      transient_err = Some("Cue getSessionView JSON 无效".to_string());
      continue;
    };
    any_success = true;
    let (msgs, latest, latest_ts, pending, failed) =
      parse_session_view_full_with_latest_ts_ex(&parsed, true);
    pick_latest_cue_event(&mut latest_event, latest, latest_ts);
    union_cue_pending_chat(&mut pending_chat, pending);
    union_cue_failed_chat(&mut failed_chat, failed);
    union_cue_layout_messages(&mut by_id, msgs);
    // Never early-exit on a first-layout match: the events layout
    // can match the anchor with only the first segment(s) while
    // the remaining segments exist only in the other layout, so
    // always fetch both and match on the union.
  }
  if !any_success {
    return Err(cue_sync_no_success_outcome(
      auth_err,
      transient_err,
      terminal_err,
    ));
  }
  let mut list: Vec<CueRemoteMessage> = by_id.into_values().collect();
  list.sort_by(|a, b| {
    a.created_at_ms
      .cmp(&b.created_at_ms)
      .then_with(|| a.id.cmp(&b.id))
  });
  Ok(CueSyncSnapshot {
    list,
    pending_chat,
    failed_chat,
    latest_event_id: latest_event.map(|(id, _)| id),
    incomplete_transient: transient_err.is_some(),
  })
}

/// Read-only recovery of a submitted Cue turn from getSessionView,
/// anchored on the persisted receipt. Never resends.
///
/// Completion gate: a candidate segment set (anchor matched, no
/// pending segment in the turn window, no terminal failure) is
/// claimed only after a settle re-pull 2.5s later (mirroring the
/// Hark content-settle) whose segment signature is unchanged --
/// the history payload carries no explicit finished flag, so a
/// first pull can catch the last segment still growing or a
/// further segment not yet visible. Any change, a newly pending
/// segment, a transient pull failure, or a one-layout-only
/// snapshot stays `NotReady` for the frontend auto-retry; the
/// receipt is kept and no partial is frozen as Done. 真机未知项：
/// a generation pause longer than the settle window with no
/// pending segment and no text change (e.g. deep thinking between
/// segments) cannot be told apart from completion this way.
pub async fn sync_cue_reply_from_history(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  receipt: &CueReceipt,
) -> CueHistorySyncOutcome {
  if cookie_header.trim().is_empty() {
    return CueHistorySyncOutcome::Failed("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return CueHistorySyncOutcome::Failed(e),
  };
  let first = match fetch_cue_sync_snapshot(
    &client,
    cookie_header,
    token.as_deref(),
    &receipt.session_uid,
  )
  .await
  {
    Ok(snapshot) => snapshot,
    Err(outcome) => return outcome,
  };
  let first_segments = match match_cue_history_turn_outcome(
    &first.list,
    &first.pending_chat,
    &first.failed_chat,
    &receipt.user_msg_id,
  ) {
    CueTurnMatch::Segments(segments) => segments,
    CueTurnMatch::NotReady(reason) => return CueHistorySyncOutcome::NotReady(reason),
    CueTurnMatch::Failed(reason) => {
      // A settled copy may sit in the transiently-failed layout;
      // only a complete snapshot proves the failure is terminal.
      if first.incomplete_transient {
        return CueHistorySyncOutcome::NotReady(
          "暂时只拉到部分 Cue 会话记录，稍后自动同步".to_string(),
        );
      }
      return CueHistorySyncOutcome::Failed(reason);
    }
  };
  if first.incomplete_transient {
    return CueHistorySyncOutcome::NotReady(
      "暂时只拉到部分 Cue 会话记录，稍后自动同步".to_string(),
    );
  }
  let signature = cue_turn_signature(&first_segments);
  tokio::time::sleep(Duration::from_millis(2_500)).await;
  let second = match fetch_cue_sync_snapshot(
    &client,
    cookie_header,
    token.as_deref(),
    &receipt.session_uid,
  )
  .await
  {
    Ok(snapshot) => snapshot,
    Err(outcome) => return outcome,
  };
  let segments = match cue_settle_decision(
    &signature,
    match_cue_history_turn_outcome(
      &second.list,
      &second.pending_chat,
      &second.failed_chat,
      &receipt.user_msg_id,
    ),
  ) {
    CueTurnMatch::Segments(segments) => {
      if second.incomplete_transient {
        return CueHistorySyncOutcome::NotReady(
          "暂时只拉到部分 Cue 会话记录，稍后自动同步".to_string(),
        );
      }
      segments
    }
    CueTurnMatch::NotReady(reason) => return CueHistorySyncOutcome::NotReady(reason),
    CueTurnMatch::Failed(reason) => {
      if second.incomplete_transient {
        return CueHistorySyncOutcome::NotReady(
          "暂时只拉到部分 Cue 会话记录，稍后自动同步".to_string(),
        );
      }
      return CueHistorySyncOutcome::Failed(reason);
    }
  };
  let text = segments
    .iter()
    .map(|seg| seg.content.trim())
    .filter(|seg| !seg.is_empty())
    .collect::<Vec<_>>()
    .join("\n\n");
  let attachments: Vec<(String, Option<String>, Option<String>)> = segments
    .iter()
    .flat_map(|seg| seg.attachments.iter().cloned())
    .collect();
  let assistant_remote_ids = segments.iter().map(|seg| seg.id.clone()).collect();
  let media = convert_attachments_to_media(proxy_url, cookie_header, &text, attachments).await;
  if text.trim().is_empty() && media.is_empty() {
    return CueHistorySyncOutcome::NotReady("回复还在生成中，稍后自动同步".to_string());
  }
  CueHistorySyncOutcome::Completed(CueHistoryReply {
    text,
    media,
    assistant_remote_ids,
    latest_event_id: second.latest_event_id,
  })
}

#[allow(dead_code)]
pub enum CueListenerOutcome {
  Stopped,
  NeedsAuth(String),
  Disconnected(String),
}

/// Dual-channel dedup for the session listener. The same assistant
/// reply can surface twice under different ids: once as a direct
/// `chat` event (scanned from the frame) and once as the settled
/// delta stream (keyed by delta targetEventId). Id-only dedup lets
/// both through and the merge layer then shows two bubbles, so an
/// identical trimmed content emitted under another id within a short
/// window is suppressed. The window is bounded so a genuinely
/// repeated identical reply in a later turn still goes through, and
/// a later copy carrying more attachments than the first is not
/// suppressed (the settled stream has none, the chat event may).
#[derive(Default)]
pub(crate) struct CueListenerDedup {
  /// id -> (content len, attachment count) last emitted for that id.
  by_id: std::collections::HashMap<String, (usize, usize)>,
  /// content hash -> (emitted_at_ms, attachment count, id).
  by_content: std::collections::HashMap<u64, (u64, usize, String)>,
}

const CUE_LISTENER_CONTENT_DEDUP_WINDOW_MS: u64 = 60_000;

impl CueListenerDedup {
  fn content_hash(content: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    content.trim().hash(&mut hasher);
    hasher.finish()
  }

  fn content_seen_under_other_id(
    &self,
    id: &str,
    content: &str,
    attachment_count: usize,
    now_ms: u64,
  ) -> bool {
    if content.trim().is_empty() {
      return false;
    }
    match self.by_content.get(&Self::content_hash(content)) {
      Some((emitted_at, prev_attachments, prev_id)) => {
        prev_id != id
          && now_ms.saturating_sub(*emitted_at) <= CUE_LISTENER_CONTENT_DEDUP_WINDOW_MS
          && attachment_count <= *prev_attachments
      }
      None => false,
    }
  }

  fn record(&mut self, id: &str, content: &str, attachment_count: usize, now_ms: u64) {
    self
      .by_id
      .insert(id.to_string(), (content.trim().len(), attachment_count));
    if !content.trim().is_empty() {
      self.by_content.insert(
        Self::content_hash(content),
        (now_ms, attachment_count, id.to_string()),
      );
      // Bound growth on long-lived listeners; entries past the
      // window can never suppress anything again.
      if self.by_content.len() > 512 {
        self.by_content.retain(|_, (emitted_at, _, _)| {
          now_ms.saturating_sub(*emitted_at) <= CUE_LISTENER_CONTENT_DEDUP_WINDOW_MS
        });
      }
    }
  }

  /// Direct `chat` channel: re-emit the same id when its content or
  /// attachments grew (merge updates the existing bubble by id).
  pub(crate) fn should_emit_direct(
    &mut self,
    id: &str,
    content: &str,
    attachment_count: usize,
    now_ms: u64,
  ) -> bool {
    let sig = (content.trim().len(), attachment_count);
    if self.by_id.get(id) == Some(&sig) {
      return false;
    }
    if self.content_seen_under_other_id(id, content, attachment_count, now_ms) {
      // Remember this id too so a repeat of the suppressed copy
      // stays suppressed even after the window lapses.
      self.by_id.insert(id.to_string(), sig);
      return false;
    }
    self.record(id, content, attachment_count, now_ms);
    true
  }

  /// Settled delta-stream channel: never re-emit an id the direct
  /// channel already delivered, and never emit content the direct
  /// channel just delivered under a different id.
  pub(crate) fn should_emit_settled(&mut self, id: &str, content: &str, now_ms: u64) -> bool {
    if self.by_id.contains_key(id) {
      return false;
    }
    if self.content_seen_under_other_id(id, content, 0, now_ms) {
      self
        .by_id
        .insert(id.to_string(), (content.trim().len(), 0));
      return false;
    }
    self.record(id, content, 0, now_ms);
    true
  }
}

pub async fn run_cue_session_listener(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  bound_thread_url: Option<&str>,
  last_remote_event_id: Option<&str>,
  mut cancel_rx: tokio::sync::watch::Receiver<bool>,
  event_tx: tokio::sync::mpsc::UnboundedSender<(String, Option<String>, Vec<CueRemoteMessage>)>,
) -> CueListenerOutcome {
  if cookie_header.trim().is_empty() {
    return CueListenerOutcome::NeedsAuth("缺少 Cue 登录 Cookie".to_string());
  }
  let token = extract_cue_token(cookie_header);
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return CueListenerOutcome::Disconnected(e),
  };

  let (session_uid, thread_url) =
    match resolve_session_uid(&client, cookie_header, token.as_deref(), bound_thread_url).await {
      ProtocolOutcome::Ok(pair) => pair,
      ProtocolOutcome::NeedsAuth(m) => return CueListenerOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => return CueListenerOutcome::Disconnected(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };

  let mut ws = match open_cue_socketio_ws(
    proxy_url,
    cookie_header,
    token.as_deref(),
    timezone,
    &session_uid,
    last_remote_event_id,
  )
  .await
  {
    ProtocolOutcome::Ok(s) => s,
    ProtocolOutcome::NeedsAuth(m) => return CueListenerOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return CueListenerOutcome::Disconnected(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let mut acc = CueStreamAccumulator::default();
  let mut listener_dedup = CueListenerDedup::default();
  let mut delta_ts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
  let mut last_activity = Instant::now();

  loop {
    if *cancel_rx.borrow() {
      let _ = ws.close(None).await;
      return CueListenerOutcome::Stopped;
    }
    tokio::select! {
      _ = cancel_rx.changed() => {
        if *cancel_rx.borrow() {
          let _ = ws.close(None).await;
          return CueListenerOutcome::Stopped;
        }
      }
      frame = tokio::time::timeout(Duration::from_secs(35), ws.next()) => {
        match frame {
          Ok(Some(Ok(Message::Text(t)))) => {
            last_activity = Instant::now();
            if t == "2" {
              let _ = ws.send(Message::Text("3".into())).await;
              continue;
            }
            if let Some(("message", payload)) = parse_socketio_event_payload(&t) {
              let mut direct_msgs: BTreeMap<String, CueRemoteMessage> = BTreeMap::new();
              let mut latest_id = acc.last_event_id.clone();
              let mut latest_ts = 0u64;
              if let Some(sid) = payload.get("sessionId").and_then(|v| v.as_str()) {
                if !sid.is_empty() && sid != session_uid {
                  continue;
                }
              }
              if let Some(ev) = payload.get("event").and_then(|v| v.as_object()) {
                if ev.get("type").and_then(|v| v.as_str()) == Some("chatDelta") {
                  if let (Some(tid), Some(ts)) = (
                    ev.get("targetEventId").and_then(|v| v.as_str()),
                    ev.get("timestamp").and_then(|v| v.as_u64()),
                  ) {
                    delta_ts.entry(tid.to_string()).or_insert(ts);
                  }
                }
              }
              acc.push_frame(&payload, &session_uid);
              if let Some(id) = acc.last_event_id.as_ref() {
                latest_id = Some(id.clone());
              }
              scan_session_view_node(
                &payload,
                &mut direct_msgs,
                &mut latest_id,
                &mut latest_ts,
                false,
                &mut Vec::new(),
                &mut Vec::new(),
                false,
              );

              let mut out_batch: Vec<CueRemoteMessage> = Vec::new();
              for (_, msg) in direct_msgs {
                if msg.role == "assistant"
                  && listener_dedup.should_emit_direct(
                    &msg.id,
                    &msg.content,
                    msg.attachments.len(),
                    now_ms(),
                  )
                {
                  out_batch.push(msg);
                }
              }
              if acc.settled {
                for id in &acc.active_order {
                  if id == "_default" {
                    continue;
                  }
                  if let Some(txt) = acc.streams.get(id) {
                    let clean = txt.trim();
                    if !clean.is_empty()
                      && listener_dedup.should_emit_settled(id, clean, now_ms())
                    {
                      out_batch.push(CueRemoteMessage {
                        id: id.clone(),
                        role: "assistant".to_string(),
                        content: clean.to_string(),
                        created_at_ms: delta_ts.get(id).copied().unwrap_or_else(now_ms),
                        attachments: Vec::new(),
                      });
                    }
                  }
                }
                acc.streams.clear();
                acc.active_order.clear();
                acc.settled = false;
              }
              if !out_batch.is_empty() {
                if event_tx.send((thread_url.clone(), latest_id, out_batch)).is_err() {
                  let _ = ws.close(None).await;
                  return CueListenerOutcome::Stopped;
                }
              }
            }
          }
          Ok(Some(Ok(Message::Ping(p)))) => {
            last_activity = Instant::now();
            let _ = ws.send(Message::Pong(p)).await;
          }
          Ok(Some(Ok(Message::Pong(_)))) => {
            last_activity = Instant::now();
          }
          Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
            return CueListenerOutcome::Disconnected("Cue WS 已关闭".to_string());
          }
          Ok(Some(Ok(_))) => {}
          Ok(Some(Err(e))) => {
            return CueListenerOutcome::Disconnected(format!("Cue WS 读取出错: {e}"));
          }
          Err(_) => {
            if last_activity.elapsed() >= Duration::from_secs(90) {
              let _ = ws.close(None).await;
              return CueListenerOutcome::Disconnected("Cue WS 心跳超时".to_string());
            }
          }
        }
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn auth_cue_permission_denied_is_not_logout() {
    assert_eq!(classify_cue_rpc_http(403, "permission_denied"), CueAuthClass::Blocked);
    assert_eq!(classify_cue_rpc_http(403, ""), CueAuthClass::Blocked);
    assert_eq!(classify_cue_rpc_http(401, ""), CueAuthClass::NeedsAuth);
    assert_eq!(
      classify_cue_rpc_http(400, "unauthenticated"),
      CueAuthClass::NeedsAuth
    );
    assert_eq!(classify_cue_rpc_http(200, ""), CueAuthClass::Ok);
  }

  #[test]
  fn cue_rpc_retry_only_for_readonly_methods() {
    for method in [
      "user.v1.UserService/UserInfo",
      "user.v1.UserService/GetAvailableCredits",
      "user.v1.UserService/GetFreeQuota",
      "agents.v1.AgentsService/ListAgentsV2",
    ] {
      assert!(cue_rpc_is_readonly_retryable(method), "{method}");
    }
    // Non-idempotent / unknown methods must never blind-retry.
    for method in [
      "user.v1.UserAuthPublicService/ExchangeTokenByCode",
      "agents.v1.AgentsService/InitManusAgent",
      "user.v1.UserService/Unknown",
      "",
    ] {
      assert!(!cue_rpc_is_readonly_retryable(method), "{method}");
    }
  }

  #[test]
  fn cue_transient_notice_stays_info_wording() {
    // Mirrors the frontend notice-kind wording guess: none of
    // these may appear, or the notice becomes a sticky error.
    for word in [
      "失败", "错误", "出错", "异常", "拒绝", "无法", "未能", "失效", "超时",
      "断开", "无响应", "failed", "error", "timeout", "HTTP 4", "HTTP 5",
    ] {
      assert!(
        !CUE_TRANSIENT_NOTICE.contains(word),
        "notice must not contain {word:?}"
      );
    }
  }


  #[test]
  fn extracts_session_id_cookie_and_uid_from_url() {
    assert_eq!(
      extract_cue_token("foo=1; cue_session_id=tok_cue%3D1; bar=2").as_deref(),
      Some("tok_cue=1")
    );
    assert_eq!(
      extract_cue_token("foo=1; session_id=tok_abc123; bar=2").as_deref(),
      Some("tok_abc123")
    );
    assert_eq!(
      extract_cue_callback_token(
        "cue://oauth/desktop-callback?token=tok_xyz&nonce=n123",
        Some("n123")
      )
      .unwrap(),
      "tok_xyz"
    );
    assert!(
      extract_cue_callback_token("cue://oauth/desktop-callback?token=tok_xyz&nonce=wrong", Some("n123")).is_err()
    );
    assert_eq!(
      extract_cue_token_from_input("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def").as_deref(),
      Some("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def")
    );
    assert_eq!(
      extract_session_uid_from_url("https://cue.im/chat/sess_987").as_deref(),
      Some("sess_987")
    );
    assert_eq!(
      extract_session_uid_from_url("sess_987").as_deref(),
      Some("sess_987")
    );
  }

  #[test]
  fn parses_socketio_message_and_accumulates_deltas() {
    let delta_pkt = r#"42["message",{"type":"event","sessionId":"s1","event":{"type":"chatDelta","id":"d1","targetEventId":"m1","sender":"assistant","delta":{"content":"Hello"}}}]"#;
    let (_, val1) = parse_socketio_event_payload(delta_pkt).unwrap();
    let delta_pkt2 = r#"42["message",{"type":"event","sessionId":"s1","event":{"type":"chatDelta","id":"d2","targetEventId":"m1","sender":"assistant","delta":{"content":" Cue"}}}]"#;
    let (_, val2) = parse_socketio_event_payload(delta_pkt2).unwrap();
    let done_pkt = r#"42["message",{"type":"event","sessionId":"s1","event":{"type":"statusUpdate","agentStatus":"stopped"}}]"#;
    let (_, val3) = parse_socketio_event_payload(done_pkt).unwrap();

    let mut acc = CueStreamAccumulator::default();
    assert!(acc.push_frame(&val1, "s1"));
    assert!(!acc.push_frame(&val1, "s1"));
    assert!(acc.push_frame(&val2, "s1"));
    assert_eq!(acc.combined_text(), "Hello Cue");
    assert!(acc.push_frame(&val3, "s1"));
    assert!(acc.settled);
  }

  #[test]
  fn cue_send_complete_requires_settled_without_error() {
    assert!(cue_send_is_complete(true, None));
    assert!(!cue_send_is_complete(false, None));
    assert!(!cue_send_is_complete(true, Some("boom")));
    assert!(!cue_send_is_complete(false, Some("boom")));
  }

  #[test]
  fn cue_terminal_error_partial_falls_back_only_for_group() {
    // Group send (checkpoint present): terminal error + partial
    // payload is Fallback, never Ok.
    assert!(cue_terminal_error_partial(true, Some("boom"), true));
    // Direct/side chat keeps the legacy Ok partial return.
    assert!(!cue_terminal_error_partial(true, Some("boom"), false));
    // Unsettled error is a partial signal (complete=false), not a
    // terminal-error Fallback.
    assert!(!cue_terminal_error_partial(false, Some("boom"), true));
    assert!(!cue_terminal_error_partial(true, None, true));
  }

  #[test]
  fn ignores_waiting_snapshot_and_stale_status_updates() {
    let mut acc = CueStreamAccumulator {
      expected_user_msg_id: Some("u1".to_string()),
      ..CueStreamAccumulator::default()
    };
    let ack = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": { "type": "chat", "id": "u1", "sender": "user", "timestamp": 2000, "content": "hi" }
    });
    assert!(!acc.push_frame(&ack, "s1"));
    assert!(acc.user_msg_acked);
    assert_eq!(acc.user_msg_ack_ts, Some(2000));

    let stale_stop = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": { "type": "statusUpdate", "id": "st0", "agentStatus": "stopped", "timestamp": 1500 }
    });
    assert!(!acc.push_frame(&stale_stop, "s1"));
    assert!(!acc.settled);

    let snapshot_stop = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": { "type": "statusUpdate", "id": "st1", "agentStatus": "stopped", "fromSnapshot": true, "timestamp": 2100 }
    });
    assert!(!acc.push_frame(&snapshot_stop, "s1"));
    assert!(!acc.settled);

    let waiting = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": { "type": "statusUpdate", "id": "st2", "agentStatus": "waiting", "timestamp": 2200 }
    });
    assert!(!acc.push_frame(&waiting, "s1"));
    assert!(!acc.settled);

    let notify = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": {
        "type": "eventsNotifyEventsAfter",
        "events": [
          { "type": "chat", "id": "a1", "sender": "assistant", "timestamp": 2300, "content": "详细结果已送达" }
        ]
      }
    });
    assert!(acc.push_frame(&notify, "s1"));
    assert_eq!(acc.combined_text(), "详细结果已送达");

    let real_stop = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": { "type": "statusUpdate", "id": "st3", "agentStatus": "stopped", "timestamp": 2400 }
    });
    assert!(acc.push_frame(&real_stop, "s1"));
    assert!(acc.settled);
    assert_eq!(acc.last_event_id.as_deref(), Some("st3"));
  }

  #[test]
  fn parses_session_view_events_and_turns_deduped_sorted() {
    let payload = serde_json::json!({
      "status": "ready",
      "events": [
        { "id": "m2", "type": "chat", "sender": "assistant", "timestamp": 200, "content": "还没完全整理完。" },
        { "id": "m2", "type": "chat", "sender": "assistant", "timestamp": 200, "content": "还没完全整理完。" },
        { "id": "m_hid", "type": "chat", "sender": "assistant", "timestamp": 250, "noRender": true, "content": "internal" },
        { "id": "m1", "type": "chat", "sender": "user", "timestamp": 100, "content": "看完了吗" }
      ],
      "turns": [
        {
          "events": [
            { "id": "m3", "type": "chat", "sender": "assistant", "timestamp": 300, "content": "整理完毕的详细结果" }
          ]
        }
      ]
    });
    let (msgs, latest) = parse_session_view_messages(&payload);
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0].id, "m1");
    assert_eq!(msgs[1].id, "m2");
    assert_eq!(msgs[2].id, "m3");
    assert_eq!(latest.as_deref(), Some("m3"));
  }

  #[test]
  fn parses_list_agents_v2_profiles() {
    let payload = serde_json::json!({
      "agents": [
        {
          "uid": "ag-research",
          "sessionUid": "sess-research",
          "name": "调研助手",
          "description": "负责深挖资料",
          "isManus": false
        },
        {
          "uid": "ag-manus",
          "sessionUid": "sess-manus",
          "name": "Manus 主角",
          "isManus": true
        },
        {
          "uid": "ag-empty",
          "sessionUid": "   ",
          "name": "无效"
        }
      ]
    });
    let list = parse_cue_agents_list(&payload);
    assert_eq!(list.len(), 2);
    assert!(list[0].is_manus);
    assert_eq!(list[0].agent_uid, "ag-manus");
    assert_eq!(list[1].agent_uid, "ag-research");
    assert_eq!(list[1].description.as_deref(), Some("负责深挖资料"));
  }

  #[test]
  fn ignores_replayed_history_before_user_msg_ack() {
    let mut acc = CueStreamAccumulator {
      expected_user_msg_id: Some("u_new".to_string()),
      send_started_ms: 50_000,
      ..CueStreamAccumulator::default()
    };

    // Snapshot / history replay pushed right after join_session("new_session") before user_msg ack
    let replay = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": {
        "type": "eventsNotifyEventsAfter",
        "events": [
          { "type": "chat", "id": "old_a1", "sender": "assistant", "timestamp": 10_000, "content": "历史回复 A" },
          { "type": "chat", "id": "old_a2", "sender": "assistant", "timestamp": 20_000, "content": "历史回复 B" },
          { "type": "statusUpdate", "id": "old_st", "agentStatus": "stopped", "timestamp": 20_001 }
        ]
      }
    });
    assert!(!acc.push_frame(&replay, "s1"));
    assert_eq!(acc.combined_text(), "");
    assert!(!acc.settled);
    assert!(acc.last_event_id.is_none());

    // Actual ack of newly sent user message
    let ack = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": { "type": "chat", "id": "u_new", "sender": "user", "timestamp": 50_100, "content": "你好" }
    });
    assert!(!acc.push_frame(&ack, "s1"));
    assert!(acc.user_msg_acked);

    // Current turn reply after ack
    let delta = serde_json::json!({
      "type": "event",
      "sessionId": "s1",
      "event": {
        "type": "chatDelta",
        "id": "d_new",
        "targetEventId": "a_new",
        "sender": "assistant",
        "timestamp": 50_200,
        "delta": { "content": "新角色当前回复" }
      }
    });
    assert!(acc.push_frame(&delta, "s1"));
    assert_eq!(acc.combined_text(), "新角色当前回复");
  }

  #[test]
  fn cue_cookie_origin_and_attachment_kind_classification() {
    assert!(cue_should_send_cookie("https://api.manus.im/files/img.png"));
    assert!(cue_should_send_cookie("https://cue.im/assets/a.png"));
    assert!(cue_should_send_cookie("https://files.cue.ai/a.png"));
    assert!(!cue_should_send_cookie("https://s3.amazonaws.com/bucket/a.png?X-Amz-Signature=123"));

    assert_eq!(
      classify_cue_attachment_kind("https://cdn.example.com/signed-blob-no-ext", None, None),
      "image"
    );
    assert_eq!(
      classify_cue_attachment_kind("https://cdn.example.com/report.pdf", Some("application/pdf"), Some("report.pdf")),
      "document"
    );
    assert_eq!(
      classify_cue_attachment_kind("https://cdn.example.com/clip.mp4", Some("video/mp4"), Some("clip.mp4")),
      "video"
    );
  }

  #[test]
  fn extracts_cue_token_from_login_success_url_and_intent_uri() {
    assert_eq!(
      extract_cue_token_from_input("https://cue.im/login-success?desktopAgents=1&token=tok_1234567890abcdef"),
      Some("tok_1234567890abcdef".to_string())
    );
    assert_eq!(
      extract_cue_token_from_input("https://cue.im/login-success#cue_session_id=sess_987654321"),
      Some("sess_987654321".to_string())
    );
    assert_eq!(
      extract_cue_token_from_input("https://cue.im/login-success?desktopAgents=1&agentsScheme=cue"),
      None
    );
    assert_eq!(
      extract_cue_token_from_input("intent://login?token=tok_intent_ok&nonce=n1#Intent;scheme=cue;end"),
      Some("tok_intent_ok".to_string())
    );
    assert_eq!(
      extract_cue_callback_credential(
        "cuedev://oauth/desktop-callback?token=tok_abc&nonce=n1",
        Some("n1")
      ),
      Ok(CueCallbackCredential::SessionToken("tok_abc".to_string()))
    );
    assert_eq!(
      extract_cue_callback_credential(
        "cuedev://oauth/desktop-callback?login_code=code_123",
        Some("n1")
      ),
      Ok(CueCallbackCredential::LoginCode("code_123".to_string()))
    );
    assert!(
      extract_cue_callback_credential(
        "cuedev://oauth/desktop-callback?login_code=code_123&nonce=wrong",
        Some("n1")
      )
      .is_err()
    );
    assert_eq!(
      extract_cue_callback_credential(
        "cue://oauth/desktop-callback#cue_session_id=frag_tok",
        None
      ),
      Ok(CueCallbackCredential::SessionToken("frag_tok".to_string()))
    );
  }

  #[test]
  fn formats_ws_handshake_409_error_with_body() {
    let resp = tokio_tungstenite::tungstenite::http::Response::builder()
      .status(409)
      .body(Some(b"session conflict".to_vec()))
      .unwrap();
    let err = tokio_tungstenite::tungstenite::Error::Http(resp);
    let (status, msg) = format_ws_handshake_error(&err);
    assert_eq!(status, Some(409));
    assert!(msg.contains("409 Conflict"));
    assert!(msg.contains("session conflict"));
  }

  #[test]
  fn accumulator_collects_every_assistant_server_id() {
    // Delta target id differs from the chat segment id: both belong
    // to one local reply and must both be reported for merge skipping.
    let mut acc = CueStreamAccumulator {
      expected_user_msg_id: Some("u1".to_string()),
      ..CueStreamAccumulator::default()
    };
    let ack = serde_json::json!({
      "type": "event", "sessionId": "s1",
      "event": { "type": "chat", "id": "u1", "sender": "user", "timestamp": 1000, "content": "hi" }
    });
    acc.push_frame(&ack, "s1");
    let delta = serde_json::json!({
      "type": "event", "sessionId": "s1",
      "event": { "type": "chatDelta", "id": "d1", "targetEventId": "delta-target",
                 "sender": "assistant", "timestamp": 1100, "delta": { "content": "第一段" } }
    });
    acc.push_frame(&delta, "s1");
    let seg2 = serde_json::json!({
      "type": "event", "sessionId": "s1",
      "event": { "type": "chat", "id": "chat-seg-2", "sender": "assistant",
                 "timestamp": 1200, "content": "第二段" }
    });
    acc.push_frame(&seg2, "s1");
    assert_eq!(acc.assistant_msg_ids, vec!["delta-target", "chat-seg-2"]);
  }

  #[test]
  fn listener_dedup_suppresses_same_content_under_other_id() {
    let mut dedup = CueListenerDedup::default();
    // Direct chat channel delivers first...
    assert!(dedup.should_emit_direct("chat-1", "同一回复", 0, 10_000));
    // ...settled stream repeats it under the delta target id.
    assert!(!dedup.should_emit_settled("delta-target", "同一回复", 10_500));
    // Reverse order on the next reply: settled first, direct second.
    assert!(dedup.should_emit_settled("delta-2", "另一回复", 20_000));
    assert!(!dedup.should_emit_direct("chat-2", "另一回复", 0, 20_500));
    // Same id growth on the direct channel still emits (update).
    assert!(dedup.should_emit_direct("chat-1", "同一回复，补充", 0, 21_000));
    // A genuinely repeated identical reply after the window emits.
    assert!(dedup.should_emit_direct(
      "chat-3",
      "同一回复",
      0,
      10_000 + CUE_LISTENER_CONTENT_DEDUP_WINDOW_MS + 1
    ));
    // A copy carrying attachments the first lacked is not suppressed.
    let mut dedup2 = CueListenerDedup::default();
    assert!(dedup2.should_emit_settled("delta-9", "带图回复", 1_000));
    assert!(dedup2.should_emit_direct("chat-9", "带图回复", 1, 1_500));
  }

  #[test]
  fn cue_history_turn_matches_by_user_msg_id_strictly() {
    let msg = |id: &str, role: &str, ts: u64, content: &str| CueRemoteMessage {
      id: id.to_string(),
      role: role.to_string(),
      content: content.to_string(),
      created_at_ms: ts,
      attachments: Vec::new(),
    };
    let msgs = vec![
      msg("u0", "user", 100, "旧问题"),
      msg("a0", "assistant", 200, "旧回复"),
      msg("u1", "user", 300, "新问题"),
      msg("a1", "assistant", 400, "第一段"),
      msg("a2", "assistant", 500, "第二段"),
      msg("u2", "user", 600, "下一问"),
      msg("a3", "assistant", 700, "下一答"),
    ];
    // Multi-segment turn, truncated at the next user message.
    let segs = match_cue_history_turn(&msgs, &[], "u1").unwrap();
    assert_eq!(
      segs.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
      vec!["a1", "a2"]
    );
    // Unknown anchor: not ready, never falls back to another turn.
    assert!(match_cue_history_turn(&msgs, &[], "missing").is_err());
    // Anchor present but no assistant segment yet.
    assert!(match_cue_history_turn(&msgs, &[], "u2").is_ok());
    let only_user = vec![msg("u9", "user", 100, "问")];
    assert!(match_cue_history_turn(&only_user, &[], "u9").is_err());
    // Pending segment inside the turn window with no completed copy
    // yet: still generating.
    assert!(
      match_cue_history_turn(&msgs, &[("a2-pending".to_string(), 500)], "u1").is_err()
    );
    // A stale pending entry whose completed copy is already in the
    // unioned messages (one layout settled) no longer blocks.
    assert!(
      match_cue_history_turn(&msgs, &[("a2".to_string(), 500)], "u1").is_ok()
    );
    // Pending from an earlier turn does not block this turn.
    assert!(
      match_cue_history_turn(&msgs, &[("a0".to_string(), 200)], "u1").is_ok()
    );
  }

  #[test]
  fn session_view_full_reports_pending_segments() {
    let payload = serde_json::json!({
      "events": [
        { "id": "u1", "type": "chat", "sender": "user", "timestamp": 100, "content": "问" },
        { "id": "a1", "type": "chat", "sender": "assistant", "timestamp": 200,
          "messageStatus": "pending", "content": "生成中" }
      ]
    });
    let (msgs, _latest, pending) = parse_session_view_full(&payload);
    assert_eq!(msgs.len(), 1);
    assert_eq!(pending, vec![("a1".to_string(), 200)]);
    assert!(match_cue_history_turn(&msgs, &pending, "u1").is_err());
  }

  #[test]
  fn dual_layout_union_keeps_segments_from_both_layouts() {
    let msg = |id: &str, role: &str, ts: u64, content: &str| CueRemoteMessage {
      id: id.to_string(),
      role: role.to_string(),
      content: content.to_string(),
      created_at_ms: ts,
      attachments: Vec::new(),
    };
    // Events layout truncated: anchor + first segment only, and its
    // copy of a1 is shorter. Default layout: full a1 (with an
    // attachment) + a2, but a2's timestamp is missing there.
    let mut a1_full = msg("a1", "assistant", 400, "第一段完整内容");
    a1_full
      .attachments
      .push(("https://example.invalid/x.png".to_string(), None, None));
    let mut by_id: BTreeMap<String, CueRemoteMessage> = BTreeMap::new();
    union_cue_layout_messages(
      &mut by_id,
      vec![
        msg("u1", "user", 300, "问"),
        msg("a1", "assistant", 400, "第一段"),
        msg("a2", "assistant", 500, "第二段"),
      ],
    );
    union_cue_layout_messages(&mut by_id, vec![a1_full, msg("a2", "assistant", 0, "第二段")]);
    assert_eq!(by_id.len(), 3);
    assert_eq!(by_id["a1"].content, "第一段完整内容");
    assert_eq!(by_id["a1"].attachments.len(), 1);
    // Missing timestamp in one layout must not erase the real one.
    assert_eq!(by_id["a2"].created_at_ms, 500);
    let mut list: Vec<CueRemoteMessage> = by_id.into_values().collect();
    list.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then_with(|| a.id.cmp(&b.id)));
    let segs = match_cue_history_turn(&list, &[], "u1").unwrap();
    assert_eq!(
      segs.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
      vec!["a1", "a2"]
    );
  }

  #[test]
  fn pending_union_dedups_by_id_keeping_real_timestamp() {
    let mut pending: Vec<(String, u64)> = Vec::new();
    union_cue_pending_chat(&mut pending, vec![("a1".to_string(), 0)]);
    union_cue_pending_chat(
      &mut pending,
      vec![("a1".to_string(), 400), ("a2".to_string(), 500)],
    );
    assert_eq!(
      pending,
      vec![("a1".to_string(), 400), ("a2".to_string(), 500)]
    );
  }

  #[test]
  fn latest_event_cursor_never_moves_backwards_across_layouts() {
    let mut latest: Option<(String, u64)> = None;
    pick_latest_cue_event(&mut latest, Some("e9".to_string()), 900);
    // Truncated second layout reports an older latest event.
    pick_latest_cue_event(&mut latest, Some("e3".to_string()), 300);
    assert_eq!(latest, Some(("e9".to_string(), 900)));
    pick_latest_cue_event(&mut latest, None, 9999);
    assert_eq!(latest, Some(("e9".to_string(), 900)));
  }

  #[test]
  fn pending_boundaries_next_turn_and_missing_timestamp() {
    let msg = |id: &str, role: &str, ts: u64, content: &str| CueRemoteMessage {
      id: id.to_string(),
      role: role.to_string(),
      content: content.to_string(),
      created_at_ms: ts,
      attachments: Vec::new(),
    };
    let msgs = vec![
      msg("u1", "user", 300, "问"),
      msg("a1", "assistant", 400, "答"),
      msg("u2", "user", 600, "下一问"),
      msg("a3", "assistant", 700, "下一答"),
    ];
    // Next turn still generating: does not block this complete turn.
    assert!(match_cue_history_turn(&msgs, &[("a9".to_string(), 800)], "u1").is_ok());
    // Pending inside this turn's window blocks.
    assert!(match_cue_history_turn(&msgs, &[("a2".to_string(), 500)], "u1").is_err());
    // Pending at the next user message's timestamp is ambiguous and
    // still blocks (conservative).
    assert!(match_cue_history_turn(&msgs, &[("a2".to_string(), 600)], "u1").is_err());
    // Missing timestamp (ts=0) cannot be proven to belong to
    // another turn: blocks instead of leaking a partial completion.
    assert!(match_cue_history_turn(&msgs, &[("a2".to_string(), 0)], "u1").is_err());
    // But a pending id that already has a completed copy in the
    // unioned messages (stale pending in one layout) never blocks.
    assert!(match_cue_history_turn(&msgs, &[("a1".to_string(), 0)], "u1").is_ok());
    assert!(match_cue_history_turn(&msgs, &[("a1".to_string(), 450)], "u1").is_ok());
  }

  #[test]
  fn cue_sync_http_transient_vs_terminal_matrix() {
    assert_eq!(classify_cue_sync_http(401), CueSyncHttpClass::Auth);
    for status in [403, 408, 425, 429, 500, 502, 503, 504] {
      assert_eq!(
        classify_cue_sync_http(status),
        CueSyncHttpClass::Transient,
        "HTTP {status}"
      );
    }
    for status in [400, 404, 410, 422] {
      assert_eq!(
        classify_cue_sync_http(status),
        CueSyncHttpClass::Terminal,
        "HTTP {status}"
      );
    }
  }

  #[test]
  fn cue_sync_no_success_aggregate_keeps_transient_retryable() {
    // Auth expiry is conclusive even if the other layout jittered.
    assert!(matches!(
      cue_sync_no_success_outcome(
        Some("auth".to_string()),
        Some("network".to_string()),
        None
      ),
      CueHistorySyncOutcome::Failed(_)
    ));
    // Session gone on both layouts: terminal.
    assert!(matches!(
      cue_sync_no_success_outcome(None, None, Some("gone".to_string())),
      CueHistorySyncOutcome::Failed(_)
    ));
    // One layout gone, the other transient: not proven, retry.
    assert!(matches!(
      cue_sync_no_success_outcome(
        None,
        Some("network".to_string()),
        Some("gone".to_string())
      ),
      CueHistorySyncOutcome::NotReady(_)
    ));
    // Pure transient (network / 5xx / parse): retry, never Failed.
    assert!(matches!(
      cue_sync_no_success_outcome(None, Some("HTTP 503".to_string()), None),
      CueHistorySyncOutcome::NotReady(_)
    ));
  }

  #[test]
  fn cue_settle_gate_requires_unchanged_signature() {
    let msg = |id: &str, ts: u64, content: &str| CueRemoteMessage {
      id: id.to_string(),
      role: "assistant".to_string(),
      content: content.to_string(),
      created_at_ms: ts,
      attachments: Vec::new(),
    };
    let first = vec![msg("a1", 400, "第一段")];
    let signature = cue_turn_signature(&first);
    // Identical re-pull: settled.
    assert!(matches!(
      cue_settle_decision(&signature, CueTurnMatch::Segments(first.clone())),
      CueTurnMatch::Segments(_)
    ));
    // Last segment still growing: not ready, partial not frozen.
    assert!(matches!(
      cue_settle_decision(
        &signature,
        CueTurnMatch::Segments(vec![msg("a1", 400, "第一段，还在写")])
      ),
      CueTurnMatch::NotReady(_)
    ));
    // A further segment appeared between pulls: not ready.
    assert!(matches!(
      cue_settle_decision(
        &signature,
        CueTurnMatch::Segments(vec![msg("a1", 400, "第一段"), msg("a2", 500, "第二段")])
      ),
      CueTurnMatch::NotReady(_)
    ));
    // Pending / failed on the re-pull pass through untouched.
    assert!(matches!(
      cue_settle_decision(
        &signature,
        CueTurnMatch::NotReady("pending".to_string())
      ),
      CueTurnMatch::NotReady(_)
    ));
    assert!(matches!(
      cue_settle_decision(&signature, CueTurnMatch::Failed("failed".to_string())),
      CueTurnMatch::Failed(_)
    ));
  }

  #[test]
  fn cue_terminal_failure_segment_fails_only_inside_turn_window() {
    let payload = serde_json::json!({
      "events": [
        { "id": "u1", "type": "chat", "sender": "user", "timestamp": 100, "content": "问" },
        { "id": "a1", "type": "chat", "sender": "assistant", "timestamp": 200,
          "messageStatus": "failed", "content": "写了一半" }
      ]
    });
    // Sync path: failed segment excluded from messages, recorded,
    // and the turn match is a conclusive Failed (partial content
    // is not claimed as a completed reply).
    let (msgs, _latest, _ts, pending, failed) =
      parse_session_view_full_with_latest_ts_ex(&payload, true);
    assert_eq!(msgs.len(), 1);
    assert_eq!(failed.len(), 1);
    assert!(matches!(
      match_cue_history_turn_outcome(&msgs, &pending, &failed, "u1"),
      CueTurnMatch::Failed(_)
    ));
    // Legacy paths (direct import / listener) keep the segment as
    // an ordinary message: no behavior change there.
    let (legacy_msgs, _latest, _pending) = parse_session_view_full(&payload);
    assert_eq!(legacy_msgs.len(), 2);

    let msg = |id: &str, role: &str, ts: u64, content: &str| CueRemoteMessage {
      id: id.to_string(),
      role: role.to_string(),
      content: content.to_string(),
      created_at_ms: ts,
      attachments: Vec::new(),
    };
    let msgs = vec![
      msg("u1", "user", 300, "问"),
      msg("a1", "assistant", 400, "答"),
      msg("u2", "user", 600, "下一问"),
      msg("a3", "assistant", 700, "下一答"),
    ];
    // Stale failed entry with a completed copy in the union (one
    // layout settled) does not fail the turn.
    assert!(matches!(
      match_cue_history_turn_outcome(
        &msgs,
        &[],
        &[("a1".to_string(), 450, "failed".to_string())],
        "u1"
      ),
      CueTurnMatch::Segments(_)
    ));
    // Failure in the next turn does not fail this turn.
    assert!(matches!(
      match_cue_history_turn_outcome(
        &msgs,
        &[],
        &[("a9".to_string(), 800, "failed".to_string())],
        "u1"
      ),
      CueTurnMatch::Segments(_)
    ));
    // Pending sibling still generating wins over a failed segment:
    // stay NotReady until generation resolves.
    assert!(matches!(
      match_cue_history_turn_outcome(
        &msgs,
        &[("a2".to_string(), 500)],
        &[("a2f".to_string(), 480, "failed".to_string())],
        "u1"
      ),
      CueTurnMatch::NotReady(_)
    ));
    // Placeholder-only segment is a partial, never a completion.
    let placeholder = vec![msg("u1", "user", 300, "问"), msg("a1", "assistant", 400, "  ")];
    assert!(matches!(
      match_cue_history_turn_outcome(&placeholder, &[], &[], "u1"),
      CueTurnMatch::NotReady(_)
    ));
  }
}
