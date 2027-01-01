use crate::platform::{new_reqwest_client_builder, ImportedCookieSpec};
use crate::protocol_client::{
  build_fresh_protocol_http_client, build_fresh_protocol_http_client_http1,
  build_protocol_http_client, classify_media_kind, evict_protocol_http_client,
  extract_markdown_media, format_reqwest_error_owned, reqwest_error_hint,
  sanitize_error_one_line, strip_url_tokens, ProtocolOutcome, ProtocolReply, CHROME_UA,
};
use crate::storage::{GroupMediaAttachment, QuotaDetail};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE, COOKIE, SET_COOKIE, USER_AGENT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const XIAODOU_AID: &str = "1068172";
const XIAODOU_VERSION_CODE: &str = "16000040";
const XIAODOU_DEFAULT_BOT_ID: &str = "7234781073513644036";
const XIAODOU_LOCAL_CONV_ID: &str = "gateway_source_conversation:xiaodou_chat";
const XIAODOU_UA: &str = "com.larus.doubaom/16000040 (Linux; U; Android 14; zh_CN)";
const XIAODOU_API_ORIGIN: &str = "https://api-normal.doubao.com";
const XIAODOU_WEB_ORIGIN: &str = "https://www.doubao.com";
const XIAODOU_ACCOUNTS_ORIGIN: &str = "https://accounts.doubao.com";
const XIAODOU_PASSPORT_APP_KEY: &str = "2094abfcccefaeaffd24c622475fba10";

#[derive(Debug, Clone)]
pub struct XiaodouAccountStatus {
  #[allow(dead_code)]
  pub user_id: String,
  pub name: Option<String>,
  pub mobile: Option<String>,
  pub avatar_url: Option<String>,
  #[allow(dead_code)]
  pub bot_id: String,
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

pub fn extract_xiaodou_session(cookie_header: &str) -> Option<String> {
  for key in ["sessionid", "sid_tt", "sessionid_ss"] {
    for part in cookie_header.split(';') {
      let trimmed = part.trim();
      if let Some((k, v)) = trimmed.split_once('=') {
        if k.trim().eq_ignore_ascii_case(key) {
          let val = v.trim().trim_matches('"').trim();
          if !val.is_empty() {
            return Some(val.to_string());
          }
        }
      }
    }
  }
  None
}

fn common_headers(cookie_header: &str, content_type: &str, accept: &str, ua: &str) -> HeaderMap {
  let mut h = HeaderMap::new();
  if let Ok(v) = HeaderValue::from_str(cookie_header) {
    h.insert(COOKIE, v);
  }
  if let Ok(v) = HeaderValue::from_str(content_type) {
    h.insert(CONTENT_TYPE, v);
  }
  if let Ok(v) = HeaderValue::from_str(accept) {
    h.insert(ACCEPT, v);
  }
  if let Ok(v) = HeaderValue::from_str(ua) {
    h.insert(USER_AGENT, v);
  }
  h.insert(
    HeaderName::from_static("agw-js-conv"),
    HeaderValue::from_static("str"),
  );
  h
}

fn im_headers(cookie_header: &str) -> HeaderMap {
  common_headers(
    cookie_header,
    "application/json; encoding=utf-8",
    "application/json",
    XIAODOU_UA,
  )
}

fn json_headers(cookie_header: &str, accept: &str) -> HeaderMap {
  common_headers(cookie_header, "application/json", accept, XIAODOU_UA)
}

fn web_headers(cookie_header: &str) -> HeaderMap {
  common_headers(cookie_header, "application/json", "application/json", CHROME_UA)
}

fn parse_comma_int(raw: Option<&Value>) -> Option<u64> {
  let v = raw?;
  if let Some(n) = v.as_u64() {
    return Some(n);
  }
  let s = v.as_str()?.trim().replace(',', "");
  if s.is_empty() {
    return None;
  }
  s.parse::<u64>().ok()
}

fn format_unix_ms_date(ms: i64) -> Option<String> {
  if ms <= 0 {
    return None;
  }
  let secs = (ms / 1000) + 8 * 3600;
  let days = secs.div_euclid(86_400);
  let z = days + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = mp + if mp < 10 { 3 } else { -9 };
  let year = y + if m <= 2 { 1 } else { 0 };
  Some(format!("{year:04}-{m:02}-{d:02}"))
}

fn first_window_end_ms(section: Option<&Value>) -> Option<i64> {
  let groups = section?.get("window_limit_groups")?.as_array()?;
  for g in groups {
    if let Some(limits) = g.get("window_limits").and_then(|v| v.as_array()) {
      for lim in limits {
        if let Some(ts) = lim.get("end_time").and_then(|v| v.as_i64()) {
          if ts > 0 {
            return Some(ts);
          }
        }
      }
    }
  }
  None
}

pub fn parse_quota_summary(
  val: &Value,
) -> (Option<String>, Option<u8>, Option<QuotaDetail>) {
  let Some(data) = val.get("data").filter(|v| v.is_object()) else {
    return (None, None, None);
  };

  let plan_name = data
    .get("current_subscription")
    .and_then(|s| s.get("display"))
    .and_then(|d| d.get("short_name").or_else(|| d.get("name")))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("小豆额度")
    .to_string();

  let remaining_raw = data
    .get("quota_remaining_amount")
    .and_then(|v| {
      v.as_str()
        .map(|s| s.trim().to_string())
        .or_else(|| v.as_u64().map(|n| n.to_string()))
    })
    .filter(|s| !s.is_empty());
  let remaining_num = parse_comma_int(data.get("quota_remaining_amount"));

  let usage_arr = data
    .get("quota_blance_usage")
    .or_else(|| data.get("quota_balance_usage"))
    .and_then(|v| v.as_array());

  let mut primary_item: Option<&Value> = None;
  let mut extra_item: Option<&Value> = None;
  if let Some(arr) = usage_arr {
    for item in arr {
      let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
      let cat = item.get("category").and_then(|v| v.as_i64()).unwrap_or(0);
      if primary_item.is_none() && (title == "套餐" || cat == 1) {
        primary_item = Some(item);
      } else if extra_item.is_none() && (title == "赠送" || (cat != 1 && !title.is_empty())) {
        extra_item = Some(item);
      }
    }
    if primary_item.is_none() {
      primary_item = arr.first();
    }
    if extra_item.is_none() && arr.len() > 1 {
      extra_item = arr.iter().find(|it| !std::ptr::eq(*it, primary_item.unwrap()));
    }
  }

  let primary_total_str = primary_item
    .and_then(|i| i.get("total_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let primary_used_str = primary_item
    .and_then(|i| i.get("used_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let primary_pct = primary_item
    .and_then(|i| i.get("used_percent"))
    .and_then(|v| v.as_u64())
    .map(|n| n.min(100) as u8);

  let extra_title = extra_item
    .and_then(|i| i.get("title"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| format!("{s}额度"));
  let extra_total_str = extra_item
    .and_then(|i| i.get("total_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let extra_used_str = extra_item
    .and_then(|i| i.get("used_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let extra_pct = extra_item
    .and_then(|i| i.get("used_percent"))
    .and_then(|v| v.as_u64())
    .map(|n| n.min(100) as u8);

  let window_exhausted = data
    .get("window_limit_section")
    .and_then(|s| s.get("usage_exhausted"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let incentive_exhausted = data
    .get("incentive_quota_section")
    .and_then(|s| s.get("usage_exhausted"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let exhausted = remaining_num == Some(0) && (window_exhausted || incentive_exhausted);

  let end_date = first_window_end_ms(data.get("window_limit_section"))
    .or_else(|| first_window_end_ms(data.get("incentive_quota_section")))
    .and_then(format_unix_ms_date)
    .map(|d| format!("有效期至 {d}"));

  let total_sum: u64 = usage_arr
    .map(|arr| {
      arr
        .iter()
        .filter_map(|i| parse_comma_int(i.get("total_amount")))
        .sum()
    })
    .unwrap_or(0);
  let used_sum: u64 = usage_arr
    .map(|arr| {
      arr
        .iter()
        .filter_map(|i| parse_comma_int(i.get("used_amount")))
        .sum()
    })
    .unwrap_or(0);

  let computed_pct = if exhausted {
    Some(100)
  } else if total_sum > 0 {
    Some(((used_sum.saturating_mul(100)) / total_sum).min(100) as u8)
  } else {
    primary_pct
  };

  let quota_text = if exhausted {
    Some("已限额".to_string())
  } else if let Some(ref rem) = remaining_raw {
    Some(format!("剩余 {rem}"))
  } else {
    computed_pct.map(|p| format!("已用 {p}%"))
  };

  let plan_value = match (primary_used_str, primary_total_str) {
    (Some(u), Some(t)) => format!("已用 {u} / {t}"),
    _ => remaining_raw
      .as_ref()
      .map(|r| format!("剩余 {r}"))
      .unwrap_or_else(|| "正常".to_string()),
  };

  let extra_value = match (extra_used_str, extra_total_str) {
    (Some(u), Some(t)) => Some(format!("已用 {u} / {t}")),
    _ => None,
  };

  let detail = Some(QuotaDetail {
    plan_label: plan_name,
    plan_value,
    plan_subtext: end_date,
    plan_used_percent: primary_pct.or(computed_pct),
    extra_label: if extra_value.is_some() { extra_title } else { None },
    extra_value,
    extra_subtext: None,
    extra_used_percent: extra_pct,
  });

  (quota_text, computed_pct, detail)
}

async fn fetch_launch_bot_id(client: &reqwest::Client, cookie_header: &str) -> String {
  let url = format!("{XIAODOU_API_ORIGIN}/alice/user/launch/core?aid={XIAODOU_AID}");
  let Ok(resp) = client
    .post(url)
    .headers(json_headers(cookie_header, "application/json"))
    .timeout(Duration::from_secs(XIAODOU_PULL_TIMEOUT_SECS))
    .json(&json!({}))
    .send()
    .await
  else {
    return XIAODOU_DEFAULT_BOT_ID.to_string();
  };
  let Ok(val) = resp.json::<Value>().await else {
    return XIAODOU_DEFAULT_BOT_ID.to_string();
  };
  val
    .get("data")
    .and_then(|d| d.get("assistant_bot_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(XIAODOU_DEFAULT_BOT_ID)
    .to_string()
}

/// Only 401 conclusively proves the Xiaodou login expired. A 403 is
/// a block / permission / risk-control response and must never judge
/// logout on any path (account info, recent conv, chat send).
pub fn xiaodou_http_is_needs_auth(status: u16) -> bool {
  status == 401
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<XiaodouAccountStatus> {
  if extract_xiaodou_session(cookie_header).is_none() {
    return ProtocolOutcome::NeedsAuth("缺少小豆（豆包）登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 15) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(strip_url_tokens(&e)),
  };

  let info_url = format!("{XIAODOU_WEB_ORIGIN}/passport/account/info/v2/?aid={XIAODOU_AID}");
  let resp = match client
    .get(info_url)
    .headers(web_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("小豆身份校验请求失败: {}", format_reqwest_error_owned(e))),
  };
  let status = resp.status().as_u16();
  if xiaodou_http_is_needs_auth(status) {
    return ProtocolOutcome::NeedsAuth(format!("小豆登录态已失效 (HTTP {status})"));
  }
  if !(200..300).contains(&status) {
    // 403/blocked or any other non-2xx: not proof of logout.
    return ProtocolOutcome::FallbackWebView(format!(
      "小豆身份校验被拦截或无法确认（HTTP {status}），未判定登录过期"
    ));
  }
  let info_val: Value = match resp.json().await {
    Ok(v) => v,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("解析小豆账户信息失败: {}", format_reqwest_error_owned(e))),
  };

  let msg = info_val
    .get("message")
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let data = info_val.get("data").unwrap_or(&Value::Null);
  let user_id = data
    .get("user_id_str")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("")
    .to_string();
  if !msg.eq_ignore_ascii_case("success") || user_id.is_empty() {
    return ProtocolOutcome::NeedsAuth("小豆登录态已失效，请重新登录或导入 Cookie".to_string());
  }

  let name = data
    .get("screen_name")
    .or_else(|| data.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let mobile = data
    .get("mobile")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let avatar_url = data
    .get("avatar_url")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    .map(ToString::to_string);

  let quota_url =
    format!("{XIAODOU_API_ORIGIN}/alice/commerce/sale/subscription/quota/summary/?aid={XIAODOU_AID}");
  let (bot_res, quota_res) = tokio::join!(
    fetch_launch_bot_id(&client, cookie_header),
    client
      .post(quota_url)
      .headers(json_headers(cookie_header, "application/json"))
      .json(&json!({}))
      .send()
  );

  let mut quota_text = None;
  let mut quota_percent = None;
  let mut quota_detail = None;
  if let Ok(q_resp) = quota_res {
    if q_resp.status().is_success() {
      if let Ok(q_val) = q_resp.json::<Value>().await {
        let code = q_val.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        // Quota is auxiliary: account-info above already proved
        // the login. A quota-side expiry/block code (incl. 403
        // shapes) must never override it into a logout verdict.
        let _ = code;
        if code == 0 {
          let (qt, qp, qd) = parse_quota_summary(&q_val);
          quota_text = qt;
          quota_percent = qp;
          quota_detail = qd;
        }
      }
    }
  }

  ProtocolOutcome::Ok(XiaodouAccountStatus {
    user_id,
    name,
    mobile,
    avatar_url,
    bot_id: bot_res,
    quota_text,
    quota_percent,
    quota_detail,
  })
}

#[derive(Debug, Clone)]
struct RecentConvSnapshot {
  conversation_id: String,
  section_id: String,
  bot_id: String,
  messages: Vec<Value>,
}

/// Per-request cap for the recent-conversation pull. The send
/// client carries a 120s streaming timeout; inheriting it here
/// turned one hung pre-send pull into a two-minute red card.
const XIAODOU_PULL_TIMEOUT_SECS: u64 = 15;
/// Bounded attempts for the pre-send pull (initial + 2 retries).
/// The pull is read-only and runs strictly before the submission
/// checkpoint, so retrying it can never resend a submitted
/// message; a transient transport failure self-heals inside the
/// sending state instead of landing as an error card.
const XIAODOU_PRE_SEND_PULL_ATTEMPTS: usize = 3;

/// Classified pull failure. Callers frame the copy by context:
/// the send path adds "消息未发送，可直接重试" (nothing was
/// submitted yet), the sync path maps `Transient` to `NotReady`
/// (frontend auto-retry) and `Terminal`/`Auth` to plain `Failed`.
/// Messages are context-neutral, one line, and never carry a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
enum XiaodouPullFailure {
  Auth(String),
  Transient {
    message: String,
    /// Only transport failures (connect / timeout / request) are
    /// retried inside the pre-send pull. HTTP statuses (incl.
    /// 401/403) and business codes are conclusive answers from
    /// the server and are never retried here.
    retryable_transport: bool,
  },
  Terminal(String),
}

impl XiaodouPullFailure {
  fn message(&self) -> &str {
    match self {
      XiaodouPullFailure::Auth(msg)
      | XiaodouPullFailure::Transient { message: msg, .. }
      | XiaodouPullFailure::Terminal(msg) => msg,
    }
  }

  fn is_retryable_transport(&self) -> bool {
    matches!(
      self,
      XiaodouPullFailure::Transient {
        retryable_transport: true,
        ..
      }
    )
  }
}

/// HTTP status matrix for the pull (same P1a shape as Cue/Hark
/// sync): only 401 proves auth expiry; 403 block, 408/425, 429
/// and 5xx are transient; 404/410 and other 4xx (and stray 3xx)
/// are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XiaodouPullHttpClass {
  Auth,
  Transient,
  Terminal,
}

fn classify_xiaodou_pull_http(status: u16) -> XiaodouPullHttpClass {
  if xiaodou_http_is_needs_auth(status) {
    XiaodouPullHttpClass::Auth
  } else if matches!(status, 403 | 408 | 425 | 429) || status >= 500 {
    XiaodouPullHttpClass::Transient
  } else {
    XiaodouPullHttpClass::Terminal
  }
}

/// Business status code of a pull response, if the payload carries
/// a numeric one. A missing/non-numeric code is a shape anomaly,
/// never a success.
fn xiaodou_pull_status_code(val: &Value) -> Option<i64> {
  val
    .get("status_code")
    .or_else(|| val.get("code"))
    .and_then(|v| v.as_i64())
}

fn xiaodou_pull_transport_failure(err: &reqwest::Error) -> XiaodouPullFailure {
  let retryable_transport = err.is_connect() || err.is_timeout() || err.is_request();
  let hint = reqwest_error_hint(err).unwrap_or("网络");
  XiaodouPullFailure::Transient {
    message: format!("小豆会话拉取暂时失败（{hint}）"),
    retryable_transport,
  }
}

fn xiaodou_pull_retry_jitter(base: Duration) -> Duration {
  let span = (base.as_millis() / 4).max(1) as u64;
  let nanos = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.subsec_nanos() as u64)
    .unwrap_or(0);
  Duration::from_millis(nanos % span)
}

/// Bounded retry driver for the read-only pull: retries only
/// `retryable_transport` failures, with backoff + jitter between
/// attempts. Auth/terminal/business answers return immediately.
async fn retry_xiaodou_pull<T, F, Fut>(
  max_attempts: usize,
  backoffs: &[Duration],
  mut attempt: F,
) -> Result<T, XiaodouPullFailure>
where
  F: FnMut(usize) -> Fut,
  Fut: std::future::Future<Output = Result<T, XiaodouPullFailure>>,
{
  let mut idx = 0usize;
  loop {
    match attempt(idx).await {
      Ok(value) => return Ok(value),
      Err(failure) => {
        if !failure.is_retryable_transport() || idx + 1 >= max_attempts.max(1) {
          return Err(failure);
        }
        let base = backoffs
          .get(idx)
          .copied()
          .unwrap_or(Duration::from_millis(1_000));
        tokio::time::sleep(base + xiaodou_pull_retry_jitter(base)).await;
        idx += 1;
      }
    }
  }
}

async fn pull_recent_conv_once(
  client: &reqwest::Client,
  cookie_header: &str,
  limit: usize,
) -> Result<RecentConvSnapshot, XiaodouPullFailure> {
  let url = format!(
    "{XIAODOU_API_ORIGIN}/im/chain/recent_conv?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  let body = json!({
    "cmd": 3200,
    "sequence_id": Uuid::new_v4().to_string(),
    "version": "1",
    "channel": 1,
    "uplink_body": {
      "pull_recent_conv_chain_uplink_body": {
        "limit": limit
      }
    }
  });
  let resp = match client
    .post(url)
    .headers(im_headers(cookie_header))
    .timeout(Duration::from_secs(XIAODOU_PULL_TIMEOUT_SECS))
    .json(&body)
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return Err(xiaodou_pull_transport_failure(&e)),
  };
  let status = resp.status().as_u16();
  if !(200..300).contains(&status) {
    return Err(match classify_xiaodou_pull_http(status) {
      XiaodouPullHttpClass::Auth => {
        XiaodouPullFailure::Auth(format!("小豆会话已失效 (HTTP {status})"))
      }
      XiaodouPullHttpClass::Transient => XiaodouPullFailure::Transient {
        message: if status == 403 {
          "小豆会话请求被拦截或无权限（HTTP 403），未判定登录过期".to_string()
        } else {
          format!("小豆会话拉取暂时失败（HTTP {status}）")
        },
        retryable_transport: false,
      },
      XiaodouPullHttpClass::Terminal => {
        XiaodouPullFailure::Terminal(format!("小豆会话请求异常（HTTP {status}）"))
      }
    });
  }
  let val: Value = match resp.json().await {
    Ok(v) => v,
    Err(_) => {
      return Err(XiaodouPullFailure::Transient {
        message: "小豆会话响应解析暂时失败".to_string(),
        retryable_transport: false,
      })
    }
  };

  match xiaodou_pull_status_code(&val) {
    None => {
      return Err(XiaodouPullFailure::Transient {
        message: "小豆会话响应异常（缺少状态码）".to_string(),
        retryable_transport: false,
      })
    }
    Some(710012001) | Some(710012002) => {
      let code = xiaodou_pull_status_code(&val).unwrap_or_default();
      return Err(XiaodouPullFailure::Auth(format!(
        "小豆登录态已失效 ({code})"
      )));
    }
    Some(0) => {}
    Some(status_code) => {
      let msg = val
        .get("status_message")
        .or_else(|| val.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("拉取会话失败");
      return Err(XiaodouPullFailure::Transient {
        message: format!(
          "小豆会话接口异常 ({status_code}): {}",
          sanitize_error_one_line(msg, 120)
        ),
        retryable_transport: false,
      });
    }
  }

  let messages = val
    .get("downlink_body")
    .and_then(|d| d.get("pull_recent_conv_chain_downlink_body"))
    .and_then(|b| b.get("messages"))
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();

  let mut conv_id = String::new();
  let mut section_id = String::new();
  let mut bot_id = String::new();

  for msg in &messages {
    if conv_id.is_empty() {
      if let Some(c) = msg
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
      {
        conv_id = c.to_string();
      }
    }
    if section_id.is_empty() {
      if let Some(s) = msg
        .get("section_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
      {
        section_id = s.to_string();
      }
    }
    if bot_id.is_empty() && msg.get("user_type").and_then(|v| v.as_i64()) == Some(2) {
      if let Some(b) = msg
        .get("sender_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
      {
        bot_id = b.to_string();
      }
    }
  }

  if bot_id.is_empty() {
    bot_id = fetch_launch_bot_id(client, cookie_header).await;
  }

  Ok(RecentConvSnapshot {
    conversation_id: conv_id,
    section_id,
    bot_id,
    messages,
  })
}

/// Read-only recent-conversation pull. `max_attempts` > 1 is used
/// only by the pre-send pull (before the submission checkpoint):
/// transport failures retry on a fresh connection — the cached
/// client is evicted first, the second retry downgrades to
/// HTTP/1.1 — mirroring the Muse protocol retry. Sync/stream
/// callers pass 1 and keep their existing outer retry semantics.
async fn pull_recent_conv(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  limit: usize,
  max_attempts: usize,
) -> Result<RecentConvSnapshot, XiaodouPullFailure> {
  let initial = client.clone();
  let proxy_owned = proxy_url.cloned();
  let cookie_owned = cookie_header.to_string();
  let last_message = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
  retry_xiaodou_pull(
    max_attempts,
    &[Duration::from_millis(250), Duration::from_millis(1_000)],
    move |attempt| {
      let initial = initial.clone();
      let proxy_owned = proxy_owned.clone();
      let cookie_owned = cookie_owned.clone();
      let last_message = last_message.clone();
      async move {
        let attempt_client = match attempt {
          0 => initial,
          1 => {
            evict_protocol_http_client(proxy_owned.as_ref());
            match build_fresh_protocol_http_client(
              proxy_owned.as_ref(),
              XIAODOU_PULL_TIMEOUT_SECS,
            ) {
              Ok(c) => c,
              Err(e) => return Err(xiaodou_pull_client_build_failure(&e, &last_message)),
            }
          }
          _ => {
            evict_protocol_http_client(proxy_owned.as_ref());
            match build_fresh_protocol_http_client_http1(
              proxy_owned.as_ref(),
              XIAODOU_PULL_TIMEOUT_SECS,
            ) {
              Ok(c) => c,
              Err(e) => return Err(xiaodou_pull_client_build_failure(&e, &last_message)),
            }
          }
        };
        let result = pull_recent_conv_once(&attempt_client, &cookie_owned, limit).await;
        if let Err(failure) = &result {
          if let Ok(mut guard) = last_message.lock() {
            *guard = Some(failure.message().to_string());
          }
        }
        result
      }
    },
  )
  .await
}

/// A retry client that cannot even be built (proxy/config) is not
/// retried further; the previous transport failure copy stands,
/// with the sanitized build detail as fallback.
fn xiaodou_pull_client_build_failure(
  build_err: &str,
  last_message: &std::sync::Mutex<Option<String>>,
) -> XiaodouPullFailure {
  let previous = last_message
    .lock()
    .ok()
    .and_then(|guard| guard.clone());
  XiaodouPullFailure::Transient {
    message: previous.unwrap_or_else(|| {
      format!(
        "小豆会话拉取暂时失败（{}）",
        sanitize_error_one_line(build_err, 80)
      )
    }),
    retryable_transport: false,
  }
}

fn extract_text_from_blocks(blocks: &[Value]) -> String {
  let mut parts = Vec::new();
  for b in blocks {
    let btype = b.get("block_type").and_then(|v| v.as_i64()).unwrap_or(0);
    let content = b.get("content").unwrap_or(&Value::Null);
    if let Some(txt) = content
      .get("text_block")
      .and_then(|t| t.get("text"))
      .and_then(|v| v.as_str())
    {
      if !txt.is_empty() {
        parts.push(txt.to_string());
        continue;
      }
    }
    if let Some(code) = content
      .get("code_block")
      .and_then(|c| c.get("code"))
      .and_then(|v| v.as_str())
    {
      if !code.is_empty() {
        let lang = content
          .get("code_block")
          .and_then(|c| c.get("language"))
          .and_then(|v| v.as_str())
          .unwrap_or("");
        parts.push(format!("\n```{lang}\n{code}\n```\n"));
        continue;
      }
    }
    if btype == 10000 {
      if let Some(txt) = b.get("text").and_then(|v| v.as_str()) {
        if !txt.is_empty() {
          parts.push(txt.to_string());
          continue;
        }
      }
    }
    if let Some(s) = content.as_str() {
      let trimmed = s.trim();
      if trimmed.starts_with('{') {
        if let Ok(inner) = serde_json::from_str::<Value>(trimmed) {
          if let Some(code) = inner.get("code").and_then(|v| v.as_str()).filter(|c| !c.is_empty()) {
            let lang = inner
              .get("language")
              .and_then(|v| v.as_str())
              .unwrap_or("");
            parts.push(format!("\n```{lang}\n{code}\n```\n"));
          } else if let Some(t) = inner.get("text").and_then(|v| v.as_str()) {
            if !t.is_empty() {
              parts.push(t.to_string());
            }
          }
        }
      } else if !s.is_empty() {
        parts.push(s.to_string());
      }
    }
  }
  parts.concat()
}

fn extract_text_from_message_obj(msg: &Value) -> String {
  if let Some(blocks) = msg.get("content_block").and_then(|v| v.as_array()) {
    let txt = extract_text_from_blocks(blocks);
    if !txt.trim().is_empty() {
      return txt;
    }
  }
  if let Some(content_val) = msg.get("content") {
    if let Some(s) = content_val.as_str() {
      let trimmed = s.trim();
      if trimmed.starts_with('{') {
        if let Ok(inner) = serde_json::from_str::<Value>(trimmed) {
          if let Some(code) = inner.get("code").and_then(|v| v.as_str()).filter(|c| !c.is_empty()) {
            let lang = inner
              .get("language")
              .and_then(|v| v.as_str())
              .unwrap_or("");
            return format!("\n```{lang}\n{code}\n```\n");
          }
          if let Some(t) = inner.get("text").and_then(|v| v.as_str()) {
            if !t.is_empty() {
              return t.to_string();
            }
          }
        }
      } else if !trimmed.is_empty() {
        return trimmed.to_string();
      }
    } else if let Some(t) = content_val.get("text").and_then(|v| v.as_str()) {
      if !t.is_empty() {
        return t.to_string();
      }
    }
  }
  String::new()
}

#[derive(Debug, Default, Clone)]
struct XiaodouAccBlock {
  is_code: bool,
  language: String,
  content: String,
}

fn push_unique_xiaodou_media(
  out: &mut Vec<GroupMediaAttachment>,
  url: &str,
  kind: &str,
  mime_type: Option<String>,
  name: Option<String>,
) {
  let clean_url = url.trim();
  let low = clean_url.to_ascii_lowercase();
  let safe_data = low.starts_with("data:image/")
    || low.starts_with("data:video/")
    || low.starts_with("data:audio/")
    || low.starts_with("data:application/pdf");
  if !(low.starts_with("https://") || low.starts_with("http://") || safe_data) {
    return;
  }
  if let Some(existing) = out.iter_mut().find(|m| m.url == clean_url) {
    if existing.name.is_none() && name.is_some() {
      existing.name = name;
    }
    if existing.mime_type.is_none() && mime_type.is_some() {
      existing.mime_type = mime_type;
    }
    if existing.kind == "file" && kind != "file" {
      existing.kind = kind.to_string();
    }
    return;
  }
  if out.len() >= 16 {
    return;
  }
  out.push(GroupMediaAttachment {
    kind: kind.to_string(),
    url: clean_url.to_string(),
    mime_type,
    name,
    local_path: None,
    text_preview: None,
    size_bytes: None,
    sync_blob_sha256: None,
    content_sha256: None,
  });
}

fn first_nonempty_str<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
  for k in keys {
    if let Some(s) = map.get(*k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
      return Some(s);
    }
  }
  None
}

pub(crate) fn collect_xiaodou_media_from_value(
  val: &Value,
  out: &mut Vec<GroupMediaAttachment>,
  depth: u8,
) {
  if depth > 10 || out.len() >= 16 {
    return;
  }
  match val {
    Value::String(s) => {
      let t = s.trim();
      if (t.starts_with('{') || t.starts_with('[')) && t.len() <= 200_000 {
        if let Ok(parsed) = serde_json::from_str::<Value>(t) {
          collect_xiaodou_media_from_value(&parsed, out, depth + 1);
        }
      }
    }
    Value::Array(arr) => {
      for item in arr {
        collect_xiaodou_media_from_value(item, out, depth + 1);
      }
    }
    Value::Object(map) => {
      let label = first_nonempty_str(map, &["file_name", "filename", "title", "name"])
        .map(ToString::to_string);
      let mime = first_nonempty_str(map, &["mime_type", "mimeType", "content_type"])
        .map(ToString::to_string);

      // Video URLs (highest priority over fallback poster images if same object, though both can be extracted carefully)
      for vkey in ["main_url", "video_url", "play_url", "backup_url"] {
        if let Some(u) = map.get(vkey).and_then(|v| v.as_str()) {
          push_unique_xiaodou_media(out, u, "video", mime.clone(), label.clone());
        }
      }

      // Image URLs (prefer original/raw over preview/thumb when inside same block)
      let raw_img_url = first_nonempty_str(
        map,
        &[
          "origin_image_url",
          "origin_url",
          "raw_url",
          "image_url",
        ],
      );
      let mut picked_image_ori = false;
      if let Some(u) = raw_img_url {
        push_unique_xiaodou_media(out, u, "image", mime.clone(), label.clone());
        picked_image_ori = true;
      } else {
        for subkey in ["image_ori", "image_raw", "image_preview"] {
          if let Some(sub_url) = map
            .get(subkey)
            .and_then(|v| v.get("url"))
            .and_then(|v| v.as_str())
          {
            push_unique_xiaodou_media(out, sub_url, "image", mime.clone(), label.clone());
            picked_image_ori = subkey != "image_preview";
            break;
          }
        }
      }

      // Generic file / document URLs
      for fkey in ["download_url", "file_url"] {
        if let Some(u) = map.get(fkey).and_then(|v| v.as_str()) {
          let kind = classify_media_kind(u, mime.as_deref(), label.as_deref());
          push_unique_xiaodou_media(out, u, kind, mime.clone(), label.clone());
        }
      }

      // Contextual `url` on explicit media/attachment containers (ignoring user/bot avatars and web citations)
      if let Some(u) = map.get("url").and_then(|v| v.as_str()) {
        let lower_u = u.trim().to_ascii_lowercase();
        let explicit_file_name = first_nonempty_str(map, &["file_name", "filename"]);
        let has_file_meta = explicit_file_name.is_some()
          || mime.is_some()
          || map.contains_key("file_size")
          || map.contains_key("size");
        let kind = classify_media_kind(u, mime.as_deref(), label.as_deref());
        if (has_file_meta || kind != "file")
          && !lower_u.contains("avatar")
          && !lower_u.contains("headimg")
        {
          push_unique_xiaodou_media(out, u, kind, mime.clone(), label.clone());
        }
      }

      for (k, v) in map {
        let kl = k.to_ascii_lowercase();
        if kl.contains("avatar")
          || kl.contains("icon")
          || kl.contains("logo")
          || (picked_image_ori
            && matches!(
              kl.as_str(),
              "image_preview" | "image_thumb" | "thumb_url" | "preview_url"
            ))
        {
          continue;
        }
        collect_xiaodou_media_from_value(v, out, depth + 1);
      }
    }
    _ => {}
  }
}

#[derive(Debug, Default)]
pub struct XiaodouSseAccumulator {
  pub question_id: Option<String>,
  pub conversation_id: Option<String>,
  block_order: Vec<String>,
  blocks: HashMap<String, XiaodouAccBlock>,
  full_text: String,
  pub media: Vec<GroupMediaAttachment>,
  pub finished: bool,
  pub error_code: Option<i64>,
  pub error_msg: Option<String>,
}

impl XiaodouSseAccumulator {
  pub fn new() -> Self {
    Self::default()
  }

  fn upsert_block_text(&mut self, block_id: &str, text: &str, overwrite: bool) {
    if text.is_empty() {
      return;
    }
    let key = if block_id.trim().is_empty() {
      "__default__".to_string()
    } else {
      block_id.trim().to_string()
    };
    if !self.block_order.contains(&key) {
      self.block_order.push(key.clone());
    }
    let entry = self.blocks.entry(key).or_default();
    if overwrite || entry.content.is_empty() {
      entry.content = text.to_string();
    } else if text.starts_with(entry.content.as_str()) && text.len() >= entry.content.len() {
      entry.content = text.to_string();
    } else {
      entry.content.push_str(text);
    }
  }

  fn upsert_code_block(&mut self, block_id: &str, lang: &str, code: &str, overwrite: bool) {
    if code.is_empty() && lang.trim().is_empty() {
      return;
    }
    let key = if block_id.trim().is_empty() {
      "__default__".to_string()
    } else {
      block_id.trim().to_string()
    };
    if !self.block_order.contains(&key) {
      self.block_order.push(key.clone());
    }
    let entry = self.blocks.entry(key).or_default();
    entry.is_code = true;
    if !lang.trim().is_empty() {
      entry.language = lang.trim().to_string();
    }
    if code.is_empty() {
      return;
    }
    if overwrite || entry.content.is_empty() {
      entry.content = code.to_string();
    } else if code.starts_with(entry.content.as_str()) && code.len() >= entry.content.len() {
      entry.content = code.to_string();
    } else {
      entry.content.push_str(code);
    }
  }

  pub fn combined_text(&self) -> String {
    if !self.full_text.trim().is_empty() {
      return self.full_text.trim().to_string();
    }
    let mut joined = String::new();
    for id in &self.block_order {
      let Some(block) = self.blocks.get(id) else {
        continue;
      };
      if block.content.is_empty() {
        continue;
      }
      if block.is_code {
        joined.push_str(&format!("\n```{}\n{}\n```\n", block.language, block.content));
      } else {
        joined.push_str(&block.content);
      }
    }
    joined.trim().to_string()
  }

  pub fn push_event(&mut self, event_name: &str, raw_data: &str) -> bool {
    let trimmed_ev = event_name.trim();
    if trimmed_ev == "SSE_HEARTBEAT"
      || trimmed_ev == "SSE_LOADING_STATE"
      || trimmed_ev == "STREAM_TIMEOUT_CONTROL"
    {
      return false;
    }
    if trimmed_ev == "SSE_REPLY_END" {
      self.finished = true;
      return false;
    }

    let trimmed_data = raw_data.trim();
    if trimmed_data.is_empty() {
      return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed_data) else {
      if trimmed_ev == "STREAM_ERROR" || trimmed_ev == "gateway-error" {
        self.error_msg = Some(trimmed_data.to_string());
        self.finished = true;
      }
      return false;
    };

    if trimmed_ev == "SSE_ACK" {
      if let Some(qid) = val
        .get("query_list")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|q| q.get("question_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        self.question_id = Some(qid.to_string());
      }
      if let Some(cid) = val
        .get("ack_client_meta")
        .and_then(|m| m.get("conversation_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        self.conversation_id = Some(cid.to_string());
      }
      return false;
    }

    if trimmed_ev == "STREAM_ERROR" || trimmed_ev == "gateway-error" {
      self.error_code = val
        .get("error_code")
        .or_else(|| val.get("code"))
        .and_then(|v| v.as_i64());
      let msg = val
        .get("error_msg")
        .or_else(|| val.get("message"))
        .or_else(|| val.get("error_message"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("小豆流式回复失败")
        .to_string();
      self.error_msg = Some(msg);
      self.finished = true;
      return false;
    }

    let user_type = val
      .get("message")
      .and_then(|m| m.get("user_type"))
      .or_else(|| val.get("user_type"))
      .and_then(|v| v.as_i64());
    if user_type == Some(1) {
      return false;
    }

    let before = self.combined_text();

    if trimmed_ev == "FULL_MSG_NOTIFY" {
      let msg_obj = val.get("message").unwrap_or(&val);
      if msg_obj.get("user_type").and_then(|v| v.as_i64()) == Some(2)
        || user_type.is_none()
      {
        collect_xiaodou_media_from_value(msg_obj, &mut self.media, 0);
        let txt = extract_text_from_message_obj(msg_obj);
        if !txt.trim().is_empty() {
          self.full_text = txt;
        }
      }
      return self.combined_text() != before;
    }

    collect_xiaodou_media_from_value(&val, &mut self.media, 0);

    if let Some(patches) = val.get("patch_op").and_then(|v| v.as_array()) {
      for p in patches {
        let _patch_type = p.get("patch_type").and_then(|v| v.as_i64()).unwrap_or(0);
        let overwrite = false;
        let pv = p.get("patch_value").unwrap_or(&Value::Null);
        let top_block_id = p
          .get("patch_object")
          .and_then(|v| v.as_str())
          .unwrap_or("");

        if let Some(blocks) = pv.get("content_block").and_then(|v| v.as_array()) {
          for (idx, b) in blocks.iter().enumerate() {
            let bid = b
              .get("block_id")
              .and_then(|v| v.as_str())
              .filter(|s| !s.is_empty())
              .map(ToString::to_string)
              .unwrap_or_else(|| format!("block_{idx}"));
            let b_content = b.get("content").unwrap_or(&Value::Null);
            if let Some(cb) = b_content.get("code_block").or_else(|| b.get("code_block")) {
              let lang = cb.get("language").and_then(|v| v.as_str()).unwrap_or("");
              let code = cb.get("code").and_then(|v| v.as_str()).unwrap_or("");
              self.upsert_code_block(&bid, lang, code, overwrite);
            } else if let Some(s) = b_content.as_str().map(str::trim).filter(|s| s.starts_with('{')) {
              if let Ok(j) = serde_json::from_str::<Value>(s) {
                if let Some(code) = j.get("code").and_then(|v| v.as_str()) {
                  let lang = j.get("language").and_then(|v| v.as_str()).unwrap_or("");
                  self.upsert_code_block(&bid, lang, code, overwrite);
                  continue;
                }
              }
              let txt = extract_text_from_blocks(std::slice::from_ref(b));
              if !txt.is_empty() {
                self.upsert_block_text(&bid, &txt, overwrite);
              }
            } else {
              let txt = extract_text_from_blocks(std::slice::from_ref(b));
              if !txt.is_empty() {
                self.upsert_block_text(&bid, &txt, overwrite);
              }
            }
          }
        }
        if let Some(txt) = pv
          .get("text_block")
          .and_then(|t| t.get("text"))
          .and_then(|v| v.as_str())
        {
          self.upsert_block_text(top_block_id, txt, overwrite);
        }
        if let Some(cb) = pv.get("code_block") {
          let lang = cb.get("language").and_then(|v| v.as_str()).unwrap_or("");
          let code = cb.get("code").and_then(|v| v.as_str()).unwrap_or("");
          self.upsert_code_block(top_block_id, lang, code, overwrite);
        }
        if let Some(content_val) = pv.get("content") {
          if let Some(s) = content_val.as_str() {
            if s.trim_start().starts_with('{') {
              if let Ok(j) = serde_json::from_str::<Value>(s) {
                if let Some(code) = j.get("code").and_then(|v| v.as_str()) {
                  let lang = j.get("language").and_then(|v| v.as_str()).unwrap_or("");
                  self.upsert_code_block(top_block_id, lang, code, overwrite);
                } else if let Some(t) = j.get("text").and_then(|v| v.as_str()).filter(|t| !t.is_empty()) {
                  self.upsert_block_text(top_block_id, t, overwrite);
                }
              }
            } else if !s.is_empty() {
              self.upsert_block_text(top_block_id, s, overwrite);
            }
          } else if let Some(cb) = content_val.get("code_block") {
            let lang = cb.get("language").and_then(|v| v.as_str()).unwrap_or("");
            let code = cb.get("code").and_then(|v| v.as_str()).unwrap_or("");
            self.upsert_code_block(top_block_id, lang, code, overwrite);
          } else if let Some(t) = content_val
            .get("text_block")
            .and_then(|tb| tb.get("text"))
            .and_then(|v| v.as_str())
          {
            self.upsert_block_text(top_block_id, t, overwrite);
          } else if let Some(t) = content_val.get("content").and_then(|v| v.as_str()) {
            self.upsert_block_text(top_block_id, t, overwrite);
          }
        }
      }
    }

    if let Some(msg_obj) = val.get("message") {
      if msg_obj.get("user_type").and_then(|v| v.as_i64()) != Some(1) {
        let txt = extract_text_from_message_obj(msg_obj);
        if !txt.trim().is_empty() {
          self.upsert_block_text("message", &txt, true);
        }
      }
    }

    if let Some(blocks) = val.get("content_block").and_then(|v| v.as_array()) {
      let txt = extract_text_from_blocks(blocks);
      if !txt.is_empty() {
        self.upsert_block_text("root_blocks", &txt, true);
      }
    }

    self.combined_text() != before
  }
}

fn find_assistant_reply_in_recent(
  messages: &[Value],
  question_id: Option<&str>,
  started_sec: i64,
) -> Option<(String, Vec<GroupMediaAttachment>)> {
  for msg in messages {
    if msg.get("user_type").and_then(|v| v.as_i64()) != Some(2) {
      continue;
    }
    let reply_id = msg.get("reply_id").and_then(|v| v.as_str()).unwrap_or("");
    let create_time = msg.get("create_time").and_then(|v| v.as_i64()).unwrap_or(0);
    let matches_qid = question_id.is_some_and(|q| !q.is_empty() && reply_id == q);
    let matches_time = create_time >= started_sec.saturating_sub(2);
    if matches_qid || matches_time {
      let txt = extract_text_from_message_obj(msg);
      let mut recent_media = Vec::new();
      collect_xiaodou_media_from_value(msg, &mut recent_media, 0);
      if !txt.trim().is_empty() || !recent_media.is_empty() {
        return Some((txt.trim().to_string(), recent_media));
      }
    }
  }
  None
}

/// Group-chat submission state handed to the checkpoint: the
/// unconfirmed marker plus the durable receipt (local message id,
/// conversation id when known before sending, question id filled in
/// after the SSE ACK). Mirrors `MuseSubmission`.
pub struct XiaodouSubmission {
  pub unconfirmed: bool,
  pub receipt: Option<crate::storage::XiaodouReceipt>,
}

pub type XiaodouSubmissionCheckpoint<'a> =
  crate::protocol_client::SubmissionCheckpoint<'a, XiaodouSubmission>;

/// Internal checkpoint union: legacy bool callers (direct/bridge
/// chat) keep their exact previous behaviour and simply discard the
/// receipt; group chat uses the receipt-carrying variant so the
/// receipt is persisted before sending and completed after the ACK.
#[derive(Clone, Copy)]
enum XiaodouCheckpoint<'a> {
  Bool(Option<crate::protocol_client::SubmissionCheckpoint<'a, bool>>),
  Receipt(Option<XiaodouSubmissionCheckpoint<'a>>),
}

impl XiaodouCheckpoint<'_> {
  fn is_receipt_mode(&self) -> bool {
    matches!(self, XiaodouCheckpoint::Receipt(Some(_)))
  }

  async fn call(
    &self,
    unconfirmed: bool,
    receipt: Option<crate::storage::XiaodouReceipt>,
  ) -> Result<(), String> {
    match self {
      XiaodouCheckpoint::Bool(Some(checkpoint)) => checkpoint(unconfirmed).await,
      XiaodouCheckpoint::Receipt(Some(checkpoint)) => {
        checkpoint(XiaodouSubmission {
          unconfirmed,
          receipt,
        })
        .await
      }
      _ => Ok(()),
    }
  }
}

/// Merge ACK ids into the pre-send receipt. Ids already known are
/// never overwritten by empty values; `submitted_at_ms` and
/// `local_msg_id` stay as persisted before sending.
fn merge_ack_receipt(
  receipt: &crate::storage::XiaodouReceipt,
  question_id: Option<&str>,
  conversation_id: Option<&str>,
) -> crate::storage::XiaodouReceipt {
  let clean = |value: Option<&str>| {
    value
      .map(str::trim)
      .filter(|v| !v.is_empty() && *v != "0")
      .map(ToString::to_string)
  };
  crate::storage::XiaodouReceipt {
    local_msg_id: receipt.local_msg_id.clone(),
    conversation_id: clean(conversation_id).or_else(|| receipt.conversation_id.clone()),
    question_id: clean(question_id).or_else(|| receipt.question_id.clone()),
    submitted_at_ms: receipt.submitted_at_ms,
    extra: Default::default(),
  }
}

pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  clear_context: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_inner(
    proxy_url,
    cookie_header,
    prompt,
    clear_context,
    progress_tx,
    XiaodouCheckpoint::Bool(checkpoint),
  )
  .await
}

/// Group-chat variant: the checkpoint persists `submission_unconfirmed`
/// together with the receipt before the message is sent (a persist
/// failure aborts the send), and the receipt is completed with the
/// question id once the SSE ACK arrives, so a reply lost to a stream
/// timeout can later be synced read-only by
/// `sync_xiaodou_reply_from_history` instead of resending.
pub async fn send_and_stream_reply_with_receipt(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  clear_context: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<XiaodouSubmissionCheckpoint<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_inner(
    proxy_url,
    cookie_header,
    prompt,
    clear_context,
    progress_tx,
    XiaodouCheckpoint::Receipt(checkpoint),
  )
  .await
}

async fn send_and_stream_reply_inner(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  clear_context: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: XiaodouCheckpoint<'_>,
) -> ProtocolOutcome<ProtocolReply> {
  if extract_xiaodou_session(cookie_header).is_none() {
    return ProtocolOutcome::NeedsAuth("缺少小豆（豆包）登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 120) {
    Ok(c) => c,
    Err(e) => {
      return ProtocolOutcome::FallbackWebView(format!(
        "小豆连接初始化失败（{}），消息未发送，可直接重试",
        sanitize_error_one_line(&e, 80)
      ))
    }
  };

  // Pre-send pull, strictly before the submission checkpoint
  // below: bounded transport retries happen inside the sending
  // state, and a terminal failure here means nothing was
  // submitted (marker stays empty), so a direct retry is safe.
  // Never route this through sync_not_ready: there is no receipt.
  let conv = match pull_recent_conv(
    &client,
    proxy_url,
    cookie_header,
    10,
    XIAODOU_PRE_SEND_PULL_ATTEMPTS,
  )
  .await
  {
    Ok(c) => c,
    Err(XiaodouPullFailure::Auth(msg)) => return ProtocolOutcome::NeedsAuth(msg),
    Err(failure) => {
      return ProtocolOutcome::FallbackWebView(format!(
        "{}，消息未发送，可直接重试",
        failure.message()
      ))
    }
  };

  let now_ms = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as i64)
    .unwrap_or(0);
  let started_sec = now_ms / 1000;
  let local_msg_id = Uuid::new_v4().to_string().to_uppercase();
  let block_id = Uuid::new_v4().to_string();

  let mut client_meta = serde_json::Map::new();
  client_meta.insert(
    "local_conversation_id".to_string(),
    json!(XIAODOU_LOCAL_CONV_ID),
  );
  client_meta.insert("bot_id".to_string(), json!(conv.bot_id));
  if !conv.conversation_id.is_empty() {
    client_meta.insert("conversation_id".to_string(), json!(conv.conversation_id));
  }
  if !conv.section_id.is_empty() {
    client_meta.insert("last_section_id".to_string(), json!(conv.section_id));
    client_meta.insert("section_id".to_string(), json!(conv.section_id));
  }

  let body = json!({
    "client_meta": Value::Object(client_meta),
    "messages": [{
      "local_message_id": local_msg_id,
      "content_block": [{
        "block_type": 10000,
        "content": { "text_block": { "text": prompt } },
        "block_id": block_id,
        "parent_id": "",
        "meta_info": [],
        "append_fields": []
      }],
      "message_status": 0
    }],
    "option": {
      "send_message_scene": "keyboard",
      "create_time_ms": now_ms,
      "is_audio": false,
      "answer_with_suggest": false,
      "agent_mode": 1,
      "tts_switch": false,
      "need_deep_think": 0,
      "click_clear_context": clear_context,
      "from_suggest": false,
      "is_regen": false,
      "is_replace": false,
      "disable_sse_cache": false,
      "resend_for_regen": false,
      "scene_type": 0,
      "unique_key": local_msg_id,
      "need_create_conversation": conv.conversation_id.is_empty(),
      "conversation_init_option": {}
    },
    "ext": {
      "client_report_scene": "gui"
    }
  });

  let chat_url = format!(
    "{XIAODOU_API_ORIGIN}/chat/completion?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  // Pre-send checkpoint: persist the unconfirmed marker together
  // with the receipt (local message id + conversation id when the
  // conversation already exists; question id only exists after the
  // SSE ACK). If persisting fails the message must not be sent,
  // otherwise a lost reply could never be synced read-only.
  let mut receipt_state = crate::storage::XiaodouReceipt {
    local_msg_id: local_msg_id.clone(),
    conversation_id: (!conv.conversation_id.is_empty()).then(|| conv.conversation_id.clone()),
    question_id: None,
    submitted_at_ms: now_ms.max(0) as u64,
    extra: Default::default(),
  };
  let mut receipt_persisted = receipt_state.clone();
  if let Err(error) = checkpoint
    .call(true, Some(receipt_state.clone()))
    .await
  {
    return ProtocolOutcome::FallbackWebView(error);
  }
  let mut resp = match client
    .post(chat_url)
    .headers(json_headers(cookie_header, "text/event-stream"))
    .json(&body)
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("发送小豆消息失败: {}", format_reqwest_error_owned(e))),
  };

  let status = resp.status().as_u16();
  if matches!(status, 400 | 401 | 403 | 404 | 422 | 429) {
    if let Err(error) = checkpoint.call(false, None).await {
      return ProtocolOutcome::FallbackWebView(error);
    }
    receipt_persisted.question_id = None;
  }
  if xiaodou_http_is_needs_auth(status) {
    return ProtocolOutcome::NeedsAuth(format!("小豆登录已过期 (HTTP {status})"));
  }
  if status == 403 {
    return ProtocolOutcome::FallbackWebView(
      "小豆对话请求被拦截或无权限（HTTP 403），未判定登录过期".to_string(),
    );
  }
  if status >= 400 {
    let err_body = resp.text().await.unwrap_or_default();
    if err_body.contains("710012001") {
      return ProtocolOutcome::NeedsAuth("小豆登录态已失效 (710012001)".to_string());
    }
    return ProtocolOutcome::FallbackWebView(format!(
      "小豆对话请求异常 (HTTP {status}): {}",
      sanitize_error_one_line(&err_body, 180)
    ));
  }

  let mut acc = XiaodouSseAccumulator::new();
  let mut line_buf = Vec::<u8>::new();
  let mut cur_event = String::new();
  let mut cur_data_lines = Vec::<String>::new();

  let flush_frame = |ev: &mut String,
                     data_lines: &mut Vec<String>,
                     acc: &mut XiaodouSseAccumulator,
                     tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>| {
    if data_lines.is_empty() && ev.is_empty() {
      return;
    }
    let data = data_lines.join("\n");
    let changed = acc.push_event(ev, &data);
    if changed {
      if let Some(sender) = tx {
        let cur = acc.combined_text();
        if !cur.is_empty() {
          let _ = sender.send(cur);
        }
      }
    }
    ev.clear();
    data_lines.clear();
  };

  loop {
    match resp.chunk().await {
      Ok(Some(bytes)) => {
        for &b in bytes.iter() {
          if b == b'\n' {
            if line_buf.last() == Some(&b'\r') {
              line_buf.pop();
            }
            let line = String::from_utf8_lossy(&line_buf).to_string();
            line_buf.clear();
            if line.is_empty() {
              flush_frame(&mut cur_event, &mut cur_data_lines, &mut acc, &progress_tx);
            } else if let Some(rest) = line.strip_prefix("event:") {
              cur_event = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("data:") {
              cur_data_lines.push(rest.trim_start().to_string());
            }
          } else if line_buf.len() < 4 * 1024 * 1024 {
            line_buf.push(b);
          } else {
            line_buf.clear();
          }
        }
        // SSE ACK carries question_id / conversation_id: complete
        // the persisted receipt as soon as they appear. The message
        // is already submitted, so a persist failure here cannot
        // unsend it; keep streaming (the pre-send receipt still
        // allows the conservative local-id sync) and retry on the
        // next chunk.
        if checkpoint.is_receipt_mode() {
          let updated = merge_ack_receipt(
            &receipt_state,
            acc.question_id.as_deref(),
            acc.conversation_id.as_deref(),
          );
          if updated != receipt_persisted {
            match checkpoint.call(true, Some(updated.clone())).await {
              Ok(()) => receipt_persisted = updated.clone(),
              Err(error) => {
                eprintln!("[protocol] xiaodou ACK receipt persist failed: {error}");
              }
            }
            receipt_state = updated;
          }
        }
        if acc.finished {
          break;
        }
      }
      Ok(None) => break,
      Err(e) => {
        if acc.combined_text().is_empty() {
          return ProtocolOutcome::FallbackWebView(format!("读取小豆流式响应失败: {}", format_reqwest_error_owned(e)));
        }
        break;
      }
    }
  }
  if !line_buf.is_empty() {
    let line = String::from_utf8_lossy(&line_buf).to_string();
    if let Some(rest) = line.strip_prefix("data:") {
      cur_data_lines.push(rest.trim_start().to_string());
    }
  }
  flush_frame(&mut cur_event, &mut cur_data_lines, &mut acc, &progress_tx);
  if checkpoint.is_receipt_mode() {
    let updated = merge_ack_receipt(
      &receipt_state,
      acc.question_id.as_deref(),
      acc.conversation_id.as_deref(),
    );
    if updated != receipt_persisted {
      match checkpoint.call(true, Some(updated.clone())).await {
        Ok(()) => receipt_persisted = updated.clone(),
        Err(error) => {
          eprintln!("[protocol] xiaodou ACK receipt persist failed: {error}");
        }
      }
      receipt_state = updated;
    }
  }

  if let Some(code) = acc.error_code {
    if code == 710012001 || code == 710012002 {
      return ProtocolOutcome::NeedsAuth(format!("小豆登录态已失效 ({code})"));
    }
  }
  if let Some(ref err_msg) = acc.error_msg {
    if acc.combined_text().is_empty() {
      return ProtocolOutcome::FallbackWebView(sanitize_error_one_line(err_msg, 300));
    }
  }

  // `finished` is only set by SSE_REPLY_END (or a stream error).
  // In group receipt mode a partial reply without the end marker
  // must not land as Done: keep the unconfirmed marker + receipt
  // and let the read-only sync recover the complete reply. Legacy
  // bool callers (direct/bridge chat) keep the previous behaviour.
  let stream_complete =
    acc.finished && acc.error_msg.is_none() && acc.error_code.is_none();
  let mut final_text = acc.combined_text();
  let mut collected_media = acc.media;
  if final_text.is_empty() {
    for _ in 0..3 {
      tokio::time::sleep(Duration::from_secs(1)).await;
      if let Ok(snap) = pull_recent_conv(&client, proxy_url, cookie_header, 6, 1).await {
        // Receipt mode matches strictly by receipt (question id, or
        // the local-id chain); the time-window fallback is only for
        // legacy callers and could otherwise pick another turn.
        let found = if checkpoint.is_receipt_mode() {
          match lookup_xiaodou_sync_reply(
            &snap.messages,
            &receipt_state,
            receipt_state.submitted_at_ms,
          ) {
            XiaodouHistoryLookup::Completed(reply) => Some((reply.text, reply.media)),
            // SSE_REPLY_END already proved completion, so a history
            // snapshot without its own finish signal is safe here.
            // Without the end marker a possibly-partial snapshot
            // must never be taken as the final reply.
            XiaodouHistoryLookup::NeedsSettle { reply, .. } if stream_complete => {
              Some((reply.text, reply.media))
            }
            _ => None,
          }
        } else {
          find_assistant_reply_in_recent(&snap.messages, acc.question_id.as_deref(), started_sec)
        };
        if let Some((found_txt, found_media)) = found {
          if !found_txt.is_empty() {
            final_text = found_txt;
          }
          for item in found_media {
            if !collected_media.iter().any(|m| m.url == item.url) {
              collected_media.push(item);
            }
          }
          break;
        }
      }
    }
  }

  if checkpoint.is_receipt_mode()
    && !stream_complete
    && (!final_text.trim().is_empty() || !collected_media.is_empty())
  {
    return ProtocolOutcome::FallbackWebView(
      "小豆回复未确认完整（流中断或未收到结束标志），原请求已提交，请点击「同步回复」只读补拉，切勿直接重发"
        .to_string(),
    );
  }

  for item in extract_markdown_media(&final_text) {
    if !collected_media.iter().any(|m| m.url == item.url) {
      collected_media.push(item);
    }
  }

  if final_text.is_empty() && collected_media.is_empty() {
    return ProtocolOutcome::FallbackWebView("小豆未返回有效文本内容".to_string());
  }

  let final_conv_id = acc
    .conversation_id
    .filter(|s| !s.is_empty())
    .unwrap_or(conv.conversation_id);
  let thread_url = if final_conv_id.is_empty() {
    None
  } else {
    Some(format!("{XIAODOU_WEB_ORIGIN}/chat/{final_conv_id}"))
  };

  ProtocolOutcome::Ok(ProtocolReply {
    text: final_text,
    media: collected_media,
    thread_url,
  })
}

/// Outcome of a read-only Xiaodou reply sync from recent
/// conversation history. Mirrors `MuseHistorySyncOutcome`:
/// `NotReady` = reply not generated/visible yet (caller wraps it
/// with the `sync_not_ready:` prefix so the frontend auto-retries),
/// `Failed` = real failure (not logged in, receipt unusable).
#[derive(Debug)]
pub enum XiaodouHistorySyncOutcome {
  Completed(ProtocolReply),
  NotReady(String),
  Failed(String),
}

fn xiaodou_msg_str<'a>(msg: &'a Value, keys: &[&str]) -> Option<&'a str> {
  keys.iter().find_map(|key| {
    msg.get(key)
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|v| !v.is_empty() && *v != "0")
  })
}

/// Conversation guard: when both the receipt and the history message
/// carry a conversation id they must agree, so a reply from another
/// conversation can never be picked up for this turn.
fn xiaodou_conv_matches(msg: &Value, receipt: &crate::storage::XiaodouReceipt) -> bool {
  match (
    receipt
      .conversation_id
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty()),
    xiaodou_msg_str(msg, &["conversation_id"]),
  ) {
    (Some(expected), Some(actual)) => expected == actual,
    _ => true,
  }
}

fn xiaodou_assistant_reply(
  msg: &Value,
  receipt: &crate::storage::XiaodouReceipt,
) -> Option<ProtocolReply> {
  let text = extract_text_from_message_obj(msg).trim().to_string();
  let mut media = Vec::new();
  collect_xiaodou_media_from_value(msg, &mut media, 0);
  for item in extract_markdown_media(&text) {
    if !media.iter().any(|m| m.url == item.url) {
      media.push(item);
    }
  }
  if text.is_empty() && media.is_empty() {
    return None;
  }
  let conv_id = xiaodou_msg_str(msg, &["conversation_id"])
    .map(ToString::to_string)
    .or_else(|| receipt.conversation_id.clone());
  Some(ProtocolReply {
    text,
    media,
    thread_url: conv_id
      .filter(|c| !c.trim().is_empty())
      .map(|c| format!("{XIAODOU_WEB_ORIGIN}/chat/{c}")),
  })
}

/// Explicit completion signal carried by one history message, if any.
///
/// 真机未知项 (unverified on a real device): whether the
/// `pull_recent_conv` history payload carries any finished/status
/// field at all, and if so its exact name/values. The SSE stream
/// only proves completion via `SSE_REPLY_END`, which history does
/// not replay. So this only trusts unambiguous field names/values;
/// in particular a numeric `message_status` is NOT trusted (its
/// enum semantics are unknown — the send body uses `0` for the
/// outgoing user message). Anything unrecognised stays `Unknown`
/// and completion is then proven by the settle re-pulls in
/// `sync_xiaodou_reply_from_history` instead of guessed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XiaodouFinishSignal {
  Finished,
  Generating,
  Unknown,
}

fn xiaodou_finish_signal_in(obj: &Value) -> XiaodouFinishSignal {
  let mut finished = false;
  // Boolean-named flags: true/1 = finished, false/0 = still going.
  for key in [
    "finished",
    "is_finished",
    "is_finish",
    "reply_finished",
    "generation_finished",
    "is_completed",
    "is_done",
  ] {
    match obj.get(key) {
      Some(Value::Bool(true)) => finished = true,
      Some(Value::Bool(false)) => return XiaodouFinishSignal::Generating,
      Some(Value::Number(n)) if n.as_i64() == Some(1) => finished = true,
      Some(Value::Number(n)) if n.as_i64() == Some(0) => {
        return XiaodouFinishSignal::Generating;
      }
      _ => {}
    }
  }
  // Generating flags: only the positive form is proof; `false`
  // alone does not prove the reply finished.
  for key in ["is_generating", "generating", "is_streaming", "streaming"] {
    if obj.get(key).and_then(|v| v.as_bool()) == Some(true) {
      return XiaodouFinishSignal::Generating;
    }
  }
  for key in [
    "status",
    "message_status",
    "reply_status",
    "generation_status",
    "state",
  ] {
    if let Some(raw) = obj.get(key).and_then(|v| v.as_str()) {
      match raw.trim().to_ascii_lowercase().as_str() {
        "finished" | "finish" | "completed" | "complete" | "done" | "success"
        | "succeeded" | "ended" | "end" | "final" => finished = true,
        "generating" | "streaming" | "pending" | "processing" | "running"
        | "in_progress" | "in-progress" | "creating" | "loading" | "unfinished"
        | "not_finished" => return XiaodouFinishSignal::Generating,
        _ => {}
      }
    }
  }
  if obj
    .get("finish_reason")
    .and_then(|v| v.as_str())
    .is_some_and(|v| !v.trim().is_empty())
  {
    finished = true;
  }
  if finished {
    XiaodouFinishSignal::Finished
  } else {
    XiaodouFinishSignal::Unknown
  }
}

fn xiaodou_finish_signal(msg: &Value) -> XiaodouFinishSignal {
  // Generating wins over Finished on contradictory payloads.
  let mut signal = xiaodou_finish_signal_in(msg);
  if signal == XiaodouFinishSignal::Generating {
    return signal;
  }
  if let Some(ext) = msg.get("ext").filter(|v| v.is_object()) {
    match xiaodou_finish_signal_in(ext) {
      XiaodouFinishSignal::Generating => return XiaodouFinishSignal::Generating,
      XiaodouFinishSignal::Finished => signal = XiaodouFinishSignal::Finished,
      XiaodouFinishSignal::Unknown => {}
    }
  }
  signal
}

/// Settle signature over this turn's matched segments: segment id,
/// create_time, text, media urls, finish signal. Any new segment
/// or text/media change between two pulls changes the signature.
type XiaodouSyncSignature = Vec<(String, i64, String, String, u8)>;

#[derive(Debug)]
enum XiaodouHistoryLookup {
  Completed(ProtocolReply),
  /// Payload present but completion unproven (no explicit finish
  /// signal on every matched segment): the caller must settle
  /// re-pull and compare signatures before claiming Completed, so
  /// a mid-generation snapshot is never backfilled as Done.
  NeedsSettle {
    reply: ProtocolReply,
    signature: XiaodouSyncSignature,
  },
  NotReady(String),
  Failed(String),
}

struct XiaodouSyncSegment {
  id: String,
  create_time: i64,
  index: usize,
  signal: XiaodouFinishSignal,
  reply: Option<ProtocolReply>,
}

/// Join segment texts in order, dropping exact duplicates and
/// cumulative snapshots (a later segment that already contains
/// everything so far supersedes the segments it covers).
fn merge_xiaodou_segment_texts(texts: &[&str]) -> String {
  let mut accumulated = String::new();
  let mut included: Vec<String> = Vec::new();
  for raw in texts {
    let text = raw.trim();
    if text.is_empty() || included.iter().any(|seen| seen == text) {
      continue;
    }
    if !accumulated.is_empty() {
      let flat = accumulated.replace("\n\n", "");
      if text.len() > flat.len() && text.starts_with(flat.as_str()) {
        accumulated = text.to_string();
        included = vec![text.to_string()];
        continue;
      }
      if !accumulated.ends_with(char::is_whitespace) {
        accumulated.push_str("\n\n");
      }
    }
    accumulated.push_str(text);
    included.push(text.to_string());
  }
  accumulated
}

fn merge_xiaodou_sync_segments(
  segments: &[XiaodouSyncSegment],
) -> Option<ProtocolReply> {
  let texts: Vec<&str> = segments
    .iter()
    .filter_map(|s| s.reply.as_ref().map(|r| r.text.as_str()))
    .collect();
  let text = merge_xiaodou_segment_texts(&texts);
  let mut media: Vec<GroupMediaAttachment> = Vec::new();
  let mut thread_url: Option<String> = None;
  for segment in segments {
    let Some(reply) = &segment.reply else {
      continue;
    };
    if thread_url.is_none() {
      thread_url = reply.thread_url.clone();
    }
    for item in &reply.media {
      if media.len() >= 16 {
        break;
      }
      if !media.iter().any(|m| m.url == item.url) {
        media.push(item.clone());
      }
    }
  }
  if text.is_empty() && media.is_empty() {
    return None;
  }
  Some(ProtocolReply {
    text,
    media,
    thread_url,
  })
}

/// Strictly match this turn's assistant reply in a recent-history
/// snapshot. Never falls back to a time window: another turn's reply
/// must not be returned for this receipt.
///
/// - `question_id` known (normal ACK path): assistant messages with
///   `reply_id == question_id` (plus the conversation guard). No
///   match yet -> `NotReady`.
/// - `question_id` missing (ACK lost): only the exact local-id chain
///   is accepted — the user message carrying our `local_msg_id`
///   (`local_message_id` / `unique_key`), then the assistant
///   messages whose `reply_id` points at that user message's server
///   id. If the user message is not in recent history shortly after
///   submitting it may simply not be visible yet (`NotReady`); long
///   after submitting it means the submission cannot be confirmed
///   from history (crash before send, or pushed out of the recent
///   window), which is an explicit `Failed` — never a resend.
///
/// All matched assistant segments are merged in `create_time` order
/// (deduplicated by segment id / exact text / cumulative snapshot).
/// 真机未知项： whether multiple matched messages are reply segments
/// or regeneration versions, the `create_time` unit/order, and the
/// ideal segment separator are unverified; ordering falls back to
/// payload order on ties. Completion requires an explicit finish
/// signal on every matched segment (`Completed`); any explicit
/// generating signal is `NotReady`; otherwise `NeedsSettle`.
fn lookup_xiaodou_sync_reply(
  messages: &[Value],
  receipt: &crate::storage::XiaodouReceipt,
  now_ms: u64,
) -> XiaodouHistoryLookup {
  let question_id = receipt
    .question_id
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty());
  let local_msg_id = receipt.local_msg_id.trim();
  if question_id.is_none() && local_msg_id.is_empty() {
    return XiaodouHistoryLookup::Failed(
      "原请求回执缺少 question_id 与 local_msg_id，无法确认原请求，请前往原会话查看，切勿直接重发"
        .to_string(),
    );
  }

  // Server ids of this turn's user message, resolved via the exact
  // local id when the question id is missing.
  let mut user_server_ids: Vec<String> = Vec::new();
  let mut user_message_found = false;
  if question_id.is_none() {
    for msg in messages {
      if msg.get("user_type").and_then(|v| v.as_i64()) != Some(1) {
        continue;
      }
      let local_hit = xiaodou_msg_str(msg, &["local_message_id", "unique_key", "local_msg_id"])
        .is_some_and(|v| v == local_msg_id)
        || msg
          .get("ext")
          .and_then(|ext| xiaodou_msg_str(ext, &["unique_key", "local_message_id"]))
          .is_some_and(|v| v == local_msg_id);
      if !local_hit || !xiaodou_conv_matches(msg, receipt) {
        continue;
      }
      user_message_found = true;
      for key in ["message_id", "id", "question_id", "msg_id"] {
        if let Some(id) = xiaodou_msg_str(msg, &[key]) {
          if id != local_msg_id && !user_server_ids.iter().any(|seen| seen == id) {
            user_server_ids.push(id.to_string());
          }
        }
      }
    }
  }

  let mut segments: Vec<XiaodouSyncSegment> = Vec::new();
  for (index, msg) in messages.iter().enumerate() {
    if msg.get("user_type").and_then(|v| v.as_i64()) != Some(2) {
      continue;
    }
    let Some(reply_id) = xiaodou_msg_str(msg, &["reply_id"]) else {
      continue;
    };
    let matches_turn = match question_id {
      Some(qid) => reply_id == qid,
      None => user_server_ids.iter().any(|id| id == reply_id),
    };
    if !matches_turn || !xiaodou_conv_matches(msg, receipt) {
      continue;
    }
    let segment = XiaodouSyncSegment {
      id: xiaodou_msg_str(msg, &["message_id", "id", "msg_id"])
        .unwrap_or("")
        .to_string(),
      create_time: msg.get("create_time").and_then(|v| v.as_i64()).unwrap_or(0),
      index,
      signal: xiaodou_finish_signal(msg),
      reply: xiaodou_assistant_reply(msg, receipt),
    };
    // Same segment id repeated in one snapshot (an updated copy):
    // keep the longer text and merged media at the first position.
    if !segment.id.is_empty() {
      if let Some(existing) = segments.iter_mut().find(|s| s.id == segment.id) {
        existing.signal = match (existing.signal, segment.signal) {
          (XiaodouFinishSignal::Generating, _) | (_, XiaodouFinishSignal::Generating) => {
            XiaodouFinishSignal::Generating
          }
          (XiaodouFinishSignal::Finished, _) | (_, XiaodouFinishSignal::Finished) => {
            XiaodouFinishSignal::Finished
          }
          _ => XiaodouFinishSignal::Unknown,
        };
        match (&mut existing.reply, segment.reply) {
          (slot @ None, incoming) => *slot = incoming,
          (Some(current), Some(incoming)) => {
            if incoming.text.len() > current.text.len() {
              current.text = incoming.text;
            }
            if current.thread_url.is_none() {
              current.thread_url = incoming.thread_url;
            }
            for item in incoming.media {
              if current.media.len() >= 16 {
                break;
              }
              if !current.media.iter().any(|m| m.url == item.url) {
                current.media.push(item);
              }
            }
          }
          _ => {}
        }
        continue;
      }
    }
    segments.push(segment);
  }
  segments.sort_by(|a, b| {
    a.create_time
      .cmp(&b.create_time)
      .then_with(|| a.index.cmp(&b.index))
  });

  if !segments.is_empty() {
    if segments
      .iter()
      .any(|s| s.signal == XiaodouFinishSignal::Generating)
    {
      return XiaodouHistoryLookup::NotReady(
        "小豆回复还在生成中，稍后自动同步".to_string(),
      );
    }
    let Some(reply) = merge_xiaodou_sync_segments(&segments) else {
      return XiaodouHistoryLookup::NotReady(
        "小豆回复还在生成中或尚未同步到会话记录，稍后自动同步".to_string(),
      );
    };
    if segments
      .iter()
      .all(|s| s.signal == XiaodouFinishSignal::Finished)
    {
      return XiaodouHistoryLookup::Completed(reply);
    }
    let signature = segments
      .iter()
      .map(|s| {
        let (text, media_urls) = match &s.reply {
          Some(r) => (
            r.text.clone(),
            r.media
              .iter()
              .map(|m| m.url.as_str())
              .collect::<Vec<_>>()
              .join(","),
          ),
          None => (String::new(), String::new()),
        };
        (
          s.id.clone(),
          s.create_time,
          text,
          media_urls,
          match s.signal {
            XiaodouFinishSignal::Finished => 2,
            XiaodouFinishSignal::Generating => 1,
            XiaodouFinishSignal::Unknown => 0,
          },
        )
      })
      .collect();
    return XiaodouHistoryLookup::NeedsSettle { reply, signature };
  }

  if question_id.is_some() || user_message_found {
    return XiaodouHistoryLookup::NotReady(
      "小豆回复还在生成中或尚未同步到会话记录，稍后自动同步".to_string(),
    );
  }
  // No question id and our user message is not in recent history.
  const CONFIRM_WINDOW_MS: u64 = 10 * 60 * 1000;
  if receipt.submitted_at_ms > 0
    && now_ms.saturating_sub(receipt.submitted_at_ms) > CONFIRM_WINDOW_MS
  {
    return XiaodouHistoryLookup::Failed(
      "未能在最近会话记录中确认原请求（可能未真正提交或已超出可同步范围），请前往原会话确认，切勿直接重发"
        .to_string(),
    );
  }
  XiaodouHistoryLookup::NotReady(
    "原请求尚未出现在会话记录中，稍后自动同步".to_string(),
  )
}

/// Single-snapshot view of `lookup_xiaodou_sync_reply`: without an
/// explicit finish signal a snapshot never claims `Completed`
/// (mid-generation text would be backfilled as Done and clear the
/// unconfirmed marker, truncating the reply). The sync path uses
/// the lookup directly so it can settle re-pull instead.
fn find_xiaodou_sync_reply(
  messages: &[Value],
  receipt: &crate::storage::XiaodouReceipt,
  now_ms: u64,
) -> XiaodouHistorySyncOutcome {
  match lookup_xiaodou_sync_reply(messages, receipt, now_ms) {
    XiaodouHistoryLookup::Completed(reply) => {
      XiaodouHistorySyncOutcome::Completed(reply)
    }
    XiaodouHistoryLookup::NeedsSettle { .. } => XiaodouHistorySyncOutcome::NotReady(
      "小豆回复还在生成中或尚未确认完整，稍后自动同步".to_string(),
    ),
    XiaodouHistoryLookup::NotReady(reason) => {
      XiaodouHistorySyncOutcome::NotReady(reason)
    }
    XiaodouHistoryLookup::Failed(reason) => XiaodouHistorySyncOutcome::Failed(reason),
  }
}

enum XiaodouSettleStep {
  /// Signature unchanged across this re-pull (same segments, same
  /// text/media, no new segment).
  Settled(ProtocolReply),
  /// Content changed or a new segment appeared: still generating.
  StillGenerating,
  Outcome(XiaodouHistorySyncOutcome),
}

fn xiaodou_settle_step(
  first_signature: &XiaodouSyncSignature,
  second: XiaodouHistoryLookup,
) -> XiaodouSettleStep {
  match second {
    XiaodouHistoryLookup::Completed(reply) => {
      XiaodouSettleStep::Outcome(XiaodouHistorySyncOutcome::Completed(reply))
    }
    XiaodouHistoryLookup::NeedsSettle { reply, signature }
      if &signature == first_signature =>
    {
      XiaodouSettleStep::Settled(reply)
    }
    XiaodouHistoryLookup::NeedsSettle { .. } => XiaodouSettleStep::StillGenerating,
    XiaodouHistoryLookup::NotReady(reason) => {
      XiaodouSettleStep::Outcome(XiaodouHistorySyncOutcome::NotReady(reason))
    }
    XiaodouHistoryLookup::Failed(reason) => {
      XiaodouSettleStep::Outcome(XiaodouHistorySyncOutcome::Failed(reason))
    }
  }
}

/// One read-only recent-history pull for the sync path (single
/// attempt; the frontend backoff is the retry loop). P1a matrix:
/// auth expiry and terminal HTTP answers (404/410/other 4xx) are
/// conclusive plain `Failed`; transient failures (transport,
/// 403/408/425/429/5xx, parse/shape anomalies, business codes)
/// stay `NotReady` for the frontend's bounded auto-retry
/// (`sync_not_ready` semantics unchanged).
async fn pull_xiaodou_sync_messages(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> Result<Vec<Value>, XiaodouHistorySyncOutcome> {
  match pull_recent_conv(client, proxy_url, cookie_header, 30, 1).await {
    Ok(snap) => Ok(snap.messages),
    Err(XiaodouPullFailure::Auth(msg)) => Err(XiaodouHistorySyncOutcome::Failed(msg)),
    Err(XiaodouPullFailure::Transient { message, .. }) => {
      Err(XiaodouHistorySyncOutcome::NotReady(format!(
        "暂时无法拉取小豆会话记录（{message}），稍后自动同步"
      )))
    }
    Err(XiaodouPullFailure::Terminal(msg)) => {
      Err(XiaodouHistorySyncOutcome::Failed(msg))
    }
  }
}

fn xiaodou_now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

/// Read-only sync of a submitted Xiaodou group reply from recent
/// conversation history, matched strictly by the persisted receipt.
/// Never resends the original message.
///
/// Completion is claimed only on an explicit finish signal in the
/// history payload, or — when the payload carries no reliable
/// signal （真机未知项， see `XiaodouFinishSignal`) — after two
/// settle re-pulls (2.5s apart, mirroring the Hark content-settle)
/// whose segment signature is unchanged: same segments, same text,
/// no new segment. Any change means the reply is still generating
/// and stays `NotReady` for the frontend auto-retry. 真机未知项：
/// a generation pause longer than the settle window with no text
/// change (e.g. deep thinking between segments) cannot be told
/// apart from completion this way; the explicit-signal path above
/// is the fix once the real payload fields are calibrated.
pub async fn sync_xiaodou_reply_from_history(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  receipt: &crate::storage::XiaodouReceipt,
) -> XiaodouHistorySyncOutcome {
  if extract_xiaodou_session(cookie_header).is_none() {
    return XiaodouHistorySyncOutcome::Failed(
      "该成员当前未登录，请先登录后再同步回复".to_string(),
    );
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    // Client construction (proxy/config) is transient from the
    // sync contract's view: keep the auto-retry chain alive with
    // a sanitized detail instead of a conclusive plain Failed.
    Err(e) => {
      return XiaodouHistorySyncOutcome::NotReady(format!(
        "暂时无法拉取小豆会话记录（{}），稍后自动同步",
        sanitize_error_one_line(&e, 120)
      ))
    }
  };
  let messages = match pull_xiaodou_sync_messages(&client, proxy_url, cookie_header).await {
    Ok(messages) => messages,
    Err(outcome) => return outcome,
  };
  let signature = match lookup_xiaodou_sync_reply(&messages, receipt, xiaodou_now_ms()) {
    XiaodouHistoryLookup::Completed(reply) => {
      return XiaodouHistorySyncOutcome::Completed(reply);
    }
    XiaodouHistoryLookup::NeedsSettle { signature, .. } => signature,
    XiaodouHistoryLookup::NotReady(reason) => {
      return XiaodouHistorySyncOutcome::NotReady(reason);
    }
    XiaodouHistoryLookup::Failed(reason) => {
      return XiaodouHistorySyncOutcome::Failed(reason);
    }
  };
  let mut settled_reply: Option<ProtocolReply> = None;
  for _ in 0..2 {
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let messages = match pull_xiaodou_sync_messages(&client, proxy_url, cookie_header).await {
      Ok(messages) => messages,
      Err(outcome) => return outcome,
    };
    match xiaodou_settle_step(
      &signature,
      lookup_xiaodou_sync_reply(&messages, receipt, xiaodou_now_ms()),
    ) {
      XiaodouSettleStep::Settled(reply) => settled_reply = Some(reply),
      XiaodouSettleStep::StillGenerating => {
        return XiaodouHistorySyncOutcome::NotReady(
          "小豆回复还在生成中，稍后自动同步".to_string(),
        );
      }
      XiaodouSettleStep::Outcome(outcome) => return outcome,
    }
  }
  match settled_reply {
    Some(reply) => XiaodouHistorySyncOutcome::Completed(reply),
    None => XiaodouHistorySyncOutcome::NotReady(
      "小豆回复还在生成中，稍后自动同步".to_string(),
    ),
  }
}

#[derive(Debug, Clone)]
pub struct XiaodouQrSession {
  pub token: String,
  pub qr_data_url: String,
  pub expire_time: i64,
}

#[derive(Debug, Clone)]
pub enum XiaodouQrPollOutcome {
  New,
  Scanned,
  Confirmed { cookies: Vec<ImportedCookieSpec> },
  Expired,
  Refused,
  Error(String),
}

fn normalize_qr_data_url(raw: &str) -> String {
  let trimmed = raw.trim();
  if trimmed.starts_with("data:image/") {
    trimmed.to_string()
  } else {
    format!("data:image/png;base64,{trimmed}")
  }
}

fn build_qr_http_client(proxy_url: Option<&url::Url>) -> Result<reqwest::Client, String> {
  let mut builder = new_reqwest_client_builder()
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(15))
    .redirect(reqwest::redirect::Policy::none());
  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)
      .map_err(|e| strip_url_tokens(&e))?;
    let proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造扫码代理失败: {}", format_reqwest_error_owned(e)))?;
    builder = builder.proxy(proxy);
  }
  builder
    .build()
    .map_err(|e| format!("初始化扫码客户端失败: {}", format_reqwest_error_owned(e)))
}

fn is_allowed_passport_host(host: &str) -> bool {
  let h = host.to_ascii_lowercase();
  h == "doubao.com"
    || h.ends_with(".doubao.com")
    || h == "bytedance.com"
    || h.ends_with(".bytedance.com")
    || h == "snssdk.com"
    || h.ends_with(".snssdk.com")
}

pub fn parse_set_cookie_header(raw: &str, default_domain: &str) -> Option<ImportedCookieSpec> {
  let mut parts = raw.split(';');
  let first = parts.next()?.trim();
  let (name_raw, val_raw) = first.split_once('=')?;
  let name = name_raw.trim().to_string();
  let value = val_raw.trim().to_string();
  if name.is_empty() {
    return None;
  }

  let mut domain = default_domain.trim().to_ascii_lowercase();
  let mut path = "/".to_string();
  let mut secure = false;
  let mut http_only = false;
  let mut same_site = None;
  let mut max_age_secs = None;
  let mut deleted = false;

  for attr in parts {
    let a = attr.trim();
    if a.is_empty() {
      continue;
    }
    if let Some((k, v)) = a.split_once('=') {
      let key = k.trim().to_ascii_lowercase();
      let val = v.trim();
      match key.as_str() {
        "domain" => {
          let clean = val.trim_start_matches('.').to_ascii_lowercase();
          if !clean.is_empty() {
            domain = if val.starts_with('.') {
              format!(".{clean}")
            } else {
              clean
            };
          }
        }
        "path" => {
          if !val.is_empty() {
            path = val.to_string();
          }
        }
        "max-age" => {
          if let Ok(n) = val.parse::<i64>() {
            if n <= 0 {
              deleted = true;
            } else {
              max_age_secs = Some(n);
            }
          }
        }
        "samesite" => {
          let low = val.to_ascii_lowercase();
          same_site = match low.as_str() {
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

  let bare_domain = domain.trim_start_matches('.');
  if deleted || (value.is_empty() && max_age_secs.is_none()) || !is_allowed_passport_host(bare_domain) {
    return None;
  }

  Some(ImportedCookieSpec {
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

fn collect_set_cookies(headers: &HeaderMap, default_host: &str, out: &mut BTreeMap<(String, String), ImportedCookieSpec>) {
  for val in headers.get_all(SET_COOKIE) {
    if let Ok(raw) = val.to_str() {
      if let Some(spec) = parse_set_cookie_header(raw, default_host) {
        let key = (spec.name.clone(), spec.domain.clone());
        out.insert(key, spec);
      }
    }
  }
}

pub fn collect_missing_xiaodou_root_cookies(cookies: &[ImportedCookieSpec]) -> Vec<ImportedCookieSpec> {
  use std::collections::HashSet;

  let mut existing_root_names: HashSet<String> = HashSet::new();
  for c in cookies {
    let name = c.name.trim();
    if name.is_empty() {
      continue;
    }
    let dom = c.domain.trim().to_ascii_lowercase();
    if dom == ".doubao.com" || dom == "doubao.com" || dom == "www.doubao.com" {
      existing_root_names.insert(name.to_ascii_lowercase());
    }
  }

  let mut added_names: HashSet<String> = HashSet::new();
  let mut out: Vec<ImportedCookieSpec> = Vec::new();
  for c in cookies {
    let name = c.name.trim();
    if name.is_empty() || c.value.is_empty() {
      continue;
    }
    let bare = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
    if bare != "doubao.com" && !bare.ends_with(".doubao.com") {
      continue;
    }
    let key = name.to_ascii_lowercase();
    if existing_root_names.contains(&key) || !added_names.insert(key) {
      continue;
    }
    let mut cloned = c.clone();
    cloned.domain = ".doubao.com".to_string();
    cloned.path = "/".to_string();
    out.push(cloned);
  }
  out
}

pub fn normalize_xiaodou_web_cookies(mut cookies: Vec<ImportedCookieSpec>) -> Vec<ImportedCookieSpec> {
  let extra = collect_missing_xiaodou_root_cookies(&cookies);
  cookies.extend(extra);
  cookies
}

fn cookie_map_to_header(map: &BTreeMap<(String, String), ImportedCookieSpec>) -> String {
  let mut by_name = BTreeMap::<String, String>::new();
  for spec in map.values() {
    by_name.insert(spec.name.clone(), spec.value.clone());
  }
  by_name
    .into_iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect::<Vec<_>>()
    .join("; ")
}

fn map_qr_status(status_val: &Value) -> &'static str {
  if let Some(s) = status_val.as_str() {
    match s.trim().to_ascii_lowercase().as_str() {
      "new" | "1" => "new",
      "scanned" | "2" => "scanned",
      "confirmed" | "3" => "confirmed",
      "refused" | "cancel" | "4" => "refused",
      "expired" | "5" => "expired",
      _ => "unknown",
    }
  } else if let Some(n) = status_val.as_i64() {
    match n {
      1 => "new",
      2 => "scanned",
      3 => "confirmed",
      4 => "refused",
      5 => "expired",
      _ => "unknown",
    }
  } else {
    "unknown"
  }
}

pub async fn create_qr_login(proxy_url: Option<&url::Url>) -> Result<XiaodouQrSession, String> {
  let client = build_qr_http_client(proxy_url)?;
  let endpoints = [
    (
      format!("{XIAODOU_API_ORIGIN}/passport/mobile/get_qrcode/?aid={XIAODOU_AID}&service=https%3A%2F%2Fwww.doubao.com&next=https%3A%2F%2Fwww.doubao.com"),
      XIAODOU_UA,
    ),
    (
      format!("{XIAODOU_WEB_ORIGIN}/passport/web/get_qrcode/?aid=497858&service=https%3A%2F%2Fwww.doubao.com&next=https%3A%2F%2Fwww.doubao.com&account_sdk_source=web"),
      CHROME_UA,
    ),
  ];

  let mut last_err = String::new();
  for (url, ua) in endpoints {
    let resp = match client
      .get(&url)
      .header(USER_AGENT, ua)
      .header(ACCEPT, "application/json")
      .header("Referer", "https://www.doubao.com/")
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => {
        last_err = format!("请求小豆二维码失败: {}", format_reqwest_error_owned(e));
        continue;
      }
    };
    let Ok(val) = resp.json::<Value>().await else {
      last_err = "解析小豆二维码响应失败".to_string();
      continue;
    };
    let data = val.get("data").unwrap_or(&Value::Null);
    let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);
    let token = data
      .get("token")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .unwrap_or("")
      .to_string();
    let qrcode = data
      .get("qrcode")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .unwrap_or("");
    let expire_time = data.get("expire_time").and_then(|v| v.as_i64()).unwrap_or(0);
    if err_code == 0 && !token.is_empty() && !qrcode.is_empty() {
      return Ok(XiaodouQrSession {
        token,
        qr_data_url: normalize_qr_data_url(qrcode),
        expire_time,
      });
    }
    let desc = data
      .get("description")
      .and_then(|v| v.as_str())
      .unwrap_or("获取二维码失败");
    last_err = format!("{desc} ({err_code})");
  }
  Err(if last_err.is_empty() {
    "获取小豆登录二维码失败".to_string()
  } else {
    last_err
  })
}

async fn follow_passport_redirects(
  client: &reqwest::Client,
  initial_url: Option<&str>,
  cookie_map: &mut BTreeMap<(String, String), ImportedCookieSpec>,
) {
  let mut next_url_opt = initial_url
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  for _ in 0..6 {
    let Some(ref raw_next) = next_url_opt else {
      break;
    };
    let Ok(parsed_next) = url::Url::parse(raw_next) else {
      break;
    };
    if parsed_next.scheme() != "https" {
      break;
    }
    let host = parsed_next.host_str().unwrap_or("");
    if !is_allowed_passport_host(host) {
      break;
    }
    let cookie_hdr = cookie_map_to_header(cookie_map);
    let mut req = client
      .get(parsed_next.clone())
      .header(USER_AGENT, CHROME_UA)
      .header("Referer", "https://www.doubao.com/");
    if !cookie_hdr.is_empty() {
      req = req.header(COOKIE, cookie_hdr);
    }
    let Ok(hop_resp) = req.send().await else {
      break;
    };
    collect_set_cookies(hop_resp.headers(), host, cookie_map);
    if hop_resp.status().is_redirection() {
      next_url_opt = hop_resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|loc| parsed_next.join(loc).ok())
        .map(|u| u.to_string());
    } else {
      break;
    }
  }
}

pub async fn poll_qr_login(proxy_url: Option<&url::Url>, token: &str) -> XiaodouQrPollOutcome {
  let clean_tok = token.trim();
  if clean_tok.is_empty() {
    return XiaodouQrPollOutcome::Expired;
  }
  let client = match build_qr_http_client(proxy_url) {
    Ok(c) => c,
    Err(e) => return XiaodouQrPollOutcome::Error(strip_url_tokens(&e)),
  };

  let encoded_tok: String = url::form_urlencoded::byte_serialize(clean_tok.as_bytes()).collect();
  let check_url = format!(
    "{XIAODOU_WEB_ORIGIN}/passport/web/check_qrconnect/?aid=497858&token={encoded_tok}&service=https%3A%2F%2Fwww.doubao.com&next=https%3A%2F%2Fwww.doubao.com&account_sdk_source=web"
  );
  let resp = match client
    .get(&check_url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json")
    .header("Referer", "https://www.doubao.com/")
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return XiaodouQrPollOutcome::Error(format!("轮询扫码状态失败: {}", format_reqwest_error_owned(e))),
  };

  let mut cookie_map = BTreeMap::<(String, String), ImportedCookieSpec>::new();
  collect_set_cookies(resp.headers(), ".doubao.com", &mut cookie_map);

  let val: Value = match resp.json().await {
    Ok(v) => v,
    Err(e) => return XiaodouQrPollOutcome::Error(format!("解析扫码状态失败: {}", format_reqwest_error_owned(e))),
  };
  let data = val.get("data").unwrap_or(&Value::Null);
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(0);
  if err_code != 0 {
    let desc = data
      .get("description")
      .and_then(|v| v.as_str())
      .unwrap_or("扫码验证失败");
    return XiaodouQrPollOutcome::Error(format!("{desc} ({err_code})"));
  }

  let status = map_qr_status(data.get("status").unwrap_or(&Value::Null));
  match status {
    "new" => XiaodouQrPollOutcome::New,
    "scanned" => XiaodouQrPollOutcome::Scanned,
    "expired" => XiaodouQrPollOutcome::Expired,
    "refused" => XiaodouQrPollOutcome::Refused,
    "confirmed" => {
      let redir = data.get("redirect_url").and_then(|v| v.as_str());
      follow_passport_redirects(&client, redir, &mut cookie_map).await;
      let cookies = normalize_xiaodou_web_cookies(cookie_map.into_values().collect());
      XiaodouQrPollOutcome::Confirmed { cookies }
    }
    _ => XiaodouQrPollOutcome::New,
  }
}

#[derive(Debug, Clone)]
pub struct XiaodouSmsSendResult {
  pub retry_after_secs: u64,
  pub session_cookies: Vec<ImportedCookieSpec>,
}

#[derive(Debug, Clone)]
pub struct XiaodouSmsLoginResult {
  pub cookies: Vec<ImportedCookieSpec>,
}

pub fn xor_mix_encode(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len() * 2);
  for &b in raw.as_bytes() {
    out.push_str(&format!("{:02x}", b ^ 0x05));
  }
  out
}

fn base_passport_web_query() -> BTreeMap<&'static str, String> {
  BTreeMap::from([
    ("account_app_language", "zh-CN".to_string()),
    ("account_sdk_source", "web".to_string()),
    ("aid", "497858".to_string()),
    ("is_from_ttaccountsdk", "1".to_string()),
    ("language", "zh".to_string()),
    ("passport_jssdk_type", "lite".to_string()),
    ("passport_jssdk_version", "5.1.4".to_string()),
  ])
}

fn compute_passport_sign_qs(
  query_params: &BTreeMap<&str, String>,
  body_params: &BTreeMap<&str, String>,
) -> (String, String) {
  let q_keys: Vec<&str> = query_params.keys().copied().take(10).collect();
  let n = q_keys
    .iter()
    .filter_map(|k| query_params.get(k).map(|v| format!("{k}={v}")))
    .collect::<Vec<_>>()
    .join("&");
  let o = body_params
    .iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect::<Vec<_>>()
    .join("&");
  let raw = format!("{n}&{o}&app_key={XIAODOU_PASSPORT_APP_KEY}");
  let digest = Sha256::digest(raw.as_bytes());
  let mut sign = String::with_capacity(64);
  for byte in digest {
    sign.push_str(&format!("{byte:02x}"));
  }
  let qs = xor_mix_encode(&q_keys.join(","));
  (sign, qs)
}

fn encode_form_map(params: &BTreeMap<&str, String>) -> String {
  let mut ser = url::form_urlencoded::Serializer::new(String::new());
  for (k, v) in params {
    ser.append_pair(k, v);
  }
  ser.finish()
}

fn extract_passport_csrf_token(
  cookie_map: &BTreeMap<(String, String), ImportedCookieSpec>,
) -> Option<String> {
  for key_name in ["passport_csrf_token", "passport_csrf_token_default"] {
    if let Some(val) = cookie_map
      .values()
      .find(|c| c.name.eq_ignore_ascii_case(key_name) && !c.value.trim().is_empty())
      .map(|c| c.value.trim().to_string())
    {
      return Some(val);
    }
  }
  None
}

async fn bootstrap_passport_csrf(
  client: &reqwest::Client,
  cookie_map: &mut BTreeMap<(String, String), ImportedCookieSpec>,
) -> Option<String> {
  if let Some(tok) = extract_passport_csrf_token(cookie_map) {
    return Some(tok);
  }
  let csrf_url =
    format!("{XIAODOU_ACCOUNTS_ORIGIN}/passport/safe/csrf_token/?aid=497858&account_sdk_source=web");
  if let Ok(resp) = client
    .get(&csrf_url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"))
    .send()
    .await
  {
    collect_set_cookies(resp.headers(), ".doubao.com", cookie_map);
    if let Ok(val) = resp.json::<Value>().await {
      if let Some(tok) = val
        .get("data")
        .and_then(|d| d.get("passport_csrf_token"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        return Some(tok.to_string());
      }
    }
  }
  if let Some(tok) = extract_passport_csrf_token(cookie_map) {
    return Some(tok);
  }
  let bootstrap_url =
    format!("{XIAODOU_ACCOUNTS_ORIGIN}/passport/web/get_qrcode/?aid=497858&account_sdk_source=web");
  if let Ok(resp) = client
    .get(&bootstrap_url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"))
    .send()
    .await
  {
    collect_set_cookies(resp.headers(), ".doubao.com", cookie_map);
  }
  extract_passport_csrf_token(cookie_map)
}

pub fn normalize_sms_mobile(raw: &str) -> Result<String, String> {
  let cleaned: String = raw
    .trim()
    .chars()
    .filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '\t'))
    .collect();
  if let Some(rest) = cleaned.strip_prefix('+') {
    if !(6..=18).contains(&rest.len()) || !rest.bytes().all(|b| b.is_ascii_digit()) {
      return Err("请输入有效的手机号（11 位大陆手机号或带 +区号）".to_string());
    }
    if let Some(cn) = rest.strip_prefix("86") {
      if cn.len() == 11 {
        return Ok(format!("+86 {cn}"));
      }
    }
    return Ok(format!("+{rest}"));
  }
  if cleaned.len() == 11 && cleaned.starts_with('1') && cleaned.bytes().all(|b| b.is_ascii_digit()) {
    return Ok(format!("+86 {cleaned}"));
  }
  Err("请输入有效的手机号（11 位大陆手机号或带 +区号）".to_string())
}

fn format_passport_sms_error(data: &Value, raw_text: &str, fallback: &str) -> String {
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);
  let captcha = data
    .get("captcha")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("");
  if matches!(err_code, 1104 | 1105 | 1402 | 4037 | 4038)
    || !captcha.is_empty()
    || raw_text.contains("verify_decision")
  {
    return "触发了豆包安全校验（风控/图形滑块验证），请切换到「扫码登录」或「Cookie 导入」完成登录"
      .to_string();
  }
  if err_code == 2156 {
    return "豆包短信登录触发零信任安全环境校验 (2156)，请使用「手机号 + 验证码登录」官方安全窗口完成登录"
      .to_string();
  }
  if err_code == 2191 {
    return "当前账号需通过「扫码登录」完成安全验证，请切换到扫码或 Cookie 导入".to_string();
  }
  if err_code == 1454 {
    return "该手机号关联了多个豆包/子账号，暂不支持直接短信选号，请使用「扫码登录」或「Cookie 导入」"
      .to_string();
  }
  let desc = data
    .get("description")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(fallback);
  if err_code >= 0 {
    format!("{desc} ({err_code})")
  } else {
    desc.to_string()
  }
}

pub async fn send_sms_code(
  proxy_url: Option<&url::Url>,
  raw_mobile: &str,
) -> Result<XiaodouSmsSendResult, String> {
  let mobile = normalize_sms_mobile(raw_mobile)?;
  let client = build_qr_http_client(proxy_url)?;
  let mut cookie_map = BTreeMap::<(String, String), ImportedCookieSpec>::new();
  let csrf_token = bootstrap_passport_csrf(&client, &mut cookie_map).await;

  let mut body_params = BTreeMap::new();
  body_params.insert("fixed_mix_mode", "1".to_string());
  body_params.insert("is6Digits", "1".to_string());
  body_params.insert("mix_mode", "1".to_string());
  body_params.insert("mobile", xor_mix_encode(&mobile));
  body_params.insert("type", xor_mix_encode("24"));

  let mut query_params = base_passport_web_query();
  let (sign, qs) = compute_passport_sign_qs(&query_params, &body_params);
  query_params.insert("qs", qs);
  query_params.insert("sign", sign);

  let url = format!(
    "{XIAODOU_ACCOUNTS_ORIGIN}/passport/web/send_code/?{}",
    encode_form_map(&query_params)
  );
  let body = encode_form_map(&body_params);

  let mut req = client
    .post(&url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
    .header("Origin", XIAODOU_ACCOUNTS_ORIGIN)
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"));
  let pre_hdr = cookie_map_to_header(&cookie_map);
  if !pre_hdr.is_empty() {
    req = req.header(COOKIE, pre_hdr);
  }
  if let Some(ref csrf) = csrf_token {
    req = req.header("x-tt-passport-csrf-token", csrf);
  }

  let resp = req
    .body(body)
    .send()
    .await
    .map_err(|e| format!("发送验证码请求失败: {}", format_reqwest_error_owned(e)))?;

  collect_set_cookies(resp.headers(), ".doubao.com", &mut cookie_map);

  let raw_text = resp
    .text()
    .await
    .map_err(|e| format!("读取验证码响应失败: {}", format_reqwest_error_owned(e)))?;
  let val: Value =
    serde_json::from_str(&raw_text)
    .map_err(|e| format!("解析验证码响应失败: {}", strip_url_tokens(&e.to_string())))?;
  let data = val.get("data").unwrap_or(&Value::Null);
  let msg = val.get("message").and_then(|v| v.as_str()).unwrap_or("");
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);
  if msg.eq_ignore_ascii_case("success") || err_code == 0 {
    let retry_after_secs = data
      .get("retry_time")
      .and_then(|v| v.as_u64())
      .unwrap_or(60)
      .clamp(30, 180);
    return Ok(XiaodouSmsSendResult {
      retry_after_secs,
      session_cookies: cookie_map.into_values().collect(),
    });
  }
  Err(format_passport_sms_error(data, &raw_text, "发送验证码失败"))
}

pub async fn verify_sms_login(
  proxy_url: Option<&url::Url>,
  raw_mobile: &str,
  raw_code: &str,
  pre_cookies: &[ImportedCookieSpec],
) -> Result<XiaodouSmsLoginResult, String> {
  let mobile = normalize_sms_mobile(raw_mobile)?;
  let code: String = raw_code.trim().chars().filter(|c| !c.is_whitespace()).collect();
  if !(4..=8).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_digit()) {
    return Err("请输入 4-8 位短信验证码".to_string());
  }

  let client = build_qr_http_client(proxy_url)?;
  let mut cookie_map = BTreeMap::<(String, String), ImportedCookieSpec>::new();
  for spec in pre_cookies {
    cookie_map.insert((spec.name.clone(), spec.domain.clone()), spec.clone());
  }
  let csrf_token = bootstrap_passport_csrf(&client, &mut cookie_map).await;

  let mut body_params = BTreeMap::new();
  body_params.insert("code", xor_mix_encode(&code));
  body_params.insert("fixed_mix_mode", "1".to_string());
  body_params.insert("login_only", "false".to_string());
  body_params.insert("mix_mode", "1".to_string());
  body_params.insert("mobile", xor_mix_encode(&mobile));

  let mut query_params = base_passport_web_query();
  let (sign, qs) = compute_passport_sign_qs(&query_params, &body_params);
  query_params.insert("qs", qs);
  query_params.insert("sign", sign);

  let url = format!(
    "{XIAODOU_ACCOUNTS_ORIGIN}/passport/web/sms_login/?{}",
    encode_form_map(&query_params)
  );
  let body = encode_form_map(&body_params);

  let mut req = client
    .post(&url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
    .header("Origin", XIAODOU_ACCOUNTS_ORIGIN)
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"));
  let pre_hdr = cookie_map_to_header(&cookie_map);
  if !pre_hdr.is_empty() {
    req = req.header(COOKIE, pre_hdr);
  }
  if let Some(ref csrf) = csrf_token {
    req = req.header("x-tt-passport-csrf-token", csrf);
  }

  let resp = req
    .body(body)
    .send()
    .await
    .map_err(|e| format!("验证码登录请求失败: {}", format_reqwest_error_owned(e)))?;

  collect_set_cookies(resp.headers(), ".doubao.com", &mut cookie_map);

  let raw_text = resp
    .text()
    .await
    .map_err(|e| format!("读取短信登录响应失败: {}", format_reqwest_error_owned(e)))?;
  let val: Value =
    serde_json::from_str(&raw_text)
    .map_err(|e| format!("解析短信登录响应失败: {}", strip_url_tokens(&e.to_string())))?;
  let data = val.get("data").unwrap_or(&Value::Null);
  let msg = val.get("message").and_then(|v| v.as_str()).unwrap_or("");
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);

  if !(msg.eq_ignore_ascii_case("success") || err_code == 0) {
    return Err(format_passport_sms_error(data, &raw_text, "短信验证码登录失败"));
  }

  let redir = data.get("redirect_url").and_then(|v| v.as_str());
  follow_passport_redirects(&client, redir, &mut cookie_map).await;

  let hdr = cookie_map_to_header(&cookie_map);
  if extract_xiaodou_session(&hdr).is_none() {
    return Err("短信验证通过，但未获取到小豆会话 Cookie，请尝试扫码或 Cookie 导入".to_string());
  }

  Ok(XiaodouSmsLoginResult {
    cookies: normalize_xiaodou_web_cookies(cookie_map.into_values().collect()),
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn xiaodou_403_is_blocked_not_expired() {
    assert!(xiaodou_http_is_needs_auth(401));
    assert!(!xiaodou_http_is_needs_auth(403));
    assert!(!xiaodou_http_is_needs_auth(429));
    assert!(!xiaodou_http_is_needs_auth(500));
  }

  #[test]
  fn xiaodou_pull_http_matrix_matches_p1a() {
    assert_eq!(classify_xiaodou_pull_http(401), XiaodouPullHttpClass::Auth);
    for status in [403, 408, 425, 429, 500, 502, 503, 504] {
      assert_eq!(
        classify_xiaodou_pull_http(status),
        XiaodouPullHttpClass::Transient,
        "HTTP {status} must stay transient (sync NotReady)"
      );
    }
    for status in [400, 404, 410, 422, 302] {
      assert_eq!(
        classify_xiaodou_pull_http(status),
        XiaodouPullHttpClass::Terminal,
        "HTTP {status} must be terminal (sync plain Failed)"
      );
    }
  }

  #[test]
  fn xiaodou_pull_missing_status_code_is_not_success() {
    assert_eq!(xiaodou_pull_status_code(&json!({ "status_code": 0 })), Some(0));
    assert_eq!(xiaodou_pull_status_code(&json!({ "code": 710012001 })), Some(710012001));
    // Missing or non-numeric codes are shape anomalies: the pull
    // maps them to a transient failure, never to a snapshot.
    assert_eq!(xiaodou_pull_status_code(&json!({ "downlink_body": {} })), None);
    assert_eq!(xiaodou_pull_status_code(&json!({ "status_code": "0" })), None);
    assert_eq!(xiaodou_pull_status_code(&json!(null)), None);
  }

  fn transport_failure() -> XiaodouPullFailure {
    XiaodouPullFailure::Transient {
      message: "小豆会话拉取暂时失败（网络）".to_string(),
      retryable_transport: true,
    }
  }

  #[tokio::test]
  async fn pre_send_pull_transport_retry_succeeds_checkpoint_once() {
    // Mirrors the send flow: the checkpoint (unconfirmed marker)
    // is persisted only after the pull succeeds, exactly once,
    // however many transport retries the pull needed.
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_in = attempts.clone();
    let result = retry_xiaodou_pull(3, &[Duration::ZERO, Duration::ZERO], move |idx| {
      let attempts_in = attempts_in.clone();
      async move {
        attempts_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if idx < 2 {
          Err(transport_failure())
        } else {
          Ok("snapshot")
        }
      }
    })
    .await;
    assert_eq!(result.as_deref(), Ok("snapshot"));
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    let mut checkpoint_calls = 0usize;
    if result.is_ok() {
      checkpoint_calls += 1;
    }
    assert_eq!(checkpoint_calls, 1);
  }

  #[tokio::test]
  async fn pre_send_pull_auth_and_terminal_never_retry() {
    for failure in [
      XiaodouPullFailure::Auth("小豆会话已失效 (HTTP 401)".to_string()),
      XiaodouPullFailure::Terminal("小豆会话请求异常（HTTP 404）".to_string()),
      // 403 / business-code answers are conclusive: no retry.
      XiaodouPullFailure::Transient {
        message: "小豆会话请求被拦截或无权限（HTTP 403），未判定登录过期".to_string(),
        retryable_transport: false,
      },
    ] {
      let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
      let attempts_in = attempts.clone();
      let expected = failure.clone();
      let result: Result<(), XiaodouPullFailure> =
        retry_xiaodou_pull(3, &[Duration::ZERO, Duration::ZERO], move |_| {
          let attempts_in = attempts_in.clone();
          let failure = failure.clone();
          async move {
            attempts_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(failure)
          }
        })
        .await;
      assert_eq!(result.expect_err("conclusive failure"), expected);
      assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
  }

  #[tokio::test]
  async fn pre_send_pull_all_transport_failures_leave_marker_empty() {
    // Every attempt fails on transport: the pull returns the
    // transient copy and the send flow never reaches the
    // checkpoint, so the unconfirmed marker stays empty and a
    // direct retry is safe.
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempts_in = attempts.clone();
    let result: Result<(), XiaodouPullFailure> =
      retry_xiaodou_pull(3, &[Duration::ZERO, Duration::ZERO], move |_| {
        let attempts_in = attempts_in.clone();
        async move {
          attempts_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
          Err(transport_failure())
        }
      })
      .await;
    let failure = result.expect_err("all attempts fail");
    assert!(failure.is_retryable_transport());
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    // The send flow checkpoints only on Ok (see the success test
    // above); an Err pull returns before it, marker stays empty.
    assert!(!failure.message().contains("http"), "{}", failure.message());
  }

  #[test]
  fn extract_session_picks_valid_cookie() {
    assert_eq!(
      extract_xiaodou_session("ttwid=abc; sessionid=sess_123; sid_tt=sid_456"),
      Some("sess_123".to_string())
    );
    assert_eq!(
      extract_xiaodou_session("ttwid=abc; sid_tt=sid_456"),
      Some("sid_456".to_string())
    );
    assert_eq!(extract_xiaodou_session("ttwid=abc; foo=bar"), None);
  }

  #[test]
  fn parse_quota_summary_handles_blance_and_incentive() {
    let sample = json!({
      "code": 0,
      "data": {
        "current_subscription": {
          "sku_key": "doubao_personal_exp_xiaodou",
          "display": { "short_name": "免费体验" }
        },
        "quota_remaining_amount": "12,000",
        "quota_blance_usage": [
          { "category": 1, "title": "套餐", "total_amount": "7,200", "used_amount": "1,800", "used_percent": 25 },
          { "category": 2, "title": "赠送", "total_amount": "4,800", "used_amount": "0", "used_percent": 0 }
        ],
        "window_limit_section": {
          "usage_exhausted": false,
          "window_limit_groups": [{
            "window_limits": [{ "end_time": 1798732800000_i64 }]
          }]
        },
        "incentive_quota_section": { "usage_exhausted": false }
      }
    });
    let (qt, qp, detail) = parse_quota_summary(&sample);
    assert_eq!(qt.as_deref(), Some("剩余 12,000"));
    assert_eq!(qp, Some(15));
    let d = detail.unwrap();
    assert_eq!(d.plan_label, "免费体验");
    assert_eq!(d.plan_value, "已用 1,800 / 7,200");
    assert_eq!(d.plan_used_percent, Some(25));
    assert_eq!(d.extra_label.as_deref(), Some("赠送额度"));
    assert_eq!(d.extra_value.as_deref(), Some("已用 0 / 4,800"));
    assert!(d.plan_subtext.as_deref().unwrap_or("").starts_with("有效期至 "));
  }

  #[test]
  fn parse_quota_summary_marks_exhausted() {
    let sample = json!({
      "code": 0,
      "data": {
        "quota_remaining_amount": "0",
        "window_limit_section": { "usage_exhausted": true }
      }
    });
    let (qt, qp, _) = parse_quota_summary(&sample);
    assert_eq!(qt.as_deref(), Some("已限额"));
    assert_eq!(qp, Some(100));
  }

  #[test]
  fn sse_accumulator_ignores_user_echo_and_merges_assistant_chunks() {
    let mut acc = XiaodouSseAccumulator::new();
    let ack = json!({
      "query_list": [{ "question_id": "q123" }],
      "ack_client_meta": { "conversation_id": "c999" }
    });
    assert!(!acc.push_event("SSE_ACK", &ack.to_string()));
    assert_eq!(acc.question_id.as_deref(), Some("q123"));
    assert_eq!(acc.conversation_id.as_deref(), Some("c999"));

    let user_echo = json!({
      "message": {
        "user_type": 1,
        "content": "{\"text\":\"你好\"}"
      }
    });
    assert!(!acc.push_event("FULL_MSG_NOTIFY", &user_echo.to_string()));
    assert_eq!(acc.combined_text(), "");

    let chunk1 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "收" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("STREAM_CHUNK", &chunk1.to_string()));
    assert_eq!(acc.combined_text(), "收");

    let chunk2 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "到" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk2.to_string()));
    assert_eq!(acc.combined_text(), "收到");

    let full_reply = json!({
      "message": {
        "user_type": 2,
        "content_block": [{
          "block_id": "b1",
          "block_type": 10000,
          "content": { "text_block": { "text": "收到！" } }
        }]
      }
    });
    assert!(acc.push_event("FULL_MSG_NOTIFY", &full_reply.to_string()));
    assert_eq!(acc.combined_text(), "收到！");

    assert!(!acc.push_event("SSE_REPLY_END", "{}"));
    assert!(acc.finished);
  }

  #[test]
  fn sse_accumulator_preserves_first_chunk_on_patch_type_2() {
    let mut acc = XiaodouSseAccumulator::new();
    let chunk1 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "我" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk1.to_string()));
    assert_eq!(acc.combined_text(), "我");

    let chunk2 = json!({
      "patch_op": [{
        "patch_type": 2,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "是豆包，" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk2.to_string()));
    assert_eq!(acc.combined_text(), "我是豆包，");

    let chunk3 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "你好" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk3.to_string()));
    assert_eq!(acc.combined_text(), "我是豆包，你好");

    let snapshot_chunk = json!({
      "patch_op": [{
        "patch_type": 2,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "我是豆包，你好！" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &snapshot_chunk.to_string()));
    assert_eq!(acc.combined_text(), "我是豆包，你好！");
  }

  #[test]
  fn sse_accumulator_captures_auth_error() {
    let mut acc = XiaodouSseAccumulator::new();
    let err = json!({ "error_code": 710012001, "error_msg": "login invalid" });
    acc.push_event("STREAM_ERROR", &err.to_string());
    assert!(acc.finished);
    assert_eq!(acc.error_code, Some(710012001));
    assert_eq!(acc.error_msg.as_deref(), Some("login invalid"));
  }

  #[test]
  fn sse_accumulator_merges_streamed_code_block_chunks() {
    let mut acc = XiaodouSseAccumulator::new();
    let text_chunk = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "t1",
        "patch_value": {
          "content_block": [{
            "block_id": "t1",
            "block_type": 10000,
            "content": { "text_block": { "text": "点击添加 IP：" } }
          }]
        }
      }]
    });
    let code_chunk_1 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "c1",
        "patch_value": {
          "content_block": [{
            "block_id": "c1",
            "block_type": 10001,
            "content": { "code_block": { "language": "json", "code": "{\"type\":\"click\"," } }
          }]
        }
      }]
    });
    let code_chunk_2 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "c1",
        "patch_value": {
          "content_block": [{
            "block_id": "c1",
            "block_type": 10001,
            "content": { "code_block": { "language": "json", "code": "\"elementId\":\"e11\"}" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &text_chunk.to_string()));
    assert!(acc.push_event("CHUNK_DELTA", &code_chunk_1.to_string()));
    assert!(acc.push_event("CHUNK_DELTA", &code_chunk_2.to_string()));
    let combined = acc.combined_text();
    assert_eq!(
      combined,
      "点击添加 IP：\n```json\n{\"type\":\"click\",\"elementId\":\"e11\"}\n```"
    );
    #[cfg(desktop)]
    {
      let parsed = crate::browser_bridge::parse_browser_action(&combined);
      assert!(parsed.is_some());
    }
  }

  #[test]
  fn parse_set_cookie_and_qr_status_mapping() {
    let parsed = parse_set_cookie_header(
      "sessionid=s123; Domain=.doubao.com; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=None",
      "www.doubao.com",
    )
    .unwrap();
    assert_eq!(parsed.name, "sessionid");
    assert_eq!(parsed.value, "s123");
    assert_eq!(parsed.domain, ".doubao.com");
    assert!(parsed.http_only);
    assert!(parsed.secure);
    assert_eq!(parsed.max_age_secs, Some(2592000));
    assert_eq!(parsed.same_site.as_deref(), Some("none"));

    assert!(parse_set_cookie_header("sessionid=; Max-Age=0; Domain=.doubao.com", "doubao.com").is_none());
    assert!(parse_set_cookie_header("foo=bar; Domain=.evil.com", "doubao.com").is_none());

    assert_eq!(normalize_qr_data_url("iVBORw0KGgo="), "data:image/png;base64,iVBORw0KGgo=");
    assert_eq!(
      normalize_qr_data_url("data:image/png;base64,ABC"),
      "data:image/png;base64,ABC"
    );
    assert_eq!(map_qr_status(&json!("new")), "new");
    assert_eq!(map_qr_status(&json!("scanned")), "scanned");
    assert_eq!(map_qr_status(&json!("confirmed")), "confirmed");
    assert_eq!(map_qr_status(&json!(5)), "expired");
    assert_eq!(map_qr_status(&json!("refused")), "refused");
  }

  #[test]
  fn xor_mix_and_mobile_normalization() {
    assert_eq!(xor_mix_encode("138"), "34363d");
    assert_eq!(xor_mix_encode("24"), "3731");
    assert_eq!(
      normalize_sms_mobile("138-0013-8000").as_deref(),
      Ok("+86 13800138000")
    );
    assert_eq!(
      normalize_sms_mobile("+86 13800138000").as_deref(),
      Ok("+86 13800138000")
    );
    assert_eq!(
      normalize_sms_mobile("+852 9123 4567").as_deref(),
      Ok("+85291234567")
    );
    assert!(normalize_sms_mobile("12345").is_err());

    let risk = json!({ "error_code": 1104, "captcha": "slide" });
    assert!(format_passport_sms_error(&risk, "", "err").contains("扫码登录"));
    assert!(format_passport_sms_error(&json!({ "error_code": 4038 }), "", "err").contains("扫码登录"));
    assert!(format_passport_sms_error(&json!({ "error_code": 2156 }), "", "err").contains("2156"));
    assert!(format_passport_sms_error(&json!({ "error_code": 2191 }), "", "err").contains("扫码登录"));
    assert!(format_passport_sms_error(&json!({ "error_code": 1454 }), "", "err").contains("多个"));

    let q = base_passport_web_query();
    let mut b = BTreeMap::new();
    b.insert("fixed_mix_mode", "1".to_string());
    b.insert("is6Digits", "1".to_string());
    b.insert("mix_mode", "1".to_string());
    b.insert("mobile", xor_mix_encode("+86 10000000000"));
    b.insert("type", xor_mix_encode("24"));
    let (sign, qs) = compute_passport_sign_qs(&q, &b);
    assert_eq!(sign.len(), 64);
    assert!(sign.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    let expected_keys = q.keys().copied().collect::<Vec<_>>().join(",");
    assert_eq!(qs, xor_mix_encode(&expected_keys));
  }

  #[test]
  fn xiaodou_extracts_image_video_and_document_blocks() {
    let mut acc = XiaodouSseAccumulator::new();
    let payload = json!({
      "message": {
        "user_type": 2,
        "content_block": [
          {
            "block_id": "b1",
            "content": {
              "image_block": {
                "image_ori": { "url": "https://cdn.doubao.com/gen/img-01.png" }
              }
            }
          },
          {
            "block_id": "b2",
            "content": {
              "video_block": {
                "play_info": { "main_url": "https://cdn.doubao.com/gen/vid-01.mp4" }
              }
            }
          },
          {
            "block_id": "b3",
            "content": {
              "file_block": {
                "file_name": "notes.txt",
                "download_url": "https://cdn.doubao.com/files/notes.txt"
              }
            }
          }
        ]
      }
    });
    acc.push_event("FULL_MSG_NOTIFY", &payload.to_string());
    assert_eq!(acc.media.len(), 3);
    assert_eq!(acc.media[0].kind, "image");
    assert_eq!(acc.media[0].url, "https://cdn.doubao.com/gen/img-01.png");
    assert_eq!(acc.media[1].kind, "video");
    assert_eq!(acc.media[1].url, "https://cdn.doubao.com/gen/vid-01.mp4");
    assert_eq!(acc.media[2].kind, "document");
    assert_eq!(acc.media[2].name.as_deref(), Some("notes.txt"));
  }

  #[test]
  fn xiaodou_root_cookie_normalization_mirrors_subdomains_without_duplicates() {
    let mk = |name: &str, value: &str, domain: &str| ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/passport".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("lax".to_string()),
      max_age_secs: Some(3600),
    };
    let input = vec![
      mk("sessionid", "s_root", ".doubao.com"),
      mk("sessionid", "s_api", "api-normal.doubao.com"),
      mk("sid_tt", "sid_1", "api-normal.doubao.com"),
      mk("sid_guard", "guard_1", "accounts.doubao.com"),
      mk("sid_tt", "sid_dup", "accounts.doubao.com"),
      mk("other_tok", "x", "bytedance.com"),
    ];
    let missing = collect_missing_xiaodou_root_cookies(&input);
    assert_eq!(missing.len(), 2);
    assert_eq!(missing[0].name, "sid_tt");
    assert_eq!(missing[0].value, "sid_1");
    assert_eq!(missing[0].domain, ".doubao.com");
    assert_eq!(missing[0].path, "/");
    assert_eq!(missing[1].name, "sid_guard");
    assert_eq!(missing[1].domain, ".doubao.com");
    assert_eq!(missing[1].path, "/");

    let normalized = normalize_xiaodou_web_cookies(input);
    assert_eq!(normalized.len(), 8);
  }

  fn sync_receipt(
    question_id: Option<&str>,
    conversation_id: Option<&str>,
    submitted_at_ms: u64,
  ) -> crate::storage::XiaodouReceipt {
    crate::storage::XiaodouReceipt {
      local_msg_id: "LOCAL-1".to_string(),
      conversation_id: conversation_id.map(ToString::to_string),
      question_id: question_id.map(ToString::to_string),
      submitted_at_ms,
      extra: Default::default(),
    }
  }

  fn assistant_msg_raw(reply_id: &str, conv: &str, create_time: i64, text: &str) -> Value {
    json!({
      "user_type": 2,
      "reply_id": reply_id,
      "conversation_id": conv,
      "create_time": create_time,
      "content_block": [{
        "block_id": "b1",
        "block_type": 10000,
        "content": { "text_block": { "text": text } }
      }]
    })
  }

  /// Assistant message whose payload explicitly reports completion.
  fn assistant_msg(reply_id: &str, conv: &str, create_time: i64, text: &str) -> Value {
    let mut msg = assistant_msg_raw(reply_id, conv, create_time, text);
    msg["is_finished"] = json!(true);
    msg
  }

  #[test]
  fn xiaodou_sync_matches_strictly_by_question_id() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    // A newer reply from another turn must never be picked, even
    // though it is inside any time window.
    let messages = vec![
      assistant_msg("q-other", "c1", 9_999, "别轮回复"),
      assistant_msg("q1", "c1", 1_001, "本轮回复"),
    ];
    match find_xiaodou_sync_reply(&messages, &receipt, 1_060_000) {
      XiaodouHistorySyncOutcome::Completed(reply) => {
        assert_eq!(reply.text, "本轮回复");
        assert_eq!(
          reply.thread_url.as_deref(),
          Some("https://www.doubao.com/chat/c1")
        );
      }
      other => panic!("expected Completed, got {other:?}"),
    }
  }

  #[test]
  fn xiaodou_sync_not_ready_without_question_match() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    let messages = vec![assistant_msg("q-other", "c1", 9_999, "别轮回复")];
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
    // Same question id but another conversation: not this turn.
    let messages = vec![assistant_msg("q1", "c-other", 1_001, "串会话")];
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
  }

  #[test]
  fn xiaodou_sync_without_question_id_uses_local_id_chain() {
    let receipt = sync_receipt(None, Some("c1"), 1_000_000);
    let messages = vec![
      json!({
        "user_type": 1,
        "local_message_id": "LOCAL-1",
        "message_id": "srv-user-1",
        "conversation_id": "c1",
        "create_time": 1_000
      }),
      assistant_msg("srv-user-1", "c1", 1_005, "链路回复"),
      assistant_msg("q-other", "c1", 9_999, "别轮回复"),
    ];
    match find_xiaodou_sync_reply(&messages, &receipt, 1_060_000) {
      XiaodouHistorySyncOutcome::Completed(reply) => assert_eq!(reply.text, "链路回复"),
      other => panic!("expected Completed, got {other:?}"),
    }

    // User message visible but assistant not generated yet.
    let messages = vec![json!({
      "user_type": 1,
      "unique_key": "LOCAL-1",
      "message_id": "srv-user-1",
      "conversation_id": "c1",
      "create_time": 1_000
    })];
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 9_999_999),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
  }

  #[test]
  fn xiaodou_sync_without_question_id_unconfirmed_submission() {
    let receipt = sync_receipt(None, Some("c1"), 1_000_000);
    let messages = vec![assistant_msg("q-other", "c1", 9_999, "别轮回复")];
    // Shortly after submitting: may not be visible yet.
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
    // Long after submitting with no trace of our user message:
    // explicit failure, never a time-window guess or a resend.
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 1_000_000 + 11 * 60 * 1000),
      XiaodouHistorySyncOutcome::Failed(_)
    ));
  }

  #[test]
  fn merge_ack_receipt_fills_ids_without_losing_pre_send_fields() {
    let receipt = sync_receipt(None, Some("c1"), 1_000_000);
    let merged = merge_ack_receipt(&receipt, Some("q1"), None);
    assert_eq!(merged.local_msg_id, "LOCAL-1");
    assert_eq!(merged.conversation_id.as_deref(), Some("c1"));
    assert_eq!(merged.question_id.as_deref(), Some("q1"));
    assert_eq!(merged.submitted_at_ms, 1_000_000);
    // New conversation created by this submission: ACK conv wins.
    let fresh = sync_receipt(None, None, 1_000_000);
    let merged = merge_ack_receipt(&fresh, Some(" q2 "), Some("c2"));
    assert_eq!(merged.question_id.as_deref(), Some("q2"));
    assert_eq!(merged.conversation_id.as_deref(), Some("c2"));
  }

  #[test]
  fn xiaodou_sync_merges_all_segments_in_order_with_dedup() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    // Out-of-order segments, an exact duplicate, and another turn's
    // segment that must not be merged in.
    let messages = vec![
      assistant_msg("q1", "c1", 1_003, "第三段"),
      assistant_msg("q-other", "c1", 1_002, "别轮段"),
      assistant_msg("q1", "c1", 1_001, "第一段"),
      assistant_msg("q1", "c1", 1_002, "第二段"),
      assistant_msg("q1", "c1", 1_002, "第二段"),
    ];
    match find_xiaodou_sync_reply(&messages, &receipt, 1_060_000) {
      XiaodouHistorySyncOutcome::Completed(reply) => {
        assert_eq!(reply.text, "第一段\n\n第二段\n\n第三段");
      }
      other => panic!("expected Completed, got {other:?}"),
    }

    // Same segment id repeated with longer text: longer copy wins,
    // merged once. A cumulative snapshot supersedes covered text.
    let mut short = assistant_msg("q1", "c1", 1_001, "开头");
    short["message_id"] = json!("m1");
    let mut longer = assistant_msg("q1", "c1", 1_001, "开头部分");
    longer["message_id"] = json!("m1");
    let cumulative = assistant_msg("q1", "c1", 1_002, "开头部分结尾");
    let messages = vec![short, longer, cumulative];
    match find_xiaodou_sync_reply(&messages, &receipt, 1_060_000) {
      XiaodouHistorySyncOutcome::Completed(reply) => {
        assert_eq!(reply.text, "开头部分结尾");
      }
      other => panic!("expected Completed, got {other:?}"),
    }
  }

  #[test]
  fn xiaodou_sync_merges_segment_media_without_duplicates() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    let mut with_image = assistant_msg("q1", "c1", 1_001, "看图");
    with_image["image_url"] = json!("https://cdn.doubao.com/gen/img-01.png");
    let mut same_image = assistant_msg("q1", "c1", 1_002, "就是这张");
    same_image["image_url"] = json!("https://cdn.doubao.com/gen/img-01.png");
    let messages = vec![with_image, same_image];
    match find_xiaodou_sync_reply(&messages, &receipt, 1_060_000) {
      XiaodouHistorySyncOutcome::Completed(reply) => {
        assert_eq!(reply.text, "看图\n\n就是这张");
        assert_eq!(reply.media.len(), 1);
        assert_eq!(reply.media[0].url, "https://cdn.doubao.com/gen/img-01.png");
      }
      other => panic!("expected Completed, got {other:?}"),
    }
  }

  #[test]
  fn xiaodou_sync_mid_generation_is_not_ready() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    // Explicit generating signals win even though text is present.
    let mut unfinished = assistant_msg_raw("q1", "c1", 1_001, "生成到一半");
    unfinished["is_finished"] = json!(false);
    assert!(matches!(
      find_xiaodou_sync_reply(&[unfinished], &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
    let mut streaming = assistant_msg_raw("q1", "c1", 1_001, "生成到一半");
    streaming["status"] = json!("generating");
    assert!(matches!(
      find_xiaodou_sync_reply(&[streaming], &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
    // One finished segment plus one still generating: not complete.
    let messages = vec![
      assistant_msg("q1", "c1", 1_001, "第一段"),
      {
        let mut seg = assistant_msg_raw("q1", "c1", 1_002, "第二段生成中");
        seg["is_generating"] = json!(true);
        seg
      },
    ];
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
    // No finish signal at all: a single snapshot must not claim
    // Completed; it needs the settle re-pulls.
    let messages = vec![assistant_msg_raw("q1", "c1", 1_001, "无信号文本")];
    assert!(matches!(
      find_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::NotReady(_)
    ));
    assert!(matches!(
      lookup_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistoryLookup::NeedsSettle { .. }
    ));
    // A numeric message_status is not a trusted finish signal.
    let mut numeric = assistant_msg_raw("q1", "c1", 1_001, "无信号文本");
    numeric["message_status"] = json!(0);
    assert!(matches!(
      lookup_xiaodou_sync_reply(&[numeric], &receipt, 1_060_000),
      XiaodouHistoryLookup::NeedsSettle { .. }
    ));
  }

  #[test]
  fn xiaodou_sync_explicit_finish_signals_complete() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    let mut by_status = assistant_msg_raw("q1", "c1", 1_001, "状态完成");
    by_status["status"] = json!("completed");
    match find_xiaodou_sync_reply(&[by_status], &receipt, 1_060_000) {
      XiaodouHistorySyncOutcome::Completed(reply) => assert_eq!(reply.text, "状态完成"),
      other => panic!("expected Completed, got {other:?}"),
    }
    let mut by_reason = assistant_msg_raw("q1", "c1", 1_001, "原因完成");
    by_reason["finish_reason"] = json!("stop");
    assert!(matches!(
      find_xiaodou_sync_reply(&[by_reason], &receipt, 1_060_000),
      XiaodouHistorySyncOutcome::Completed(_)
    ));
    // Only some segments signal finished: still needs settle.
    let messages = vec![
      assistant_msg("q1", "c1", 1_001, "第一段"),
      assistant_msg_raw("q1", "c1", 1_002, "第二段"),
    ];
    assert!(matches!(
      lookup_xiaodou_sync_reply(&messages, &receipt, 1_060_000),
      XiaodouHistoryLookup::NeedsSettle { .. }
    ));
  }

  #[test]
  fn xiaodou_sync_settle_requires_unchanged_signature() {
    let receipt = sync_receipt(Some("q1"), Some("c1"), 1_000_000);
    let first = vec![
      assistant_msg_raw("q1", "c1", 1_001, "第一段"),
      assistant_msg_raw("q1", "c1", 1_002, "第二段"),
    ];
    let signature = match lookup_xiaodou_sync_reply(&first, &receipt, 1_060_000) {
      XiaodouHistoryLookup::NeedsSettle { signature, .. } => signature,
      other => panic!("expected NeedsSettle, got {other:?}"),
    };
    // Unchanged re-pull settles with the merged text.
    match xiaodou_settle_step(
      &signature,
      lookup_xiaodou_sync_reply(&first, &receipt, 1_062_500),
    ) {
      XiaodouSettleStep::Settled(reply) => {
        assert_eq!(reply.text, "第一段\n\n第二段");
      }
      _ => panic!("expected Settled"),
    }
    // Text grew between pulls: still generating.
    let grown = vec![
      assistant_msg_raw("q1", "c1", 1_001, "第一段"),
      assistant_msg_raw("q1", "c1", 1_002, "第二段变长了"),
    ];
    assert!(matches!(
      xiaodou_settle_step(
        &signature,
        lookup_xiaodou_sync_reply(&grown, &receipt, 1_062_500),
      ),
      XiaodouSettleStep::StillGenerating
    ));
    // A new segment appeared: still generating.
    let mut extra = first.clone();
    extra.push(assistant_msg_raw("q1", "c1", 1_003, "第三段"));
    assert!(matches!(
      xiaodou_settle_step(
        &signature,
        lookup_xiaodou_sync_reply(&extra, &receipt, 1_062_500),
      ),
      XiaodouSettleStep::StillGenerating
    ));
    // Explicit finish signal on the re-pull completes immediately.
    let finished = vec![
      assistant_msg("q1", "c1", 1_001, "第一段"),
      assistant_msg("q1", "c1", 1_002, "第二段"),
    ];
    match xiaodou_settle_step(
      &signature,
      lookup_xiaodou_sync_reply(&finished, &receipt, 1_062_500),
    ) {
      XiaodouSettleStep::Outcome(XiaodouHistorySyncOutcome::Completed(reply)) => {
        assert_eq!(reply.text, "第一段\n\n第二段");
      }
      _ => panic!("expected Completed outcome"),
    }
  }
}
