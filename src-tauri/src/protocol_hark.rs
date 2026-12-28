use crate::protocol_client::{
  build_protocol_http_client, fetch_media_as_data_url, DirectUploadAttachment, ProtocolOutcome,
  ProtocolReply, SubmissionCheckpoint,
};
use crate::storage::{
  DirectApprovalOption, DirectApprovalRequest, GroupMediaAttachment, HarkReceipt, QuotaDetail,
};
use base64::Engine as _;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const HARK_API_BASE: &str = "https://app.hark.com/api";

// 主会话 conversationId 的进程内缓存：无绑定会话时不必每轮先 GET
// /conversations/main。协议层拿不到账号 id，以 session cookie 的指纹
// （只存哈希，不存 cookie 本身）区分账号；10 分钟过期，发送被拒
// (400/404/422) 或登录失效时立即失效并回源重取。绑定会话的 cid 不入
// 此缓存——它未必是主会话。
const HARK_MAIN_CID_CACHE_TTL: Duration = Duration::from_secs(600);
static HARK_MAIN_CID_CACHE: OnceLock<Mutex<HashMap<String, (String, Instant)>>> = OnceLock::new();

fn hark_cookie_fingerprint(cookie_header: &str) -> String {
  use sha2::Digest as _;
  let mut session_parts: Vec<String> = Vec::new();
  for part in cookie_header.split(';') {
    if let Some((name, value)) = part.trim().split_once('=') {
      let name = name.trim();
      if name.ends_with("session_token") || name.contains("better-auth") {
        session_parts.push(format!("{name}={}", value.trim()));
      }
    }
  }
  let material = if session_parts.is_empty() {
    cookie_header.trim().to_string()
  } else {
    session_parts.join(";")
  };
  format!("{:x}", sha2::Sha256::digest(material.as_bytes()))
}

fn cached_hark_main_cid(cookie_header: &str) -> Option<String> {
  let key = hark_cookie_fingerprint(cookie_header);
  let mut guard = HARK_MAIN_CID_CACHE
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
    .ok()?;
  match guard.get(&key) {
    Some((cid, stored_at)) if stored_at.elapsed() < HARK_MAIN_CID_CACHE_TTL => Some(cid.clone()),
    Some(_) => {
      guard.remove(&key);
      None
    }
    None => None,
  }
}

fn store_hark_main_cid(cookie_header: &str, cid: &str) {
  if cid.trim().is_empty() {
    return;
  }
  if let Ok(mut guard) = HARK_MAIN_CID_CACHE
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
  {
    guard.retain(|_, (_, stored_at)| stored_at.elapsed() < HARK_MAIN_CID_CACHE_TTL);
    if guard.len() >= 64 {
      guard.clear();
    }
    guard.insert(
      hark_cookie_fingerprint(cookie_header),
      (cid.to_string(), Instant::now()),
    );
  }
}

fn invalidate_hark_main_cid(cookie_header: &str) {
  if let Ok(mut guard) = HARK_MAIN_CID_CACHE
    .get_or_init(|| Mutex::new(HashMap::new()))
    .lock()
  {
    guard.remove(&hark_cookie_fingerprint(cookie_header));
  }
}

// 轮询间隔：首轮在发送后立即执行（循环不带前置 sleep）；等待首字 /
// 刚出字的前几秒加密轮询，之后回到原 300ms（已出字）/450ms（未出字）
// 稳态，避免长生成全程高频打 /sync/poll。
fn hark_poll_sleep_ms(elapsed: Duration, has_partial: bool) -> u64 {
  if has_partial {
    if elapsed < Duration::from_secs(6) {
      150
    } else {
      300
    }
  } else if elapsed < Duration::from_secs(6) {
    150
  } else if elapsed < Duration::from_secs(15) {
    300
  } else {
    450
  }
}

// 审批恢复的「未变化」放行（原为一律等满 15s）：
// - 已见终态状态（completed 等）且连续 2 轮未变化：服务端已收尾，
//   等待纯属浪费，提前放行；
// - 已有部分内容且连续 8 轮、至少 6s 未变化且未见活跃状态：大概率
//   恢复后无新生成，提前以现有内容收尾。代价是恢复重启超过 6s 且
//   期间不报活跃状态的慢生成会被截断，故无部分内容时仍守 15s；
// - 其余情况保持原 15s 安全线，240s 硬超时 / 90s idle 不变。
fn hark_resume_allow_unchanged(
  elapsed: Duration,
  unchanged_polls: u32,
  has_partial: bool,
  has_terminal: bool,
) -> bool {
  if elapsed >= Duration::from_secs(15) {
    return true;
  }
  if has_terminal && unchanged_polls >= 2 && elapsed >= Duration::from_secs(3) {
    return true;
  }
  has_partial && unchanged_polls >= 8 && elapsed >= Duration::from_secs(6)
}

#[derive(Debug, Clone)]
pub struct HarkAccountStatus {
  pub email: Option<String>,
  pub name: Option<String>,
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

#[derive(Debug, Clone, Default)]
struct HarkMsgState {
  id: String,
  role: String,
  content: String,
  is_streaming: bool,
  job_status: String,
  error: Option<String>,
  artifacts: Vec<Value>,
  attachments: Vec<Value>,
  pending_approval: Option<DirectApprovalRequest>,
  /// First-seen order within this poll session; updates preserve it so the
  /// *latest* message can be picked instead of the longest one.
  seq: u64,
  /// `responseMessageId` (or parent id) echoed by the server, if any.
  echoed_response_id: Option<String>,
}

fn next_hark_seq(messages: &HashMap<String, HarkMsgState>) -> u64 {
  messages.values().map(|m| m.seq).max().map_or(1, |m| m + 1)
}

/// An empty/whitespace error string is not an error.
fn normalize_hark_error(raw: Option<&str>) -> Option<String> {
  raw.map(str::trim).filter(|e| !e.is_empty()).map(ToString::to_string)
}

fn hark_echoed_response_id(m: &Value) -> Option<String> {
  [
    "responseMessageId",
    "response_message_id",
    "responseId",
    "parentMessageId",
    "parentId",
  ]
  .iter()
  .find_map(|k| {
    m.get(*k)
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|v| !v.is_empty())
      .map(ToString::to_string)
  })
}

fn is_hark_terminal_success_status(low: &str) -> bool {
  matches!(
    low,
    "completed" | "complete" | "done" | "succeeded" | "success" | "finished"
  )
}

fn is_hark_known_active_status(low: &str) -> bool {
  matches!(
    low,
    "running"
      | "pending"
      | "queued"
      | "generating"
      | "searching"
      | "processing"
      | "streaming"
      | "in_progress"
      | "in-progress"
      | "started"
      | "working"
      | "thinking"
      | "tool_running"
  )
}

fn is_hark_approval_status(low: &str) -> bool {
  matches!(
    low,
    "waiting_approval"
      | "requires_action"
      | "pending_approval"
      | "awaiting_confirmation"
      | "waiting_confirmation"
      | "approval_required"
      | "needs_approval"
      | "requires_approval"
  )
}

fn is_hark_terminal_error_status(low: &str) -> bool {
  matches!(low, "failed" | "error" | "cancelled" | "canceled" | "timeout" | "timed_out")
}

/// Empty or unrecognized jobStatus: treated as still active (never as done),
/// with completion only via the content-settle path.
fn is_hark_unknown_status(low: &str) -> bool {
  !is_hark_terminal_success_status(low)
    && !is_hark_known_active_status(low)
    && !is_hark_approval_status(low)
    && !is_hark_terminal_error_status(low)
}

fn log_unknown_hark_frame(kind: &str, op: &str) {
  static UNKNOWN_COUNT: AtomicU64 = AtomicU64::new(0);
  let n = UNKNOWN_COUNT.fetch_add(1, Ordering::Relaxed);
  if n < 5 || n % 50 == 0 {
    eprintln!("[hark-poll] unknown frame type={kind:?} op={op:?} (sampled, count={})", n + 1);
  }
}

fn hark_headers(cookie_header: &str) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if let Ok(v) = reqwest::header::HeaderValue::from_str(cookie_header) {
    h.insert(reqwest::header::COOKIE, v);
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static("https://app.hark.com"),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://app.hark.com/"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h
}


/// 403 / empty body is a block or transient, never proof of logout;
/// only 401 or an explicit null session is conclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarkAuthClass { Ok, NeedsAuth, Blocked }
pub fn classify_hark_session_http(status: u16, body: &str) -> HarkAuthClass {
  if status == 401 { return HarkAuthClass::NeedsAuth; }
  if status == 403 || !(200..300).contains(&status) { return HarkAuthClass::Blocked; }
  let trimmed = body.trim();
  if trimmed.is_empty() { return HarkAuthClass::Blocked; }
  if trimmed == "null" { return HarkAuthClass::NeedsAuth; }
  match serde_json::from_str::<Value>(trimmed) {
    Ok(v) if v.get("user").is_some() || v.get("session").is_some() => HarkAuthClass::Ok,
    Ok(_) => HarkAuthClass::NeedsAuth,
    Err(_) => HarkAuthClass::Blocked,
  }
}
/// Billing is quota-only: its 401/403/empty body never judges login.
/// Specs -> hark-only, same-name deduped like Muse/Gemini: domain
/// rank wins (app.hark.com > hark.com > blank > other hark scope),
/// newest (last) within a rank. Mobile same-name copies must not
/// replay the stale session.
pub fn normalize_hark_cookie_specs(
  specs: Vec<crate::platform::ImportedCookieSpec>,
) -> Vec<crate::platform::ImportedCookieSpec> {
  fn rank(domain: &str) -> Option<u8> {
    let raw = domain.trim().to_ascii_lowercase();
    let d = raw.trim_start_matches('.');
    Some(match d {
      "app.hark.com" => 4,
      "hark.com" if !raw.starts_with('.') => 3,
      "hark.com" => 2,
      "" => 1,
      _ if d.ends_with(".hark.com") || d == "hark.ai" || d.ends_with(".hark.ai") => 0,
      _ => return None,
    })
  }
  let mut out: Vec<crate::platform::ImportedCookieSpec> = Vec::new();
  for mut c in specs {
    c.name = c.name.trim().to_string();
    if c.name.is_empty() || c.value.trim().is_empty() || rank(&c.domain).is_none() {
      continue;
    }
    if let Some(pos) = out.iter().position(|x| x.name == c.name) {
      if rank(&c.domain) >= rank(&out[pos].domain) {
        // Winner moves to the end: export/header order reflects
        // the winning (newest / highest-rank) occurrence, never
        // the stale first copy's position.
        out.remove(pos);
        out.push(c);
      }
    } else {
      out.push(c);
    }
  }
  out
}
pub fn hark_billing_is_auth_failure(_status: u16, _body_empty: bool) -> bool { false }

/// Only 401 conclusively proves the Hark login expired. A 403 is a
/// block / permission / risk-control response and must never judge
/// logout on any path (main conversation, upload presign, pre-poll,
/// poll, send, approval pre-poll/submit).
pub fn hark_http_is_needs_auth(status: u16) -> bool {
  status == 401
}

fn hark_blocked_message(what: &str) -> String {
  format!("Hark {what}被拦截或无权限（HTTP 403），未判定登录过期")
}

pub async fn check_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<bool> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::FallbackWebView("初始化协议客户端失败".to_string());
  };
  let resp = match client
    .get(format!("{HARK_API_BASE}/auth/get-session"))
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Hark 会话检查请求失败: {e}")),
  };
  let status = resp.status().as_u16();
  let Ok(text) = resp.text().await else {
    return ProtocolOutcome::FallbackWebView("读取 Hark 会话响应失败".to_string());
  };
  match classify_hark_session_http(status, &text) {
    HarkAuthClass::Ok => ProtocolOutcome::Ok(true),
    HarkAuthClass::NeedsAuth => ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string()),
    HarkAuthClass::Blocked => ProtocolOutcome::FallbackWebView(format!(
      "Hark 会话检查被拦截或无法确认（HTTP {status}），未判定登录过期"
    )),
  }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
  let y = y - if m <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146097 + doe - 719468
}

fn parse_iso8601_utc_secs(raw: &str) -> Option<i64> {
  let s = raw.trim();
  if s.len() < 16 {
    return None;
  }
  let y: i64 = s.get(0..4)?.parse().ok()?;
  let m: i64 = s.get(5..7)?.parse().ok()?;
  let d: i64 = s.get(8..10)?.parse().ok()?;
  let hh: i64 = s.get(11..13)?.parse().ok()?;
  let mm: i64 = s.get(14..16)?.parse().ok()?;
  let ss: i64 = s
    .get(17..19)
    .and_then(|v| if v.bytes().all(|b| b.is_ascii_digit()) { v.parse().ok() } else { None })
    .unwrap_or(0);
  if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
    return None;
  }
  let mut secs = days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss;
  let tz_part = s.get(19..).unwrap_or("");
  if let Some(sign_pos) = tz_part.find(['+', '-']) {
    let tz = &tz_part[sign_pos..];
    let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
    let digits: String = tz[1..].chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 4 {
      let th: i64 = digits[0..2].parse().ok()?;
      let tm: i64 = digits[2..4].parse().ok()?;
      secs -= sign * (th * 3600 + tm * 60);
    }
  }
  Some(secs)
}

fn format_hark_reset_iso(iso: Option<&str>) -> Option<String> {
  let raw = iso.map(str::trim).filter(|s| !s.is_empty())?;
  let target_secs = parse_iso8601_utc_secs(raw)?;
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  let diff = target_secs - now_secs;
  if diff <= 60 {
    return Some("即将重置".to_string());
  }
  let mins = (diff + 59) / 60;
  if mins < 60 {
    return Some(format!("约 {mins} 分钟后重置"));
  }
  let hours = mins / 60;
  if hours < 24 {
    let rem_m = mins % 60;
    return if rem_m == 0 {
      Some(format!("约 {hours} 小时后重置"))
    } else {
      Some(format!("约 {hours}小时{rem_m}分 后重置"))
    };
  }
  let days = (hours + 11) / 24;
  Some(format!("约 {days} 天后重置"))
}

fn json_f64(v: &Value, keys: &[&str]) -> Option<f64> {
  for k in keys {
    if let Some(n) = v.get(*k).and_then(|x| x.as_f64()) {
      return Some(n);
    }
  }
  None
}

fn parse_hark_billing_summary(node: &Value) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let meters = node
    .get("meters")
    .and_then(|m| m.get("harkTokens").or(Some(m)))
    .or_else(|| node.get("harkTokens"))
    .or_else(|| {
      if node.get("dailyLimit").is_some() || node.get("poolLimit").is_some() {
        Some(node)
      } else {
        None
      }
    });

  if let Some(m) = meters {
    let daily_limit = m.get("dailyLimit").and_then(|v| v.as_f64()).filter(|v| *v > 0.0);
    let daily_used = m.get("dailyUsed").and_then(|v| v.as_f64());
    let pool_limit = m.get("poolLimit").and_then(|v| v.as_f64()).filter(|v| *v > 0.0);
    let pool_used = m.get("poolUsed").and_then(|v| v.as_f64());
    if daily_limit.and(daily_used).is_some() || pool_limit.and(pool_used).is_some() {
      let raw_plan = node
        .get("plan")
        .and_then(|p| p.get("name"))
        .or_else(|| node.get("planName"))
        .or_else(|| node.get("plan"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      let short_plan = if raw_plan.len() >= 5 && raw_plan[..5].eq_ignore_ascii_case("hark ") {
        raw_plan[5..].trim()
      } else {
        raw_plan
      };
      let daily_pct = daily_limit.zip(daily_used).map(|(lim, used)| {
        ((used / lim) * 100.0).round().clamp(0.0, 100.0) as u8
      });
      let monthly_pct = pool_limit.zip(pool_used).map(|(lim, used)| {
        ((used / lim) * 100.0).round().clamp(0.0, 100.0) as u8
      });
      if let Some(dp) = daily_pct {
        let plan_label = if short_plan.is_empty() {
          "每日上限".to_string()
        } else {
          format!("{short_plan} · 每日")
        };
        let plan_value = format!("已使用 {dp}%");
        let rem = 100u8.saturating_sub(dp);
        let detail = QuotaDetail {
          plan_label,
          plan_value: plan_value.clone(),
          plan_subtext: format_hark_reset_iso(m.get("dailyResetsAt").and_then(|v| v.as_str())),
          plan_used_percent: Some(dp),
          extra_label: monthly_pct.map(|_| "每月上限".to_string()),
          extra_value: monthly_pct.map(|mp| format!("已使用 {mp}%")),
          extra_subtext: monthly_pct
            .and_then(|_| format_hark_reset_iso(m.get("poolResetsAt").and_then(|v| v.as_str()))),
          extra_used_percent: monthly_pct,
        };
        return Some((Some(plan_value), Some(rem), detail));
      }
      if let Some(mp) = monthly_pct {
        let plan_label = if short_plan.is_empty() {
          "每月上限".to_string()
        } else {
          format!("{short_plan} · 每月")
        };
        let plan_value = format!("已使用 {mp}%");
        let rem = 100u8.saturating_sub(mp);
        let detail = QuotaDetail {
          plan_label,
          plan_value: plan_value.clone(),
          plan_subtext: format_hark_reset_iso(m.get("poolResetsAt").and_then(|v| v.as_str())),
          plan_used_percent: Some(mp),
          extra_label: None,
          extra_value: None,
          extra_subtext: None,
          extra_used_percent: None,
        };
        return Some((Some(plan_value), Some(rem), detail));
      }
    }
  }

  let u = node
    .get("usage")
    .or_else(|| node.get("billing"))
    .or_else(|| node.get("credits"))
    .or_else(|| node.get("subscription"))
    .unwrap_or(node);
  let rem = json_f64(
    u,
    &[
      "remaining",
      "remaining_credits",
      "remainingCredits",
      "credits_remaining",
      "creditsRemaining",
      "balance",
      "creditBalance",
      "left",
    ],
  );
  let tot = json_f64(
    u,
    &["total", "limit", "total_credits", "totalCredits", "max", "allowance"],
  );
  let used = json_f64(u, &["used", "used_credits", "usedCredits", "consumed"]);
  if rem.is_some() || used.is_some() {
    let plan_name = u
      .get("plan_name")
      .or_else(|| u.get("planName"))
      .or_else(|| u.get("plan"))
      .or_else(|| node.get("plan_name"))
      .or_else(|| node.get("planName"))
      .or_else(|| node.get("plan"))
      .or_else(|| node.get("tier"))
      .or_else(|| u.get("name"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("Hark 额度");
    let mut used_pct = None;
    let mut rem_pct = None;
    let mut plan_val = String::new();
    if let Some(t) = tot.filter(|t| *t > 0.0) {
      let actual_used = used.unwrap_or_else(|| (t - rem.unwrap_or(0.0)).max(0.0));
      let up = ((actual_used / t) * 100.0).round().clamp(0.0, 100.0) as u8;
      used_pct = Some(up);
      rem_pct = Some(100u8.saturating_sub(up));
      plan_val = format!("已使用 {up}%");
    } else if let Some(r) = rem {
      plan_val = format!("剩余 {}", r.round() as i64);
    }
    let detail = QuotaDetail {
      plan_label: plan_name.to_string(),
      plan_value: if plan_val.is_empty() {
        plan_name.to_string()
      } else {
        plan_val.clone()
      },
      plan_subtext: format_hark_reset_iso(
        u.get("resets_at")
          .or_else(|| u.get("resetsAt"))
          .and_then(|v| v.as_str()),
      ),
      plan_used_percent: used_pct,
      extra_label: None,
      extra_value: None,
      extra_subtext: None,
      extra_used_percent: None,
    };
    return Some((Some(detail.plan_value.clone()), rem_pct, detail));
  }
  None
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<HarkAccountStatus> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::FallbackWebView("初始化协议客户端失败".to_string());
  };
  let sess_resp = match client
    .get(format!("{HARK_API_BASE}/auth/get-session"))
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("请求 Hark 会话失败: {e}")),
  };
  let sess_status = sess_resp.status().as_u16();
  let sess_text = sess_resp.text().await.unwrap_or_default();
  match classify_hark_session_http(sess_status, &sess_text) {
    HarkAuthClass::Ok => {}
    HarkAuthClass::NeedsAuth => {
      return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string())
    }
    HarkAuthClass::Blocked => {
      return ProtocolOutcome::FallbackWebView(format!(
        "Hark 会话检查被拦截或无法确认（HTTP {sess_status}），未判定登录过期"
      ))
    }
  }
  let trimmed = sess_text.trim();
  let Ok(sess_val) = serde_json::from_str::<Value>(trimmed) else {
    return ProtocolOutcome::FallbackWebView("Hark 会话响应无法确认，未判定登录过期".to_string());
  };
  let mut email = sess_val
    .get("user")
    .and_then(|u| u.get("email"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .filter(|s| s.contains('@'));
  let mut name = sess_val
    .get("user")
    .and_then(|u| u.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);

  let (mut quota_text, mut quota_percent, mut quota_detail) = (None, None, None);
  if let Ok(bill_resp) = client
    .get(format!("{HARK_API_BASE}/billing/summary"))
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    let code = bill_resp.status().as_u16();
    // Billing 401/403/empty body is quota-only failure (session was
    // already verified above); never judge logout from it.
    let _ = hark_billing_is_auth_failure(code, false);
    if bill_resp.status().is_success() {
      if let Ok(bill_val) = bill_resp.json::<Value>().await {
        if let Some((qt, qp, qd)) = parse_hark_billing_summary(&bill_val) {
          quota_text = qt;
          quota_percent = qp;
          quota_detail = Some(qd);
        }
      }
    }
  }

  if email.is_none() {
    if let Ok(prof_resp) = client
      .get(format!("{HARK_API_BASE}/profile"))
      .headers(hark_headers(cookie_header))
      .send()
      .await
    {
      if prof_resp.status().is_success() {
        if let Ok(prof_val) = prof_resp.json::<Value>().await {
          email = prof_val
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.contains('@'));
          if name.is_none() {
            name = prof_val
              .get("name")
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .map(ToString::to_string);
          }
        }
      }
    }
  }

  ProtocolOutcome::Ok(HarkAccountStatus {
    email,
    name,
    quota_text,
    quota_percent,
    quota_detail,
  })
}

fn extract_hark_pending_approval_inner(
  val: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  parent_dispatch_id: Option<&str>,
  depth: u8,
) -> Option<DirectApprovalRequest> {
  if depth > 8 {
    return None;
  }
  match val {
    Value::Object(map) => {
      let own_dispatch = map
        .get("dispatchId")
        .or_else(|| map.get("dispatch_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(parent_dispatch_id);

      let obj_status = map
        .get("status")
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
      let terminal = matches!(
        obj_status.as_str(),
        "completed" | "cancelled" | "failed" | "resolved" | "approved" | "denied"
      );

      if !terminal
        && map
          .get("userInputResolution")
          .is_none_or(|v| v.is_null())
      {
        if let Some(req_obj) = map.get("userInputRequest").and_then(|v| v.as_object()) {
          let request_id = req_obj
            .get("requestId")
            .or_else(|| req_obj.get("id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
          if !request_id.is_empty() && !ignored_request_ids.contains(&request_id) {
            let dispatch_id = own_dispatch
              .or_else(|| {
                req_obj
                  .get("dispatchId")
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
              })
              .map(ToString::to_string);
            let display_hint = req_obj
              .get("displayHint")
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .map(ToString::to_string);
            let summary = req_obj
              .get("prompt")
              .or_else(|| req_obj.get("title"))
              .or_else(|| req_obj.get("description"))
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .unwrap_or("Hark 请求授权确认")
              .to_string();

            let mut options = Vec::new();
            if let Some(choices) = req_obj.get("choices").and_then(|v| v.as_array()) {
              for ch in choices {
                if let Some(s) = ch.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                  let low = s.to_ascii_lowercase();
                  let destructive = low.contains("deny")
                    || low.contains("reject")
                    || low.contains("decline")
                    || low.contains("block")
                    || low.contains("cancel")
                    || low.contains("never")
                    || s.contains("拒绝")
                    || s.contains("不允许")
                    || s.contains("不批准")
                    || s.contains("禁止")
                    || s.contains("取消");
                  options.push(DirectApprovalOption {
                    label: s.to_string(),
                    decision: s.to_string(),
                    destructive,
                  });
                }
              }
            } else if let Some(cand_arr) = req_obj
              .get("cardFill")
              .and_then(|c| c.get("candidates"))
              .and_then(|v| v.as_array())
            {
              if let Some(first_id) = cand_arr
                .first()
                .and_then(|c| c.get("secretId"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
              {
                options.push(DirectApprovalOption {
                  label: "允许填充".to_string(),
                  decision: serde_json::json!({ "approved": true, "secretId": first_id }).to_string(),
                  destructive: false,
                });
                options.push(DirectApprovalOption {
                  label: "拒绝".to_string(),
                  decision: serde_json::json!({ "approved": false }).to_string(),
                  destructive: true,
                });
              }
            }
            if options.is_empty() {
              options.push(DirectApprovalOption {
                label: "允许".to_string(),
                decision: "approve".to_string(),
                destructive: false,
              });
              options.push(DirectApprovalOption {
                label: "拒绝".to_string(),
                decision: "deny".to_string(),
                destructive: true,
              });
            }

            return Some(DirectApprovalRequest {
              provider: "hark".to_string(),
              approval_id: request_id,
              conversation_id: if cid.is_empty() { None } else { Some(cid.to_string()) },
              dispatch_id,
              display_hint,
              message_revision: None,
              allow_always_scope: None,
              input_mode: None,
              input_placeholder: None,
              summary,
              options,
            });
          }
        }
      }

      for v in map.values() {
        if let Some(found) =
          extract_hark_pending_approval_inner(v, cid, ignored_request_ids, own_dispatch, depth + 1)
        {
          return Some(found);
        }
      }
      None
    }
    Value::Array(arr) => {
      for item in arr {
        if let Some(found) = extract_hark_pending_approval_inner(
          item,
          cid,
          ignored_request_ids,
          parent_dispatch_id,
          depth + 1,
        ) {
          return Some(found);
        }
      }
      None
    }
    _ => None,
  }
}

fn extract_hark_pending_approval(
  val: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
) -> Option<DirectApprovalRequest> {
  extract_hark_pending_approval_inner(val, cid, ignored_request_ids, None, 0)
}

fn upsert_hark_approval_state(
  messages: &mut HashMap<String, HarkMsgState>,
  req: DirectApprovalRequest,
) {
  let id = format!("hark-approval-{}", req.approval_id);
  let seq = messages.get(&id).map_or_else(|| next_hark_seq(messages), |m| m.seq);
  messages.insert(
    id.clone(),
    HarkMsgState {
      id,
      role: "assistant".to_string(),
      content: String::new(),
      is_streaming: false,
      job_status: "requires_approval".to_string(),
      error: None,
      artifacts: Vec::new(),
      attachments: Vec::new(),
      pending_approval: Some(req),
      seq,
      echoed_response_id: None,
    },
  );
}

#[cfg(test)]
fn apply_hark_frame_val(parsed: &Value, messages: &mut HashMap<String, HarkMsgState>) {
  let empty = HashSet::new();
  apply_hark_frame_val_with_ctx(parsed, "", &empty, messages);
}

fn apply_hark_frame_val_with_ctx(
  parsed: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
) {
  let kind = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");
  if kind == "snapshot" {
    let data = parsed.get("data").unwrap_or(parsed);
    if let Some(arr) = data.get("messages").and_then(|v| v.as_array()) {
      for m in arr {
        upsert_hark_msg_with_ctx(None, m, cid, ignored_request_ids, messages);
      }
    } else if let Some(obj) = data.get("messages").and_then(|v| v.as_object()) {
      for (id, m) in obj {
        upsert_hark_msg_with_ctx(Some(id.as_str()), m, cid, ignored_request_ids, messages);
      }
    }
    for extra_key in ["windows", "asks"] {
      if let Some(extra) = data.get(extra_key) {
        if let Some(req) = extract_hark_pending_approval(extra, cid, ignored_request_ids) {
          upsert_hark_approval_state(messages, req);
        }
      }
    }
  } else if kind == "patches" {
    let patches = parsed
      .get("data")
      .and_then(|v| v.as_array())
      .or_else(|| parsed.get("patches").and_then(|v| v.as_array()));
    if let Some(arr) = patches {
      for p in arr {
        let op = p.get("op").and_then(|v| v.as_str()).unwrap_or("");
        match op {
          "entry_add" | "message_add" => {
            if let Some(req) = extract_hark_pending_approval(p, cid, ignored_request_ids) {
              upsert_hark_approval_state(messages, req);
            }
            let entry_kind = p.get("entry").and_then(|v| v.as_str()).unwrap_or("message");
            if entry_kind != "message" {
              let kind_low = entry_kind.to_ascii_lowercase();
              if (kind_low.contains("approval")
                || kind_low.contains("permission")
                || kind_low.contains("confirm")
                || kind_low.contains("consent")
                || kind_low.contains("authorize"))
                && !messages
                  .values()
                  .any(|m| m.pending_approval.is_some())
              {
                let id = p
                  .get("id")
                  .or_else(|| p.get("entryId"))
                  .and_then(|v| v.as_str())
                  .unwrap_or("hark-approval-prompt")
                  .to_string();
                let seq = messages.get(&id).map_or_else(|| next_hark_seq(messages), |m| m.seq);
                messages.insert(
                  id.clone(),
                  HarkMsgState {
                    id,
                    role: "assistant".to_string(),
                    content: String::new(),
                    is_streaming: false,
                    job_status: "requires_approval".to_string(),
                    error: Some("Hark 当前操作需要授权或交互确认，请切回「网页端」处理".to_string()),
                    artifacts: Vec::new(),
                    attachments: Vec::new(),
                    pending_approval: None,
                    seq,
                    echoed_response_id: None,
                  },
                );
              }
              continue;
            }
            let id = p.get("id").or_else(|| p.get("messageId")).and_then(|v| v.as_str());
            if let Some(m) = p.get("value").or_else(|| p.get("message")) {
              upsert_hark_msg_with_ctx(id, m, cid, ignored_request_ids, messages);
            }
          }
          "message_update" => {
            let id = p.get("id").or_else(|| p.get("messageId")).and_then(|v| v.as_str()).unwrap_or("");
            let fields = p.get("fields").unwrap_or(p);
            let extracted_approval = extract_hark_pending_approval(fields, cid, ignored_request_ids);
            if let Some(existing) = messages.get_mut(id) {
              if let Some(c) = fields
                .get("content")
                .or_else(|| fields.get("text"))
                .or_else(|| fields.get("message"))
                .and_then(|v| v.as_str())
              {
                existing.content = c.to_string();
              }
              if let Some(delta) = fields.get("delta").and_then(|v| v.as_str()) {
                existing.content.push_str(delta);
              }
              if let Some(s) = fields.get("isStreaming").and_then(|v| v.as_bool()) {
                existing.is_streaming = s;
              }
              if let Some(js) = fields.get("jobStatus").and_then(|v| v.as_str()) {
                existing.job_status = js.to_string();
              }
              if let Some(err) = fields.get("error").and_then(|v| v.as_str()) {
                existing.error = normalize_hark_error(Some(err));
              }
              if existing.echoed_response_id.is_none() {
                existing.echoed_response_id = hark_echoed_response_id(fields);
              }
              if let Some(arts) = fields.get("artifacts").and_then(|v| v.as_array()) {
                existing.artifacts = arts.clone();
              }
              if let Some(atts) = fields.get("attachments").and_then(|v| v.as_array()) {
                existing.attachments = atts.clone();
              }
              if let Some(req) = extracted_approval {
                existing.pending_approval = Some(req);
              }
            } else if let Some(req) = extracted_approval {
              upsert_hark_approval_state(messages, req);
            }
          }
          "panel_add" | "panel_update" | "tool_use_add" | "tool_use_update" => {
            if let Some(req) = extract_hark_pending_approval(p, cid, ignored_request_ids) {
              upsert_hark_approval_state(messages, req);
            } else {
              let resolved_status = p
                .get("fields")
                .and_then(|f| f.get("status"))
                .or_else(|| p.get("status"))
                .and_then(|v| v.as_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
              let has_res = p
                .get("fields")
                .and_then(|f| f.get("userInputResolution"))
                .or_else(|| p.get("userInputResolution"))
                .is_some_and(|v| !v.is_null());
              if has_res
                || matches!(
                  resolved_status.as_str(),
                  "resolved" | "approved" | "denied" | "cancelled" | "completed"
                )
              {
                let did = p
                  .get("dispatchId")
                  .or_else(|| p.get("fields").and_then(|f| f.get("dispatchId")))
                  .and_then(|v| v.as_str());
                let rid = p
                  .get("requestId")
                  .or_else(|| p.get("fields").and_then(|f| f.get("requestId")))
                  .and_then(|v| v.as_str());
                let mut to_remove = Vec::new();
                for (k, m) in messages.iter_mut() {
                  let Some(ref pa) = m.pending_approval else {
                    continue;
                  };
                  let match_req = rid.is_some_and(|r| pa.approval_id == r);
                  let match_disp = did.is_some_and(|d| pa.dispatch_id.as_deref() == Some(d));
                  if match_req || match_disp {
                    if k.starts_with("hark-approval-") && m.content.trim().is_empty() {
                      to_remove.push(k.clone());
                    } else {
                      m.pending_approval = None;
                    }
                  }
                }
                for k in to_remove {
                  messages.remove(&k);
                }
              }
            }
          }
          other => log_unknown_hark_frame(kind, other),
        }
      }
    } else {
      log_unknown_hark_frame(kind, "<missing patches array>");
    }
  } else {
    log_unknown_hark_frame(kind, "");
  }
}

#[cfg(test)]
fn apply_hark_frame(raw_frame: &str, messages: &mut HashMap<String, HarkMsgState>) {
  let Ok(parsed) = serde_json::from_str::<Value>(raw_frame) else {
    return;
  };
  apply_hark_frame_val(&parsed, messages);
}

fn apply_hark_frame_with_ctx(
  raw_frame: &str,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
) {
  let Ok(parsed) = serde_json::from_str::<Value>(raw_frame) else {
    return;
  };
  apply_hark_frame_val_with_ctx(&parsed, cid, ignored_request_ids, messages);
}

fn upsert_hark_msg_with_ctx(
  fallback_id: Option<&str>,
  m: &Value,
  cid: &str,
  ignored_request_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
) {
  let Some(id) = m.get("id").and_then(|v| v.as_str()).or(fallback_id) else {
    return;
  };
  let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("").to_string();
  let content = m
    .get("content")
    .or_else(|| m.get("text"))
    .or_else(|| m.get("message"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();
  let is_streaming = m.get("isStreaming").and_then(|v| v.as_bool()).unwrap_or(false);
  let job_status = m.get("jobStatus").and_then(|v| v.as_str()).unwrap_or("").to_string();
  let error = normalize_hark_error(m.get("error").and_then(|v| v.as_str()));
  let artifacts = m
    .get("artifacts")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  let attachments = m
    .get("attachments")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  let pending_approval = extract_hark_pending_approval(m, cid, ignored_request_ids);
  let (seq, echoed_response_id) = match messages.get(id) {
    Some(existing) => (
      existing.seq,
      hark_echoed_response_id(m).or_else(|| existing.echoed_response_id.clone()),
    ),
    None => (next_hark_seq(messages), hark_echoed_response_id(m)),
  };
  messages.insert(
    id.to_string(),
    HarkMsgState {
      id: id.to_string(),
      role,
      content,
      is_streaming,
      job_status,
      error,
      artifacts,
      attachments,
      pending_approval,
      seq,
      echoed_response_id,
    },
  );
}

fn classify_media_kind(mime: Option<&str>, name_or_url: &str) -> &'static str {
  let lower = name_or_url.to_ascii_lowercase();
  if let Some(m) = mime {
    let ml = m.to_ascii_lowercase();
    if ml.starts_with("image/") {
      return "image";
    }
    if ml.starts_with("video/") {
      return "video";
    }
  }
  if lower.ends_with(".png")
    || lower.ends_with(".jpg")
    || lower.ends_with(".jpeg")
    || lower.ends_with(".webp")
    || lower.ends_with(".gif")
  {
    "image"
  } else if lower.ends_with(".mp4") || lower.ends_with(".webm") || lower.ends_with(".mov") {
    "video"
  } else {
    "file"
  }
}

fn hark_str_field<'a>(item: &'a Value, keys: &[&str]) -> Option<&'a str> {
  keys
    .iter()
    .find_map(|k| item.get(*k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()))
}

async fn presign_hark_image_keys(
  client: &reqwest::Client,
  cookie_header: &str,
  keys: &[String],
) -> HashMap<String, String> {
  let mut unique_keys = Vec::new();
  let mut seen = HashSet::new();
  for k in keys {
    let trimmed = k.trim();
    if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
      unique_keys.push(trimmed.to_string());
    }
  }
  let mut out = HashMap::new();
  if unique_keys.is_empty() {
    return out;
  }
  match client
    .post(format!("{HARK_API_BASE}/images/presign"))
    .headers(hark_headers(cookie_header))
    .json(&serde_json::json!({ "keys": unique_keys }))
    .send()
    .await
  {
    Ok(resp) if resp.status().is_success() => {
      if let Ok(val) = resp.json::<Value>().await {
        if let Some(urls) = val.get("urls").and_then(|v| v.as_object()) {
          for (k, v) in urls {
            if let Some(u) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
              out.insert(k.clone(), u.to_string());
            }
          }
        }
        eprintln!("[hark-media] presigned {}/{} keys", out.len(), unique_keys.len());
      }
    }
    Ok(resp) => {
      eprintln!("[hark-media] POST /images/presign HTTP {}", resp.status().as_u16());
    }
    Err(err) => {
      eprintln!("[hark-media] POST /images/presign err: {}", err);
    }
  }
  out
}

async fn resolve_hark_media_items(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  items: &[Value],
) -> Vec<GroupMediaAttachment> {
  if items.is_empty() {
    return Vec::new();
  }
  let mut presign_keys = Vec::new();
  for item in items {
    let has_direct = hark_str_field(item, &["downloadUrl", "url"]).is_some();
    if !has_direct {
      if let Some(k) = hark_str_field(item, &["s3Key", "s3_key"]) {
        presign_keys.push(k.to_string());
      }
    }
  }
  let presigned = presign_hark_image_keys(client, cookie_header, &presign_keys).await;

  let mut media = Vec::new();
  let mut seen_dedup = HashSet::new();
  for item in items {
    if media.len() >= 12 {
      break;
    }
    let s3_key = hark_str_field(item, &["s3Key", "s3_key"]);
    let raw_url = hark_str_field(item, &["downloadUrl", "url"])
      .or_else(|| s3_key.and_then(|k| presigned.get(k).map(String::as_str)))
      .or_else(|| {
        hark_str_field(item, &["previewUrl", "preview_url"]).filter(|u| {
          u.starts_with("https://") || u.starts_with("http://") || u.starts_with("data:")
        })
      });
    let Some(raw_url) = raw_url else {
      continue;
    };
    let full_url = if raw_url.starts_with("https://")
      || raw_url.starts_with("http://")
      || raw_url.starts_with("data:")
    {
      raw_url.to_string()
    } else if raw_url.starts_with('/') {
      format!("https://app.hark.com{raw_url}")
    } else {
      format!("https://app.hark.com/{raw_url}")
    };
    let dedup_id = s3_key
      .map(|k| format!("s3:{k}"))
      .unwrap_or_else(|| format!("url:{full_url}"));
    if !seen_dedup.insert(dedup_id) {
      continue;
    }

    let mut mime = hark_str_field(item, &["mediaType", "mimeType", "contentType", "mime_type"])
      .map(ToString::to_string);
    let name = hark_str_field(item, &["name", "filename", "path"])
      .map(ToString::to_string)
      .or_else(|| {
        s3_key
          .and_then(|k| k.rsplit('/').next())
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
      });
    let mut kind = classify_media_kind(
      mime.as_deref(),
      name.as_deref().or(s3_key).unwrap_or(&full_url),
    );
    if kind == "file" && s3_key.is_some() {
      let has_non_image_mime = mime
        .as_deref()
        .is_some_and(|m| !m.to_ascii_lowercase().starts_with("image/"));
      let hint_low = name
        .as_deref()
        .or(s3_key)
        .unwrap_or("")
        .to_ascii_lowercase();
      let has_known_non_image_ext = [
        ".pdf", ".txt", ".md", ".csv", ".json", ".zip", ".doc", ".docx", ".xls", ".xlsx",
        ".mp3", ".wav", ".ogg",
      ]
      .iter()
      .any(|ext| hint_low.ends_with(ext));
      if !has_non_image_mime && !has_known_non_image_ext {
        kind = "image";
      }
    }

    let resolved_url = if kind == "image" && !full_url.starts_with("data:") {
      fetch_media_as_data_url(
        proxy_url,
        &crate::providers::ProviderId::hark(),
        cookie_header,
        &full_url,
        mime.as_deref().unwrap_or("image/png"),
        12 * 1024 * 1024,
      )
      .await
      .unwrap_or(full_url)
    } else {
      full_url
    };
    if mime.is_none() {
      if let Some(rest) = resolved_url.strip_prefix("data:") {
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
      url: resolved_url,
      mime_type: mime,
      name,
      local_path: None,
      text_preview: None,
      size_bytes: None,
      sync_blob_sha256: None,
    });
  }
  media
}

pub fn parse_hark_cid_from_thread_url(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Ok(u) = url::Url::parse(trimmed) {
    if let Some(cid) = u
      .query_pairs()
      .find(|(k, _)| k == "cid" || k == "conversationId")
      .map(|(_, v)| v.trim().to_string())
      .filter(|s| !s.is_empty())
    {
      return Some(cid);
    }
    if let Some(mut segs) = u.path_segments() {
      while let Some(seg) = segs.next() {
        if matches!(seg, "chat" | "c" | "conversations") {
          if let Some(id) = segs.next().map(str::trim).filter(|s| !s.is_empty()) {
            if id != "main" && id != "new" {
              return Some(id.to_string());
            }
          }
        }
      }
    }
    return None;
  }
  if !trimmed.contains('/') && !trimmed.contains(' ') {
    return Some(trimmed.to_string());
  }
  None
}

async fn fetch_main_hark_conversation(
  client: &reqwest::Client,
  cookie_header: &str,
  tz: &str,
) -> ProtocolOutcome<String> {
  let main_resp = match client
    .get(format!("{HARK_API_BASE}/conversations/main"))
    .query(&[("timezone", tz)])
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Hark 获取主会话失败: {e}")),
  };
  if hark_http_is_needs_auth(main_resp.status().as_u16()) {
    return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
  }
  if main_resp.status().as_u16() == 403 {
    return ProtocolOutcome::FallbackWebView(hark_blocked_message("主会话请求"));
  }
  if !main_resp.status().is_success() {
    return ProtocolOutcome::FallbackWebView(format!(
      "Hark 主会话返回 HTTP {}",
      main_resp.status().as_u16()
    ));
  }
  let Ok(main_json) = main_resp.json::<Value>().await else {
    return ProtocolOutcome::FallbackWebView("Hark 主会话 JSON 解析失败".to_string());
  };
  let Some(cid) = main_json
    .get("conversationId")
    .or_else(|| main_json.get("id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
  else {
    return ProtocolOutcome::FallbackWebView("Hark 主会话缺少 conversationId".to_string());
  };
  ProtocolOutcome::Ok(cid.to_string())
}

async fn upload_hark_attachments(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  attachments: &[DirectUploadAttachment],
) -> Result<Vec<Value>, String> {
  let mut out = Vec::with_capacity(attachments.len());
  for att in attachments {
    let raw_bytes = base64::engine::general_purpose::STANDARD
      .decode(att.data_base64.trim())
      .map_err(|e| format!("解码附件「{}」失败: {e}", att.name))?;
    let byte_len = raw_bytes.len() as u64;
    let mime = if att.mime_type.trim().is_empty() {
      "application/octet-stream"
    } else {
      att.mime_type.trim()
    };
    let presign_resp = client
      .post(format!("{HARK_API_BASE}/files/upload/{cid}/presign"))
      .headers(hark_headers(cookie_header))
      .json(&serde_json::json!({
        "filename": att.name,
        "content_type": mime,
        "size": byte_len,
      }))
      .send()
      .await
      .map_err(|e| format!("Hark 申请上传签名失败: {e}"))?;
    let p_status = presign_resp.status().as_u16();
    if hark_http_is_needs_auth(p_status) {
      return Err("NEEDS_AUTH:Hark 登录已过期".to_string());
    }
    if p_status == 403 {
      return Err(hark_blocked_message("上传签名请求"));
    }
    if !presign_resp.status().is_success() {
      return Err(format!("Hark 上传签名返回 HTTP {p_status}"));
    }
    let pj = presign_resp
      .json::<Value>()
      .await
      .map_err(|e| format!("Hark 上传签名 JSON 无效: {e}"))?;
    let upload_url = pj
      .get("upload_url")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "Hark 预签名缺少 upload_url".to_string())?;
    let attachment_id = pj
      .get("attachment_id")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "Hark 预签名缺少 attachment_id".to_string())?;
    let s3_key = pj
      .get("s3_key")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "Hark 预签名缺少 s3_key".to_string())?;
    let path = pj
      .get("path")
      .and_then(|v| v.as_str())
      .unwrap_or("");
    let put_ct = pj
      .get("content_type")
      .and_then(|v| v.as_str())
      .filter(|s| !s.trim().is_empty())
      .unwrap_or(mime);

    let put_resp = client
      .put(upload_url)
      .header(reqwest::header::CONTENT_TYPE, put_ct)
      .body(raw_bytes)
      .send()
      .await
      .map_err(|e| format!("Hark S3 文件直传失败: {e}"))?;
    if !put_resp.status().is_success() {
      return Err(format!("Hark S3 上传返回 HTTP {}", put_resp.status().as_u16()));
    }

    let fin_resp = client
      .post(format!("{HARK_API_BASE}/files/{cid}/{attachment_id}/finalize"))
      .headers(hark_headers(cookie_header))
      .json(&serde_json::json!({
        "s3_key": s3_key,
        "path": path,
      }))
      .send()
      .await
      .map_err(|e| format!("Hark 上传确认失败: {e}"))?;
    if !fin_resp.status().is_success() {
      return Err(format!("Hark 上传确认返回 HTTP {}", fin_resp.status().as_u16()));
    }
    let fj = fin_resp.json::<Value>().await.unwrap_or(Value::Null);
    out.push(serde_json::json!({
      "attachment_id": fj.get("attachment_id").and_then(|v| v.as_str()).unwrap_or(attachment_id),
      "name": fj.get("name").and_then(|v| v.as_str()).unwrap_or(att.name.as_str()),
      "media_type": fj.get("media_type").and_then(|v| v.as_str()).unwrap_or(put_ct),
      "size": fj.get("size").and_then(|v| v.as_u64()).unwrap_or(byte_len),
      "path": fj.get("path").and_then(|v| v.as_str()).unwrap_or(path),
      "s3_key": fj.get("s3_key").and_then(|v| v.as_str()).unwrap_or(s3_key),
      "kind": "file",
    }));
  }
  Ok(out)
}

fn hark_retry_after_hint(resp: &reqwest::Response) -> Option<String> {
  let raw = resp.headers().get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim().to_string();
  if raw.is_empty() {
    return None;
  }
  Some(match raw.parse::<u64>() {
    Ok(secs) if secs >= 60 => format!("约需等待 {} 分钟", secs.div_ceil(60)),
    Ok(secs) => format!("约需等待 {secs} 秒"),
    Err(_) => format!("Retry-After: {raw}"),
  })
}

fn hark_rate_limit_message(retry_hint: Option<String>) -> String {
  match retry_hint {
    Some(hint) => format!("Hark 接口触发限流（HTTP 429，{hint}），请稍后重试"),
    None => "Hark 接口触发限流（HTTP 429），请稍后重试".to_string(),
  }
}

/// Extract a rejection carried in a response body (including HTTP 2xx):
/// `error` string/object, `success:false` / `ok:false`, or an error status.
fn extract_hark_body_error(v: &Value) -> Option<String> {
  if let Some(err) = v.get("error") {
    if let Some(msg) = normalize_hark_error(err.as_str()) {
      return Some(msg);
    }
    if err.is_object() {
      for key in ["message", "detail", "code"] {
        if let Some(msg) = normalize_hark_error(err.get(key).and_then(|x| x.as_str())) {
          return Some(msg);
        }
      }
      return Some("未知错误".to_string());
    }
  }
  let flagged_failure = v.get("success").and_then(|x| x.as_bool()) == Some(false)
    || v.get("ok").and_then(|x| x.as_bool()) == Some(false)
    || v.get("status")
      .and_then(|x| x.as_str())
      .is_some_and(|st| matches!(st.to_ascii_lowercase().as_str(), "error" | "failed" | "rejected"));
  if flagged_failure {
    for key in ["message", "detail", "code", "reason"] {
      if let Some(msg) = normalize_hark_error(v.get(key).and_then(|x| x.as_str())) {
        return Some(msg);
      }
    }
    return Some("服务端拒绝了本次请求".to_string());
  }
  None
}

/// Map a send rejection detail to a friendly quota / rate-limit message.
fn hark_send_rejection_message(status: u16, detail: &str) -> String {
  let low = detail.to_ascii_lowercase();
  let quota_like = status == 402
    || ["quota", "credit", "insufficient", "额度", "配额", "余额不足", "用量上限"]
      .iter()
      .any(|k| low.contains(k) || detail.contains(k));
  let rate_like = status == 429
    || ["rate limit", "rate_limit", "too many requests", "限流", "请求过于频繁"]
      .iter()
      .any(|k| low.contains(k) || detail.contains(k));
  if quota_like {
    format!("Hark 账号额度不足或已达用量上限，发送被拒绝：{detail}")
  } else if rate_like {
    format!("Hark 接口触发限流，发送被拒绝：{detail}")
  } else if detail.is_empty() {
    format!("Hark 发送返回 HTTP {status}")
  } else {
    format!("Hark 发送被拒绝（HTTP {status}）：{detail}")
  }
}

/// This turn's assistant candidates: new messages only, narrowed to
/// the echoed responseMessageId when the server echoes it (same
/// attribution as `evaluate_hark_poll_state_inner`).
fn hark_turn_candidates<'a>(
  messages: &'a HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  expected_response_id: Option<&str>,
) -> Vec<&'a HarkMsgState> {
  let mut candidates: Vec<&HarkMsgState> = messages
    .values()
    .filter(|m| m.role.eq_ignore_ascii_case("assistant") && !before_ids.contains(&m.id))
    .collect();
  if let Some(expected) = expected_response_id {
    let matched: Vec<&HarkMsgState> = candidates
      .iter()
      .copied()
      .filter(|m| m.id == expected || m.echoed_response_id.as_deref() == Some(expected))
      .collect();
    if !matched.is_empty() {
      candidates = matched;
    }
  }
  candidates.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
  candidates
}

/// True while any of this turn's candidates is demonstrably still
/// generating (streaming, a known-active jobStatus, or waiting on
/// approval) — the same signals that block completion in
/// `evaluate_hark_poll_state_inner`. Unknown/empty jobStatus with
/// isStreaming=false does not count: that state completes via the
/// content-settle path in the live poll.
fn hark_partial_still_generating(
  messages: &HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  expected_response_id: Option<&str>,
) -> bool {
  hark_turn_candidates(messages, before_ids, expected_response_id)
    .iter()
    .any(|m| {
      let low = m.job_status.to_ascii_lowercase();
      m.is_streaming
        || is_hark_known_active_status(&low)
        || is_hark_approval_status(&low)
        || m.pending_approval.is_some()
    })
}

/// Latest payload (text + raw media items) among this turn's candidates,
/// for returning a substantial partial on timeout.
fn hark_latest_partial(
  messages: &HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  expected_response_id: Option<&str>,
) -> (String, Vec<Value>) {
  let candidates = hark_turn_candidates(messages, before_ids, expected_response_id);
  let text = candidates
    .iter()
    .rev()
    .find(|m| !m.content.trim().is_empty())
    .map(|m| m.content.clone())
    .unwrap_or_default();
  let mut media_items = Vec::new();
  for m in &candidates {
    media_items.extend(m.artifacts.iter().cloned());
    media_items.extend(m.attachments.iter().cloned());
  }
  (text, media_items)
}

/// Pre-send snapshot: records existing message ids so old replies are never
/// claimed as this turn's. Retries, then aborts — never send blind.
async fn pre_poll_hark_state(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  manager_id: &str,
  ignored_ids: &HashSet<String>,
  messages: &mut HashMap<String, HarkMsgState>,
  before_ids: &mut HashSet<String>,
) -> Result<(), ProtocolOutcome<ProtocolReply>> {
  let mut last_reason = String::new();
  for attempt in 0..3 {
    if attempt > 0 {
      tokio::time::sleep(Duration::from_millis(400 * attempt)).await;
      messages.clear();
      before_ids.clear();
    }
    let resp = match client
      .get(format!("{HARK_API_BASE}/sync/poll"))
      .query(&[
        ("conversationId", cid),
        ("manager", manager_id),
        ("v", "2"),
        ("mode", "in_tab"),
        ("dial", "initial"),
        ("first", "1"),
      ])
      .headers(hark_headers(cookie_header))
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => {
        last_reason = format!("请求失败: {e}");
        eprintln!("[hark-poll] pre-poll attempt {} failed: {last_reason}", attempt + 1);
        continue;
      }
    };
    let status = resp.status().as_u16();
    eprintln!("[hark-poll] pre-poll attempt {} status {status}", attempt + 1);
    if hark_http_is_needs_auth(status) {
      return Err(ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string()));
    }
    if status == 403 {
      // Blocked, not logout: retry within the pre-poll budget.
      last_reason = "HTTP 403（被拦截，未判定登录过期）".to_string();
      continue;
    }
    if status == 429 {
      return Err(ProtocolOutcome::FallbackWebView(hark_rate_limit_message(
        hark_retry_after_hint(&resp),
      )));
    }
    if !resp.status().is_success() {
      last_reason = format!("HTTP {status}");
      continue;
    }
    let json = match resp.json::<Value>().await {
      Ok(j) => j,
      Err(e) => {
        last_reason = format!("JSON 解析失败: {e}");
        continue;
      }
    };
    let Some(frames) = json.get("frames").and_then(|v| v.as_array()) else {
      last_reason = "响应缺少 frames".to_string();
      continue;
    };
    for fr in frames {
      if let Some(raw_str) = fr.as_str() {
        apply_hark_frame_with_ctx(raw_str, cid, ignored_ids, messages);
      } else if fr.is_object() {
        apply_hark_frame_val_with_ctx(fr, cid, ignored_ids, messages);
      }
    }
    for id in messages.keys() {
      before_ids.insert(id.clone());
    }
    return Ok(());
  }
  Err(ProtocolOutcome::FallbackWebView(format!(
    "Hark 发送前同步会话失败（已重试 3 次：{last_reason}），为避免误认旧回复已取消本次发送，请稍后重试"
  )))
}

/// `complete_out` starts `true` (caller-initialized) and is set
/// `false` only on the unproven timeout-partial `Ok` exit below:
/// a substantial partial whose jobStatus never proved terminal or
/// settled (in practice unknown/empty jobStatus — known-active /
/// streaming / approval already returns Fallback, terminal-success
/// completes inside the poll). Every other exit leaves it `true`;
/// non-`Ok` outcomes carry no complete reply and callers drop the
/// flag. Direct/side chat discards it, keeping legacy behaviour.
#[allow(clippy::too_many_arguments)]
async fn poll_hark_reply(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  cid: &str,
  manager_id: &str,
  before_ids: &HashSet<String>,
  mut messages: HashMap<String, HarkMsgState>,
  ignored_request_ids: &HashSet<String>,
  pre_texts: Option<HashMap<String, String>>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  expected_response_id: Option<&str>,
  complete_out: &mut bool,
) -> ProtocolOutcome<ProtocolReply> {
  let mut last_emitted = String::new();
  let mut saw_change = pre_texts.is_none();
  let mut unchanged_polls: u32 = 0;
  let started_at = Instant::now();
  let max_deadline = started_at + Duration::from_secs(600);
  let mut hard_deadline = started_at + Duration::from_secs(240);
  let mut idle_deadline = started_at + Duration::from_secs(90);
  let mut tracker = HarkPollTracker::new(expected_response_id);
  let mut consecutive_failures: u32 = 0;
  let mut last_failure_reason = String::new();
  let mut last_poll_status: Option<u16> = None;
  let mut logged_missing_frames = false;

  while Instant::now() < idle_deadline && Instant::now() < hard_deadline {
    let query: Vec<(&str, String)> = vec![
      ("conversationId", cid.to_string()),
      ("manager", manager_id.to_string()),
      ("v", "2".to_string()),
      ("mode", "in_tab".to_string()),
      ("dial", "initial".to_string()),
      ("first", "1".to_string()),
    ];

    let mut poll_ok = false;
    match client
      .get(format!("{HARK_API_BASE}/sync/poll"))
      .query(&query)
      .headers(hark_headers(cookie_header))
      .send()
      .await
    {
      Err(e) => {
        consecutive_failures += 1;
        last_failure_reason = format!("请求失败: {e}");
        eprintln!(
          "[hark-poll] poll failed ({consecutive_failures} consecutive): {last_failure_reason}"
        );
      }
      Ok(poll_resp) => {
        let status = poll_resp.status().as_u16();
        if last_poll_status != Some(status) {
          eprintln!("[hark-poll] poll status {status}");
          last_poll_status = Some(status);
        }
        if hark_http_is_needs_auth(status) {
          return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
        }
        // 403 falls into the bounded poll-failure path below:
        // blocked/transient, never proof of logout.
        if status == 429 {
          return ProtocolOutcome::FallbackWebView(hark_rate_limit_message(
            hark_retry_after_hint(&poll_resp),
          ));
        }
        if !poll_resp.status().is_success() {
          consecutive_failures += 1;
          let snip: String = poll_resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(160)
            .collect();
          last_failure_reason = if snip.is_empty() {
            format!("HTTP {status}")
          } else {
            format!("HTTP {status}: {snip}")
          };
          eprintln!(
            "[hark-poll] poll failed ({consecutive_failures} consecutive): {last_failure_reason}"
          );
        } else {
          poll_ok = true;
          match poll_resp.json::<Value>().await {
            Err(e) => {
              consecutive_failures += 1;
              last_failure_reason = format!("JSON 解析失败: {e}");
              eprintln!(
                "[hark-poll] poll failed ({consecutive_failures} consecutive): {last_failure_reason}"
              );
            }
            Ok(poll_json) => {
              consecutive_failures = 0;
              if let Some(frames) = poll_json.get("frames").and_then(|v| v.as_array()) {
                for fr in frames {
                  if let Some(raw_str) = fr.as_str() {
                    apply_hark_frame_with_ctx(raw_str, cid, ignored_request_ids, &mut messages);
                  } else if fr.is_object() {
                    apply_hark_frame_val_with_ctx(fr, cid, ignored_request_ids, &mut messages);
                  }
                }
              } else if !logged_missing_frames {
                eprintln!("[hark-poll] poll response has no frames array");
                logged_missing_frames = true;
              }
            }
          }
        }
      }
    }
    if consecutive_failures >= 10 {
      return ProtocolOutcome::FallbackWebView(format!(
        "Hark 协议轮询连续失败 {consecutive_failures} 次（{last_failure_reason}），切换 WebView 兜底"
      ));
    }

    // 只有成功轮询才算「未变化」：网络失败时状态未知，不能
    // 靠失败轮次凑满放行条件而截断恢复中的生成。
    if poll_ok && pre_texts.is_some() && !saw_change {
      unchanged_polls = unchanged_polls.saturating_add(1);
    }
    let allow_unchanged = if pre_texts.is_some() {
      let mut has_partial = false;
      let mut has_terminal = false;
      for m in messages.values() {
        if m.role.eq_ignore_ascii_case("assistant") && !before_ids.contains(&m.id) {
          if !m.content.trim().is_empty() {
            has_partial = true;
          }
          let low = m.job_status.to_ascii_lowercase();
          if !m.is_streaming
            && matches!(
              low.as_str(),
              "completed" | "complete" | "done" | "succeeded" | "success" | "finished"
            )
          {
            has_terminal = true;
          }
        }
      }
      hark_resume_allow_unchanged(
        started_at.elapsed(),
        unchanged_polls,
        has_partial,
        has_terminal,
      )
    } else {
      false
    };
    let guard = pre_texts
      .as_ref()
      .map(|pt| (pt, &mut saw_change, allow_unchanged));
    if let Some(outcome) = evaluate_hark_poll_state_inner(
      &messages,
      before_ids,
      &mut last_emitted,
      &progress_tx,
      &mut idle_deadline,
      hard_deadline,
      guard,
      &mut tracker,
      Instant::now(),
    ) {
      match outcome {
        HarkPollDecision::NeedsApproval(partial_text, approval) => {
          return ProtocolOutcome::NeedsApproval {
            partial_text,
            thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
            approval,
          };
        }
        HarkPollDecision::Error(msg) => return ProtocolOutcome::FallbackWebView(msg),
        HarkPollDecision::Complete(text, media_items) => {
          let media = resolve_hark_media_items(client, proxy_url, cookie_header, &media_items).await;
          if text.trim().is_empty() && media.is_empty() {
            return ProtocolOutcome::FallbackWebView(
              "Hark 返回了空回复（无文本无媒体），请重试或切回「网页端」查看".to_string(),
            );
          }
          return ProtocolOutcome::Ok(ProtocolReply {
            text,
            media,
            thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
          });
        }
      }
    }

    // Long tasks: while content is still changing near the hard deadline,
    // extend in increments up to the 600s cap instead of killing the turn.
    let now = Instant::now();
    let content_recently_changed = tracker
      .last_change_at
      .is_some_and(|t| now.duration_since(t) <= Duration::from_secs(30));
    if hard_deadline.saturating_duration_since(now) <= Duration::from_secs(30)
      && hard_deadline < max_deadline
      && tracker.activity_seen
      && content_recently_changed
    {
      hard_deadline = (hard_deadline + Duration::from_secs(60)).min(max_deadline);
      idle_deadline = idle_deadline.max((now + Duration::from_secs(75)).min(hard_deadline));
      eprintln!(
        "[hark-poll] content still changing; hard deadline extended to {}s",
        hard_deadline.duration_since(started_at).as_secs()
      );
    }

    tokio::time::sleep(Duration::from_millis(hark_poll_sleep_ms(
      started_at.elapsed(),
      !last_emitted.is_empty(),
    )))
    .await;
  }

  // Timeout: a substantial partial is worth more than an error — but
  // only when generation is not demonstrably still running. A partial
  // whose message is still streaming / known-active / awaiting
  // approval is truncated, not done: keep the submission unconfirmed
  // (group chat persists the HarkReceipt at the pre-send checkpoint)
  // so the reply can be synced read-only later instead of being
  // frozen as a complete Done reply. Unknown/empty jobStatus with
  // isStreaming=false keeps the legacy partial return for
  // direct/side chat, but flags `complete_out = false` so group
  // chat holds it as a sync-able Error instead of Done.
  let (partial_text, media_items) =
    hark_latest_partial(&messages, before_ids, expected_response_id);
  if (partial_text.trim().chars().count() >= 50 || !media_items.is_empty())
    && hark_partial_still_generating(&messages, before_ids, expected_response_id)
  {
    eprintln!("[hark-poll] timeout while reply still generating; keeping submission unconfirmed for read-only sync");
    return ProtocolOutcome::FallbackWebView(
      "Hark 回复仍在生成中（协议轮询超时），原请求已保留，请稍后点击「同步回复」拉取，不要重复发送"
        .to_string(),
    );
  }
  if partial_text.trim().chars().count() >= 50 || !media_items.is_empty() {
    let media = resolve_hark_media_items(client, proxy_url, cookie_header, &media_items).await;
    if partial_text.trim().chars().count() >= 50 || !media.is_empty() {
      eprintln!("[hark-poll] timeout with substantial partial; returning partial reply");
      *complete_out = false;
      let note = "（注：Hark 回复超时，以上为已生成的部分内容，可能不完整。）";
      let text = if partial_text.trim().is_empty() {
        note.to_string()
      } else {
        format!("{partial_text}\n\n{note}")
      };
      return ProtocolOutcome::Ok(ProtocolReply {
        text,
        media,
        thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
      });
    }
  }
  if last_failure_reason.is_empty() {
    ProtocolOutcome::FallbackWebView("Hark 协议拉取回复超时，切换 WebView 兜底".to_string())
  } else {
    ProtocolOutcome::FallbackWebView(format!(
      "Hark 协议拉取回复超时（最近一次轮询失败：{last_failure_reason}），切换 WebView 兜底"
    ))
  }
}

// 发送前的快照轮询：收集已有消息 id 作为 before_ids。不能省——
// evaluate 会把最长的已完成 assistant 消息当作本轮回复，没有
// before_ids 排除就会把上一轮旧回复误报为新回复；代码里也没有
// 证据表明服务端会把我们自拟的 responseMessageId 回显为消息 id，
// 无法靠它区分新旧。它与附件上传只共同依赖 cid，可并行（见下）。
async fn fetch_hark_pre_send_snapshot(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  manager_id: &str,
) -> Result<(HashMap<String, HarkMsgState>, HashSet<String>), ProtocolOutcome<ProtocolReply>> {
  // 可靠性语义：快照失败重试 3 次后中止发送，绝不盲发——没有
  // before_ids 排除会把上一轮旧回复误报为本轮回复。
  let ignored_ids = HashSet::new();
  let mut messages: HashMap<String, HarkMsgState> = HashMap::new();
  let mut before_ids: HashSet<String> = HashSet::new();
  pre_poll_hark_state(
    client,
    cookie_header,
    cid,
    manager_id,
    &ignored_ids,
    &mut messages,
    &mut before_ids,
  )
  .await?;
  Ok((messages, before_ids))
}

/// Idempotency key for one attempt of a logical Hark send. A retry
/// of the same logical request (including the conversation-switch
/// resend below) reuses the key already persisted in the receipt, so
/// the server can deduplicate if the first attempt was in fact
/// submitted. A fresh key is minted only when there is no persisted
/// key yet, or the previous attempt is proven never to have been
/// submitted (pre-POST abort); an HTTP rejection alone is not that
/// proof, since it does not show the server never recorded the key.
fn hark_idempotency_key_for_attempt(
  persisted_key: Option<&str>,
  previous_definitely_not_submitted: bool,
) -> String {
  match persisted_key.map(str::trim).filter(|key| !key.is_empty()) {
    Some(key) if !previous_definitely_not_submitted => key.to_string(),
    _ => Uuid::new_v4().hyphenated().to_string(),
  }
}

fn hark_now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

/// Pre-send checkpoint payload for Hark protocol sends. `unconfirmed`
/// mirrors the legacy bool checkpoint (true = the request is about to
/// be submitted and its outcome is not yet confirmed; false = the
/// server definitely rejected it, clear the marker); `receipt`
/// carries this exact turn's cid + client-generated
/// responseMessageId + idempotency key — all known before the POST —
/// so group chat can persist it and later recover the reply
/// read-only by responseMessageId instead of resending. Receipt is
/// `None` exactly when `unconfirmed` is false. If the send ACK echoes
/// a different responseMessageId, the checkpoint fires again with
/// `unconfirmed: true` and the adopted id.
#[derive(Debug, Clone, PartialEq)]
pub struct HarkSubmission {
  pub unconfirmed: bool,
  pub receipt: Option<HarkReceipt>,
}

pub type HarkSubmissionCheckpoint<'a> = SubmissionCheckpoint<'a, HarkSubmission>;

/// Group reply plus its completeness proof, mirroring Muse's
/// `MuseGroupReply` / Dot's `complete` flag. `complete: false`
/// means an unproven timeout partial (see `poll_hark_reply`): the
/// group caller must NOT solidify it as Done or clear the
/// receipt/unconfirmed marker — it keeps the partial visible,
/// surfaces a sync-able error state, and the full reply is pulled
/// back read-only by responseMessageId (never resent).
#[derive(Debug, Clone)]
pub struct HarkGroupReply {
  pub reply: ProtocolReply,
  pub complete: bool,
}

fn hark_group_outcome(
  outcome: ProtocolOutcome<ProtocolReply>,
  complete: bool,
) -> ProtocolOutcome<HarkGroupReply> {
  match outcome {
    ProtocolOutcome::Ok(reply) => ProtocolOutcome::Ok(HarkGroupReply { reply, complete }),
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

/// Internal checkpoint union: legacy bool callers (direct/IM/notes
/// chat) keep their exact previous behaviour and simply discard the
/// receipt; group chat uses the receipt-carrying variant.
#[derive(Clone, Copy)]
enum HarkCheckpoint<'a> {
  Bool(Option<SubmissionCheckpoint<'a, bool>>),
  Receipt(Option<HarkSubmissionCheckpoint<'a>>),
}

impl HarkCheckpoint<'_> {
  async fn call(self, submission: HarkSubmission) -> Result<(), String> {
    match self {
      HarkCheckpoint::Bool(Some(cp)) => cp(submission.unconfirmed).await,
      HarkCheckpoint::Receipt(Some(cp)) => cp(submission).await,
      HarkCheckpoint::Bool(None) | HarkCheckpoint::Receipt(None) => Ok(()),
    }
  }
}

#[allow(clippy::too_many_arguments)]
pub async fn send_and_poll_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  // Direct/side chat: completeness flag discarded, legacy partial
  // return unchanged.
  let mut complete = true;
  send_and_poll_reply_inner(
    proxy_url,
    cookie_header,
    timezone,
    prompt,
    attachments,
    bound_thread_url,
    progress_tx,
    HarkCheckpoint::Bool(checkpoint),
    &mut complete,
  )
  .await
}

/// Group-chat send whose pre-send checkpoint also receives the
/// HarkReceipt (cid + responseMessageId + idempotency key + submit
/// time) for durable storage; see HarkSubmission. Checkpoint
/// failure aborts before the POST, exactly like the bool variant.
/// The reply carries the completeness proof (see HarkGroupReply).
#[allow(clippy::too_many_arguments)]
pub async fn send_and_poll_reply_with_receipt(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<HarkSubmissionCheckpoint<'_>>,
) -> ProtocolOutcome<HarkGroupReply> {
  let mut complete = true;
  let outcome = send_and_poll_reply_inner(
    proxy_url,
    cookie_header,
    timezone,
    prompt,
    attachments,
    bound_thread_url,
    progress_tx,
    HarkCheckpoint::Receipt(checkpoint),
    &mut complete,
  )
  .await;
  hark_group_outcome(outcome, complete)
}

#[allow(clippy::too_many_arguments)]
async fn send_and_poll_reply_inner(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  timezone: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  bound_thread_url: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: HarkCheckpoint<'_>,
  complete_out: &mut bool,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 60) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let tz = timezone.filter(|s| !s.trim().is_empty()).unwrap_or("Asia/Shanghai");

  // cid 来源：绑定会话 > 缓存的主会话 > 回源取主会话。绑定/缓存的
  // cid 可能已失效，发送被拒时回源重取主会话重试一次（原绑定重试
  // 逻辑推广到缓存）；刚回源取到的 cid 被拒则不再重试。
  let bound_cid = bound_thread_url.and_then(parse_hark_cid_from_thread_url);
  let (mut cid, mut retry_with_fresh_main, mut is_main_cid) = if let Some(c) = bound_cid {
    (c, true, false)
  } else if let Some(c) = cached_hark_main_cid(cookie_header) {
    (c, true, true)
  } else {
    match fetch_main_hark_conversation(&client, cookie_header, tz).await {
      ProtocolOutcome::Ok(c) => {
        store_hark_main_cid(cookie_header, &c);
        (c, false, true)
      }
      ProtocolOutcome::NeedsAuth(m) => {
        invalidate_hark_main_cid(cookie_header);
        return ProtocolOutcome::NeedsAuth(m);
      }
      ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    }
  };

  let mut messages: HashMap<String, HarkMsgState> = HashMap::new();
  let mut before_ids: HashSet<String> = HashSet::new();
  let ignored_ids = HashSet::new();
  let mut manager_id = Uuid::new_v4().hyphenated().to_string();
  let mut response_message_id = Uuid::new_v4().hyphenated().to_string();
  let mut send_ok = false;
  let mut last_send_err = String::new();
  // Key persisted in the receipt by the first attempt's checkpoint;
  // the conversation-switch resend reuses it (see
  // hark_idempotency_key_for_attempt) instead of minting a new one
  // the server cannot deduplicate against the first attempt.
  let mut persisted_idempotency_key: Option<String> = None;

  for attempt in 0..2 {
    if attempt > 0 {
      cid = match fetch_main_hark_conversation(&client, cookie_header, tz).await {
        ProtocolOutcome::Ok(c) => {
          store_hark_main_cid(cookie_header, &c);
          c
        }
        ProtocolOutcome::NeedsAuth(m) => {
          invalidate_hark_main_cid(cookie_header);
          return ProtocolOutcome::NeedsAuth(m);
        }
        ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
        ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
      };
      retry_with_fresh_main = false;
      is_main_cid = true;
      response_message_id = Uuid::new_v4().hyphenated().to_string();
      // Switched conversation: the bound session's snapshot must not leak
      // into attribution for the main session.
      messages.clear();
      before_ids.clear();
      manager_id = Uuid::new_v4().hyphenated().to_string();
    }

    // 快照轮询与附件上传互不依赖（只共同需要 cid），并行执行；
    // 重试换 cid 时两者都按新 cid 重做，不再沿用旧会话的快照。
    let (snapshot, uploaded_result) = tokio::join!(
      fetch_hark_pre_send_snapshot(&client, cookie_header, &cid, &manager_id),
      async {
        if attachments.is_empty() {
          Ok(Vec::new())
        } else {
          upload_hark_attachments(&client, cookie_header, &cid, attachments).await
        }
      }
    );
    match snapshot {
      Ok(pair) => (messages, before_ids) = pair,
      Err(outcome) => return outcome,
    }
    let uploaded_atts = match uploaded_result {
      Ok(list) => list,
      Err(e) => {
        if let Some(rest) = e.strip_prefix("NEEDS_AUTH:") {
          invalidate_hark_main_cid(cookie_header);
          return ProtocolOutcome::NeedsAuth(rest.to_string());
        }
        return ProtocolOutcome::FallbackWebView(e);
      }
    };

    let idempotency_key =
      hark_idempotency_key_for_attempt(persisted_idempotency_key.as_deref(), false);
    persisted_idempotency_key = Some(idempotency_key.clone());
    let mut send_body = serde_json::json!({
      "timezone": tz,
      "conversationId": cid,
      "message": prompt,
      "idempotencyKey": idempotency_key.clone(),
      "responseMessageId": response_message_id,
    });
    if !uploaded_atts.is_empty() {
      send_body["attachments"] = Value::Array(uploaded_atts);
    }

    // Persist submission_unconfirmed together with this turn's
    // receipt BEFORE the POST: cid, the client-generated
    // responseMessageId and the idempotency key are all known here,
    // so a reply lost to a poll timeout can later be recovered
    // read-only by responseMessageId. Checkpoint failure = no send.
    let mut receipt = HarkReceipt {
      cid: cid.clone(),
      response_message_id: Some(response_message_id.clone()),
      idempotency_key: Some(idempotency_key.clone()),
      submitted_at_ms: hark_now_ms(),
      extra: Default::default(),
    };
    if let Err(error) = checkpoint
      .call(HarkSubmission {
        unconfirmed: true,
        receipt: Some(receipt.clone()),
      })
      .await
    {
      return ProtocolOutcome::FallbackWebView(error);
    }
    let send_resp = match client
      .post(format!("{HARK_API_BASE}/messages/send"))
      .query(&[("cid", cid.as_str())])
      .headers(hark_headers(cookie_header))
      .json(&send_body)
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => return ProtocolOutcome::FallbackWebView(format!("Hark 发送请求失败: {e}")),
    };
    let status = send_resp.status().as_u16();
    let retry_hint = hark_retry_after_hint(&send_resp);
    let body_text = send_resp.text().await.unwrap_or_default();
    eprintln!("[hark-poll] send attempt {} status {status}", attempt + 1);
    let body_json = serde_json::from_str::<Value>(body_text.trim()).ok();
    let body_error = body_json.as_ref().and_then(extract_hark_body_error);
    if matches!(status, 400 | 401 | 402 | 403 | 404 | 422 | 429)
      || ((200..300).contains(&status) && body_error.is_some())
    {
      if let Err(error) = checkpoint
        .call(HarkSubmission {
          unconfirmed: false,
          receipt: None,
        })
        .await
      {
        return ProtocolOutcome::FallbackWebView(error);
      }
    }
    if hark_http_is_needs_auth(status) {
      invalidate_hark_main_cid(cookie_header);
      return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
    }
    if status == 403 {
      return ProtocolOutcome::FallbackWebView(match body_error {
        Some(detail) => format!("{}（{detail}）", hark_blocked_message("发送请求")),
        None => hark_blocked_message("发送请求"),
      });
    }
    if status == 429 {
      return ProtocolOutcome::FallbackWebView(match body_error {
        Some(detail) => format!("{}（{detail}）", hark_rate_limit_message(retry_hint)),
        None => hark_rate_limit_message(retry_hint),
      });
    }
    if status == 402 {
      return ProtocolOutcome::FallbackWebView(hark_send_rejection_message(
        status,
        body_error.as_deref().unwrap_or("额度不足"),
      ));
    }
    if (200..300).contains(&status) {
      if let Some(detail) = body_error {
        // Quota/limit rejections can arrive inside a 2xx body; without this
        // they surfaced only as a 90s poll timeout.
        last_send_err = hark_send_rejection_message(status, &detail);
        let low = detail.to_ascii_lowercase();
        let conversation_gone = low.contains("conversation")
          || low.contains("not found")
          || detail.contains("会话不存在")
          || detail.contains("对话不存在");
        if attempt == 0 && retry_with_fresh_main && conversation_gone {
          if is_main_cid {
            invalidate_hark_main_cid(cookie_header);
          }
          continue;
        }
        return ProtocolOutcome::FallbackWebView(last_send_err);
      }
      if let Some(echoed) = body_json
        .as_ref()
        .and_then(|v| v.get("responseMessageId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty() && *v != response_message_id)
      {
        eprintln!("[hark-poll] send response echoed a different responseMessageId; adopting it");
        response_message_id = echoed.to_string();
        // The submission already succeeded server-side, so a receipt
        // update failure must not fail the turn (the reply is still
        // polled below); log it — read-only sync then stays
        // not-ready on the stale id rather than claiming another
        // turn's reply.
        receipt.response_message_id = Some(response_message_id.clone());
        if let Err(error) = checkpoint
          .call(HarkSubmission {
            unconfirmed: true,
            receipt: Some(receipt.clone()),
          })
          .await
        {
          eprintln!("[hark-poll] failed to persist adopted responseMessageId receipt: {error}");
        }
      }
      if is_main_cid {
        // 发送成功刷新主会话缓存的 TTL。
        store_hark_main_cid(cookie_header, &cid);
      }
      send_ok = true;
      break;
    }
    let body_snip: String = body_text.chars().take(180).collect();
    last_send_err = match body_error {
      Some(detail) => hark_send_rejection_message(status, &detail),
      None if body_snip.is_empty() => format!("Hark 发送返回 HTTP {status}"),
      None => format!("Hark 发送返回 HTTP {status}: {body_snip}"),
    };
    if !(attempt == 0 && retry_with_fresh_main && matches!(status, 400 | 404 | 422)) {
      break;
    }
    if is_main_cid {
      invalidate_hark_main_cid(cookie_header);
    }
  }

  if !send_ok {
    return ProtocolOutcome::FallbackWebView(last_send_err);
  }

  poll_hark_reply(
    &client,
    proxy_url,
    cookie_header,
    &cid,
    &manager_id,
    &before_ids,
    messages,
    &ignored_ids,
    None,
    progress_tx,
    Some(&response_message_id),
    complete_out,
  )
  .await
}

/// Outcome of a read-only Hark group-reply history sync.
/// `NotReady` means the turn is still generating (or waiting on
/// approval), or the history pull itself hit a transient failure
/// (network jitter, timeout, 403 block, 429, 5xx, unparseable
/// body): a later read-only sync may succeed, and the receipt must
/// be kept. `Failed` is a conclusive failure only (auth expiry,
/// conversation gone, terminal job status, unusable receipt).
/// Callers surface NotReady with the `sync_not_ready:` prefix so
/// the frontend can auto-retry only that case. Never resends.
pub enum HarkHistorySyncOutcome {
  Completed(ProtocolReply),
  NotReady(String),
  Failed(String),
}

enum HarkHistoryLookup {
  Completed {
    text: String,
    media_items: Vec<Value>,
  },
  /// Payload present but no terminal flag yet (unknown/empty
  /// jobStatus, not streaming): completion needs the same 2s
  /// content-settle proof the live poll uses, so the caller
  /// re-polls once and compares signatures.
  NeedsSettle {
    text: String,
    media_items: Vec<Value>,
    signature: Vec<(String, String, String, bool, usize, usize)>,
  },
  NotReady(String),
  Failed(String),
}

/// Pure history lookup for one submitted turn, matched STRICTLY by
/// responseMessageId (the assistant message id itself, or a
/// response/parent id field echoing it). Deliberately NO
/// latest-message / before_ids fallback: without an ID match there
/// is no proof a reply belongs to this turn, so it stays NotReady
/// rather than claiming another turn's reply. Completion mirrors
/// `evaluate_hark_poll_state_inner`: terminal-success jobStatus, or
/// (via NeedsSettle) unchanged content with no streaming /
/// known-active / approval signal.
fn lookup_hark_history_reply(
  messages: &HashMap<String, HarkMsgState>,
  response_message_id: &str,
) -> HarkHistoryLookup {
  let mut matched: Vec<&HarkMsgState> = messages
    .values()
    .filter(|m| {
      m.role.eq_ignore_ascii_case("assistant")
        && (m.id == response_message_id
          || m.echoed_response_id.as_deref() == Some(response_message_id))
    })
    .collect();
  if matched.is_empty() {
    return HarkHistoryLookup::NotReady(
      "原会话中暂未查到该请求的回复，回复可能还在生成中，稍后自动同步".to_string(),
    );
  }
  matched.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
  if matched.iter().any(|m| m.pending_approval.is_some()) {
    return HarkHistoryLookup::NotReady(
      "回复等待审批确认，请在原会话处理审批后自动同步".to_string(),
    );
  }
  let latest = *matched.last().expect("matched non-empty");
  let latest_payload = matched
    .iter()
    .rev()
    .find(|m| !m.content.trim().is_empty() || !m.artifacts.is_empty() || !m.attachments.is_empty())
    .copied();
  let still_generating = matched.iter().any(|m| {
    let low = m.job_status.to_ascii_lowercase();
    m.is_streaming || is_hark_known_active_status(&low) || is_hark_approval_status(&low)
  });
  if still_generating {
    return HarkHistoryLookup::NotReady("回复还在生成中，稍后自动同步".to_string());
  }
  let latest_low = latest.job_status.to_ascii_lowercase();
  if is_hark_terminal_error_status(&latest_low) && !latest.is_streaming {
    return HarkHistoryLookup::Failed(
      normalize_hark_error(latest.error.as_deref())
        .unwrap_or_else(|| format!("Hark 任务状态异常: {}", latest.job_status)),
    );
  }
  let Some(best) = latest_payload else {
    return HarkHistoryLookup::NotReady("回复还在生成中，稍后自动同步".to_string());
  };
  let mut media_items = Vec::new();
  for m in &matched {
    media_items.extend(m.artifacts.iter().cloned());
    media_items.extend(m.attachments.iter().cloned());
  }
  let best_terminal = !best.is_streaming
    && is_hark_terminal_success_status(&best.job_status.to_ascii_lowercase());
  if best_terminal {
    return HarkHistoryLookup::Completed {
      text: best.content.clone(),
      media_items,
    };
  }
  let signature = matched
    .iter()
    .map(|m| {
      (
        m.id.clone(),
        m.content.clone(),
        m.job_status.to_ascii_lowercase(),
        m.is_streaming,
        m.artifacts.len(),
        m.attachments.len(),
      )
    })
    .collect();
  HarkHistoryLookup::NeedsSettle {
    text: best.content.clone(),
    media_items,
    signature,
  }
}

/// Classification of a non-2xx history-pull response for the sync
/// path. Only 401 conclusively proves auth expiry; a 403 block,
/// 408/425, 429 and 5xx are transient (the reply may already exist
/// server-side, so the auto-retry chain must not break on them);
/// 404/410 (conversation gone) and other 4xx (bad receipt/request)
/// are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HarkSyncHttpClass {
  Auth,
  Transient,
  Terminal,
}

fn classify_hark_sync_http(status: u16) -> HarkSyncHttpClass {
  if hark_http_is_needs_auth(status) {
    HarkSyncHttpClass::Auth
  } else if matches!(status, 403 | 408 | 425 | 429) || status >= 500 {
    HarkSyncHttpClass::Transient
  } else {
    HarkSyncHttpClass::Terminal
  }
}

/// A 2xx body without a `frames` array: transient shape/parse
/// anomaly (interstitial, truncated payload) unless the body
/// itself carries a conclusive auth / conversation-gone error.
fn hark_sync_missing_frames_outcome(json: &Value) -> HarkHistorySyncOutcome {
  if let Some(detail) = extract_hark_body_error(json) {
    let low = detail.to_ascii_lowercase();
    if low.contains("unauthorized")
      || low.contains("unauthenticated")
      || detail.contains("未登录")
      || detail.contains("登录已过期")
    {
      return HarkHistorySyncOutcome::Failed(
        "Hark 登录已过期，请先重新登录该成员账号".to_string(),
      );
    }
    if low.contains("not found")
      || detail.contains("会话不存在")
      || detail.contains("对话不存在")
    {
      return HarkHistorySyncOutcome::Failed(
        "原 Hark 会话不存在或已被删除，无法同步回复，请前往原会话查看".to_string(),
      );
    }
    let snip: String = detail.chars().take(160).collect();
    return HarkHistorySyncOutcome::NotReady(format!(
      "暂时无法拉取 Hark 会话历史（{snip}），稍后自动同步"
    ));
  }
  HarkHistorySyncOutcome::NotReady(
    "暂时无法拉取 Hark 会话历史（响应缺少 frames），稍后自动同步".to_string(),
  )
}

/// One read-only /sync/poll fetch for the sync path, accumulating
/// frames into `messages` exactly like the live poll loop. Never
/// sends the original prompt. Transient pull failures are
/// `NotReady` (frontend auto-retry, receipt kept); only conclusive
/// failures are `Failed`.
async fn fetch_hark_sync_snapshot(
  client: &reqwest::Client,
  cookie_header: &str,
  cid: &str,
  manager_id: &str,
  messages: &mut HashMap<String, HarkMsgState>,
) -> Result<(), HarkHistorySyncOutcome> {
  let resp = client
    .get(format!("{HARK_API_BASE}/sync/poll"))
    .query(&[
      ("conversationId", cid),
      ("manager", manager_id),
      ("v", "2"),
      ("mode", "in_tab"),
      ("dial", "initial"),
      ("first", "1"),
    ])
    .headers(hark_headers(cookie_header))
    .send()
    .await
    .map_err(|e| {
      // Transport failure (connect/timeout/body): the submitted
      // turn is unaffected server-side, so keep the auto-retry
      // chain alive instead of failing the sync outright.
      HarkHistorySyncOutcome::NotReady(format!(
        "暂时无法拉取 Hark 会话历史（{e}），稍后自动同步"
      ))
    })?;
  let status = resp.status().as_u16();
  if !resp.status().is_success() {
    return Err(match classify_hark_sync_http(status) {
      HarkSyncHttpClass::Auth => HarkHistorySyncOutcome::Failed(
        "Hark 登录已过期，请先重新登录该成员账号".to_string(),
      ),
      HarkSyncHttpClass::Transient if status == 403 => {
        HarkHistorySyncOutcome::NotReady(format!(
          "{}，稍后自动同步",
          hark_blocked_message("查询会话历史")
        ))
      }
      HarkSyncHttpClass::Transient if status == 429 => {
        HarkHistorySyncOutcome::NotReady(match hark_retry_after_hint(&resp) {
          Some(hint) => format!("Hark 接口触发限流（HTTP 429，{hint}），稍后自动同步"),
          None => "Hark 接口触发限流（HTTP 429），稍后自动同步".to_string(),
        })
      }
      HarkSyncHttpClass::Transient => HarkHistorySyncOutcome::NotReady(format!(
        "暂时无法拉取 Hark 会话历史（HTTP {status}），稍后自动同步"
      )),
      HarkSyncHttpClass::Terminal if matches!(status, 404 | 410) => {
        HarkHistorySyncOutcome::Failed(format!(
          "原 Hark 会话不存在或已被删除（HTTP {status}），无法同步回复，请前往原会话查看"
        ))
      }
      HarkSyncHttpClass::Terminal => HarkHistorySyncOutcome::Failed(format!(
        "查询 Hark 会话历史返回 HTTP {status}，无法同步回复"
      )),
    });
  }
  let json = resp.json::<Value>().await.map_err(|e| {
    HarkHistorySyncOutcome::NotReady(format!(
      "暂时无法拉取 Hark 会话历史（响应解析失败: {e}），稍后自动同步"
    ))
  })?;
  let Some(frames) = json.get("frames").and_then(|v| v.as_array()) else {
    return Err(hark_sync_missing_frames_outcome(&json));
  };
  let ignored_ids = HashSet::new();
  for fr in frames {
    if let Some(raw_str) = fr.as_str() {
      apply_hark_frame_with_ctx(raw_str, cid, &ignored_ids, messages);
    } else if fr.is_object() {
      apply_hark_frame_val_with_ctx(fr, cid, &ignored_ids, messages);
    }
  }
  Ok(())
}

/// Read-only recovery of a Hark group reply from the conversation
/// history using the persisted receipt (cid + responseMessageId).
/// Never resends the original message and never touches sync
/// credentials. The reply is claimed only on a strict
/// responseMessageId match; anything else is NotReady/Failed.
pub async fn sync_hark_reply_from_history(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  receipt: &HarkReceipt,
) -> HarkHistorySyncOutcome {
  if cookie_header.trim().is_empty() {
    return HarkHistorySyncOutcome::Failed(
      "该成员当前未登录，请先登录后再同步回复".to_string(),
    );
  }
  let cid = receipt.cid.trim();
  if cid.is_empty() {
    return HarkHistorySyncOutcome::Failed(
      "原请求缺少 Hark 会话回执，无法同步回复".to_string(),
    );
  }
  let Some(response_message_id) = receipt
    .response_message_id
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
  else {
    // Without the response id there is no strict ID match to make;
    // never fall back to the latest reply in the conversation.
    return HarkHistorySyncOutcome::Failed(
      "原请求回执缺少 responseMessageId，无法按 ID 核实回复，请前往原会话查看".to_string(),
    );
  };
  let client = match build_protocol_http_client(proxy_url, 35) {
    Ok(c) => c,
    Err(e) => return HarkHistorySyncOutcome::Failed(e),
  };
  let manager_id = Uuid::new_v4().hyphenated().to_string();
  let mut messages: HashMap<String, HarkMsgState> = HashMap::new();
  if let Err(outcome) =
    fetch_hark_sync_snapshot(&client, cookie_header, cid, &manager_id, &mut messages).await
  {
    return outcome;
  }
  let (text, media_items) = match lookup_hark_history_reply(&messages, response_message_id) {
    HarkHistoryLookup::Completed { text, media_items } => (text, media_items),
    HarkHistoryLookup::NeedsSettle { signature, .. } => {
      // No terminal flag: prove the content settled (unchanged
      // across a re-poll, still no generating signal), mirroring
      // the live poll's 2s settle, before claiming completion.
      tokio::time::sleep(Duration::from_millis(2_500)).await;
      if let Err(outcome) =
        fetch_hark_sync_snapshot(&client, cookie_header, cid, &manager_id, &mut messages).await
      {
        return outcome;
      }
      match lookup_hark_history_reply(&messages, response_message_id) {
        HarkHistoryLookup::Completed { text, media_items } => (text, media_items),
        HarkHistoryLookup::NeedsSettle {
          text,
          media_items,
          signature: signature2,
        } if signature2 == signature => (text, media_items),
        HarkHistoryLookup::NeedsSettle { .. } => {
          return HarkHistorySyncOutcome::NotReady(
            "回复还在生成中，稍后自动同步".to_string(),
          );
        }
        HarkHistoryLookup::NotReady(reason) => {
          return HarkHistorySyncOutcome::NotReady(reason);
        }
        HarkHistoryLookup::Failed(reason) => {
          return HarkHistorySyncOutcome::Failed(reason);
        }
      }
    }
    HarkHistoryLookup::NotReady(reason) => {
      return HarkHistorySyncOutcome::NotReady(reason);
    }
    HarkHistoryLookup::Failed(reason) => {
      return HarkHistorySyncOutcome::Failed(reason);
    }
  };
  let media = resolve_hark_media_items(&client, proxy_url, cookie_header, &media_items).await;
  if text.trim().is_empty() && media.is_empty() {
    return HarkHistorySyncOutcome::NotReady("回复还在生成中，稍后自动同步".to_string());
  }
  HarkHistorySyncOutcome::Completed(ProtocolReply {
    text,
    media,
    thread_url: Some(format!("https://app.hark.com/chat/{cid}")),
  })
}

pub async fn resolve_approval_and_resume(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  conversation_id: &str,
  dispatch_id: &str,
  request_id: &str,
  decision_value: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Hark 登录 Cookie".to_string());
  }
  let cid = conversation_id.trim();
  if cid.is_empty() {
    return ProtocolOutcome::FallbackWebView("Hark 审批缺少会话 ID，请切回网页端处理".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 35) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut ignored_ids = HashSet::new();
  if !request_id.trim().is_empty() {
    ignored_ids.insert(request_id.trim().to_string());
  }
  let mut messages: HashMap<String, HarkMsgState> = HashMap::new();
  let mut before_ids: HashSet<String> = HashSet::new();
  let mut pre_poll_ok = false;
  let mut pre_texts: HashMap<String, String> = HashMap::new();
  let mut latest_assistant_id: Option<String> = None;
  let manager_id = Uuid::new_v4().hyphenated().to_string();

  if let Ok(pre_resp) = client
    .get(format!("{HARK_API_BASE}/sync/poll"))
    .query(&[
      ("conversationId", cid),
      ("manager", manager_id.as_str()),
      ("v", "2"),
      ("mode", "in_tab"),
      ("dial", "initial"),
      ("first", "1"),
    ])
    .headers(hark_headers(cookie_header))
    .send()
    .await
  {
    if hark_http_is_needs_auth(pre_resp.status().as_u16()) {
      return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
    }
    // 403: pre_poll_ok stays false and the resume aborts as
    // Fallback below; never judged as logout.
    if pre_resp.status().is_success() {
      if let Ok(pre_json) = pre_resp.json::<Value>().await {
        if pre_json.get("frames").and_then(|v| v.as_array()).is_some() {
          pre_poll_ok = true;
        }
        if let Some(frames) = pre_json.get("frames").and_then(|v| v.as_array()) {
          for fr in frames {
            if let Some(raw_str) = fr.as_str() {
              apply_hark_frame_with_ctx(raw_str, cid, &ignored_ids, &mut messages);
            } else if fr.is_object() {
              apply_hark_frame_val_with_ctx(fr, cid, &ignored_ids, &mut messages);
            }
            if let Ok(val) = fr
              .as_str()
              .map(serde_json::from_str::<Value>)
              .transpose()
            {
              let v = val.as_ref().unwrap_or(fr);
              let kind = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
              if kind == "snapshot" {
                let data = v.get("data").unwrap_or(v);
                if let Some(arr) = data.get("messages").and_then(|m| m.as_array()) {
                  for item in arr.iter().rev() {
                    if item.get("role").and_then(|r| r.as_str()) == Some("assistant") {
                      if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                        latest_assistant_id = Some(id.to_string());
                        break;
                      }
                    }
                  }
                }
              } else if kind == "patches" {
                if let Some(arr) = v
                  .get("data")
                  .and_then(|x| x.as_array())
                  .or_else(|| v.get("patches").and_then(|x| x.as_array()))
                {
                  for p in arr {
                    let msg_val = p.get("value").or_else(|| p.get("message"));
                    if let Some(mv) = msg_val {
                      if mv.get("role").and_then(|r| r.as_str()) == Some("assistant") {
                        if let Some(id) = p
                          .get("id")
                          .or_else(|| p.get("messageId"))
                          .or_else(|| mv.get("id"))
                          .and_then(|x| x.as_str())
                        {
                          latest_assistant_id = Some(id.to_string());
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
        for (id, m) in &messages {
          if m.role.eq_ignore_ascii_case("assistant") {
            pre_texts.insert(id.clone(), m.content.clone());
          }
          let low = m.job_status.to_ascii_lowercase();
          let is_active = m.is_streaming
            || m.pending_approval.is_some()
            || matches!(
              low.as_str(),
              "running"
                | "pending"
                | "queued"
                | "generating"
                | "searching"
                | "processing"
                | "waiting_approval"
                | "requires_action"
                | "pending_approval"
                | "awaiting_confirmation"
                | "waiting_confirmation"
                | "approval_required"
                | "needs_approval"
                | "requires_approval"
            );
          let is_latest = latest_assistant_id.as_deref() == Some(id.as_str());
          if !is_active && !is_latest {
            before_ids.insert(id.clone());
          }
        }
      }
    }
  }

  if !pre_poll_ok {
    eprintln!("[hark-poll] resume pre-poll failed; aborting instead of resuming blind");
    return ProtocolOutcome::FallbackWebView(
      "Hark 审批恢复前同步会话失败，为避免误认旧回复已取消本次恢复，请稍后重试或切回「网页端」处理"
        .to_string(),
    );
  }

  let body = serde_json::json!({
    "conversationId": cid,
    "dispatchId": dispatch_id,
    "requestId": request_id,
    "type": "user_input",
    "value": decision_value,
  });
  let resp = match client
    .post(format!("{HARK_API_BASE}/messages/tool-response"))
    .headers(hark_headers(cookie_header))
    .json(&body)
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Hark 提交审批失败: {e}")),
  };
  let status = resp.status().as_u16();
  if hark_http_is_needs_auth(status) {
    return ProtocolOutcome::NeedsAuth("Hark 登录已过期".to_string());
  }
  if status == 403 {
    return ProtocolOutcome::FallbackWebView(hark_blocked_message("审批提交请求"));
  }
  if !resp.status().is_success() && !matches!(status, 404 | 409 | 410) {
    let snip: String = resp.text().await.unwrap_or_default().chars().take(160).collect();
    return ProtocolOutcome::FallbackWebView(if snip.is_empty() {
      format!("Hark 审批提交返回 HTTP {status}")
    } else {
      format!("Hark 审批提交返回 HTTP {status}: {snip}")
    });
  }

  for m in messages.values_mut() {
    let low = m.job_status.to_ascii_lowercase();
    if matches!(
      low.as_str(),
      "waiting_approval"
        | "requires_action"
        | "pending_approval"
        | "awaiting_confirmation"
        | "waiting_confirmation"
        | "approval_required"
        | "needs_approval"
        | "requires_approval"
    ) {
      m.job_status.clear();
      m.error = None;
    }
  }

  poll_hark_reply(
    &client,
    proxy_url,
    cookie_header,
    cid,
    &manager_id,
    &before_ids,
    messages,
    &ignored_ids,
    Some(pre_texts),
    progress_tx,
    None,
    &mut true,
  )
  .await
}

enum HarkPollDecision {
  NeedsApproval(String, DirectApprovalRequest),
  Error(String),
  Complete(String, Vec<Value>),
}

/// Cross-poll state for completion detection: activity/streaming transitions,
/// content-settle timing, and one-shot logging flags.
#[derive(Debug, Default)]
struct HarkPollTracker {
  expected_response_id: Option<String>,
  activity_seen: bool,
  streaming_ids: HashSet<String>,
  streaming_finished_ids: HashSet<String>,
  last_sig: Option<u64>,
  last_change_at: Option<Instant>,
  logged_unknown_statuses: HashSet<String>,
  logged_no_echo: bool,
  last_reason: String,
}

impl HarkPollTracker {
  fn new(expected_response_id: Option<&str>) -> Self {
    Self {
      expected_response_id: expected_response_id
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string),
      ..Self::default()
    }
  }

  fn log_reason(&mut self, reason: &str) {
    if self.last_reason != reason {
      eprintln!("[hark-poll] evaluate: {reason}");
      self.last_reason = reason.to_string();
    }
  }
}

#[cfg(test)]
fn evaluate_hark_poll_state(
  messages: &HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  last_emitted: &mut String,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  idle_deadline: &mut Instant,
  hard_deadline: Instant,
) -> Option<HarkPollDecision> {
  let mut tracker = HarkPollTracker::default();
  evaluate_hark_poll_state_inner(
    messages,
    before_ids,
    last_emitted,
    progress_tx,
    idle_deadline,
    hard_deadline,
    None,
    &mut tracker,
    Instant::now(),
  )
}

/// Completion requires a terminal state (jobStatus completed, or an
/// isStreaming true->false transition on the latest payload message) or a
/// content settle (signature unchanged for 2s after activity was seen, with
/// no known-active/streaming message). Unknown/empty jobStatus counts as
/// active, never as done. The reply text is the latest payload message.
#[allow(clippy::too_many_arguments)]
fn evaluate_hark_poll_state_inner(
  messages: &HashMap<String, HarkMsgState>,
  before_ids: &HashSet<String>,
  last_emitted: &mut String,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  idle_deadline: &mut Instant,
  hard_deadline: Instant,
  resume_guard: Option<(&HashMap<String, String>, &mut bool, bool)>,
  tracker: &mut HarkPollTracker,
  now: Instant,
) -> Option<HarkPollDecision> {
  let raw_candidates: Vec<&HarkMsgState> = messages
    .values()
    .filter(|m| m.role.eq_ignore_ascii_case("assistant") && !before_ids.contains(&m.id))
    .collect();

  if raw_candidates.is_empty() {
    tracker.log_reason("waiting: no new assistant message yet");
    return None;
  }

  // Attribution: if the server echoes our responseMessageId (as the message
  // id or a response/parent field), only those messages are this turn's
  // reply. Approval-bearing messages stay visible either way so an approval
  // prompt is never filtered out. No echo -> fall back to before_ids.
  let candidates: Vec<&HarkMsgState> = if let Some(expected) = tracker.expected_response_id.clone() {
    let any_match = raw_candidates.iter().any(|m| {
      m.id == expected || m.echoed_response_id.as_deref() == Some(expected.as_str())
    });
    if any_match {
      raw_candidates
        .into_iter()
        .filter(|m| {
          m.id == expected
            || m.echoed_response_id.as_deref() == Some(expected.as_str())
            || m.pending_approval.is_some()
            || is_hark_approval_status(&m.job_status.to_ascii_lowercase())
        })
        .collect()
    } else {
      if !tracker.logged_no_echo {
        eprintln!(
          "[hark-poll] responseMessageId not echoed in messages; falling back to before_ids attribution"
        );
        tracker.logged_no_echo = true;
      }
      raw_candidates
    }
  } else {
    raw_candidates
  };

  let new_assistant: Vec<&HarkMsgState> = if let Some((pre_texts, _, _)) = resume_guard.as_ref() {
    let brand_new: Vec<&HarkMsgState> = candidates
      .iter()
      .copied()
      .filter(|m| !pre_texts.contains_key(&m.id))
      .collect();
    if !brand_new.is_empty() {
      brand_new
    } else {
      candidates
    }
  } else {
    candidates
  };

  let mut ordered = new_assistant;
  ordered.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
  let latest = *ordered.last().expect("candidates non-empty");
  let latest_payload = ordered
    .iter()
    .rev()
    .find(|m| !m.content.trim().is_empty() || !m.artifacts.is_empty() || !m.attachments.is_empty())
    .copied();

  let known_active = ordered.iter().any(|m| {
    m.is_streaming || is_hark_known_active_status(&m.job_status.to_ascii_lowercase())
  });
  let terminal_success_any = ordered.iter().any(|m| {
    !m.is_streaming && is_hark_terminal_success_status(&m.job_status.to_ascii_lowercase())
  });

  for m in &ordered {
    let low = m.job_status.to_ascii_lowercase();
    if !m.is_streaming && is_hark_unknown_status(&low) && tracker.logged_unknown_statuses.insert(low.clone()) {
      eprintln!(
        "[hark-poll] unknown jobStatus {low:?} on message {}; treating as active",
        m.id
      );
    }
    if m.is_streaming {
      tracker.streaming_ids.insert(m.id.clone());
    } else if tracker.streaming_ids.contains(&m.id) {
      tracker.streaming_finished_ids.insert(m.id.clone());
    }
  }

  // Resume guard: only genuine change (brand-new message, changed content,
  // or a known-active status) counts; an unknown status on the pre-existing
  // latest message must not mark the resumed turn as changed.
  let defer_old_status = if let Some((pre_texts, saw_change, allow_unchanged)) = resume_guard {
    let content_changed = ordered
      .iter()
      .any(|m| pre_texts.get(&m.id).is_none_or(|old| old != &m.content));
    if known_active || content_changed {
      *saw_change = true;
    }
    if *saw_change {
      tracker.activity_seen = true;
    }
    (!*saw_change && !allow_unchanged, Some(pre_texts))
  } else {
    tracker.activity_seen = true;
    (false, None)
  };

  // Content-settle signature over the candidate set.
  let sig = {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    for m in &ordered {
      m.id.hash(&mut h);
      m.content.hash(&mut h);
      m.job_status.to_ascii_lowercase().hash(&mut h);
      m.is_streaming.hash(&mut h);
      normalize_hark_error(m.error.as_deref()).hash(&mut h);
      m.artifacts.len().hash(&mut h);
      m.attachments.len().hash(&mut h);
      m.pending_approval.is_some().hash(&mut h);
    }
    h.finish()
  };
  if tracker.last_sig != Some(sig) {
    tracker.last_sig = Some(sig);
    tracker.last_change_at = Some(now);
  }
  let settled = tracker.activity_seen
    && !known_active
    && tracker
      .last_change_at
      .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(2));

  // Structured approval prompts surface immediately, wherever they sit.
  for m in &ordered {
    if let Some(ref req) = m.pending_approval {
      tracker.log_reason("decision: needs approval (structured request)");
      let partial = latest_payload.map(|b| b.content.clone()).unwrap_or_default();
      return Some(HarkPollDecision::NeedsApproval(partial, req.clone()));
    }
  }

  if defer_old_status.0 && !known_active {
    tracker.log_reason("waiting: resumed turn unchanged so far (deferring old state)");
    return None;
  }

  if let Some(best) = latest_payload {
    if !best.content.trim().is_empty() && best.content != *last_emitted {
      *last_emitted = best.content.clone();
      if let Some(ref tx) = progress_tx {
        let _ = tx.send(best.content.clone());
      }
      *idle_deadline = (now + Duration::from_secs(75)).min(hard_deadline);
    } else if known_active {
      *idle_deadline = (now + Duration::from_secs(60)).min(hard_deadline);
    }
  } else if known_active {
    *idle_deadline = (now + Duration::from_secs(60)).min(hard_deadline);
  }

  // Errors: empty error strings are ignored (normalized above). Only the
  // latest message's terminal error ends the turn immediately; sub-message
  // errors are observed through the settle window.
  let latest_low = latest.job_status.to_ascii_lowercase();
  let latest_error = normalize_hark_error(latest.error.as_deref());
  let latest_is_old_resume = defer_old_status
    .1
    .is_some_and(|pt| pt.contains_key(&latest.id));
  if is_hark_approval_status(&latest_low) && !(defer_old_status.0 && latest_is_old_resume) {
    tracker.log_reason("decision: error (latest message requires approval)");
    return Some(HarkPollDecision::Error(
      latest_error.unwrap_or_else(|| "Hark 当前操作需要授权或交互确认，请切回「网页端」处理".to_string()),
    ));
  }
  if is_hark_terminal_error_status(&latest_low) && !latest.is_streaming {
    tracker.log_reason("decision: error (latest message terminal error status)");
    return Some(HarkPollDecision::Error(
      latest_error.unwrap_or_else(|| format!("Hark 任务状态异常: {}", latest.job_status)),
    ));
  }
  if settled {
    if let Some(m) = ordered
      .iter()
      .find(|m| is_hark_approval_status(&m.job_status.to_ascii_lowercase()))
    {
      tracker.log_reason("decision: error (sub-message requires approval, settled)");
      return Some(HarkPollDecision::Error(
        normalize_hark_error(m.error.as_deref())
          .unwrap_or_else(|| "Hark 当前操作需要授权或交互确认，请切回「网页端」处理".to_string()),
      ));
    }
    if latest_payload.is_none() {
      if let Some(m) = ordered.iter().find(|m| {
        is_hark_terminal_error_status(&m.job_status.to_ascii_lowercase())
          || normalize_hark_error(m.error.as_deref()).is_some()
      }) {
        tracker.log_reason("decision: error (sub-message error, settled, no payload)");
        return Some(HarkPollDecision::Error(
          normalize_hark_error(m.error.as_deref())
            .unwrap_or_else(|| format!("Hark 任务状态异常: {}", m.job_status)),
        ));
      }
    }
  }

  if let Some(best) = latest_payload {
    let latest_terminal = !best.is_streaming
      && (is_hark_terminal_success_status(&best.job_status.to_ascii_lowercase())
        || tracker.streaming_finished_ids.contains(&best.id));
    if !known_active && (latest_terminal || settled) {
      tracker.log_reason(if latest_terminal {
        "decision: complete (terminal state)"
      } else {
        "decision: complete (content settled 2s)"
      });
      let mut all_media_items = Vec::new();
      for m in &ordered {
        all_media_items.extend(m.artifacts.iter().cloned());
        all_media_items.extend(m.attachments.iter().cloned());
      }
      return Some(HarkPollDecision::Complete(best.content.clone(), all_media_items));
    }
    tracker.log_reason(if known_active {
      "waiting: known-active/streaming message present"
    } else {
      "waiting: no terminal state yet, content not settled"
    });
  } else if terminal_success_any && settled {
    tracker.log_reason("decision: error (terminal state but empty reply)");
    return Some(HarkPollDecision::Error(
      "Hark 任务已结束但未返回任何内容，请重试或切回「网页端」查看".to_string(),
    ));
  } else {
    tracker.log_reason("waiting: no payload yet");
  }

  None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarkPkceStart {
  pub verifier: String,
  pub nonce: String,
}

#[derive(Debug, Clone)]
pub struct HarkSocialOAuthStart {
  pub browser_url: String,
  pub region: Option<String>,
  pub pkce: HarkPkceStart,
}

pub fn generate_hark_pkce() -> HarkPkceStart {
  use base64::Engine as _;
  use rand::RngCore as _;
  use sha2::Digest as _;

  let mut bytes = [0u8; 32];
  rand::thread_rng().fill_bytes(&mut bytes);
  let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
  let digest = sha2::Sha256::digest(verifier.as_bytes());
  let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
  HarkPkceStart {
    verifier,
    nonce: format!("pkce.{challenge}"),
  }
}

pub fn build_hark_callback_url(nonce: &str, loopback_port: Option<u16>) -> Result<String, String> {
  let mut cb = url::Url::parse("hark-desktop://sign-in")
    .map_err(|e| format!("构造 Hark 回调地址失败: {e}"))?;
  {
    let mut qp = cb.query_pairs_mut();
    qp.append_pair("nonce", nonce);
    if let Some(port) = loopback_port {
      qp.append_pair("loopback_port", &port.to_string());
    }
  }
  Ok(cb.to_string())
}

pub fn build_hark_expo_proxy_url(auth_url: &str, region: Option<&str>) -> Result<String, String> {
  let mut proxy = url::Url::parse("https://app.hark.com/api/auth/expo-authorization-proxy")
    .map_err(|e| format!("构造 Hark 授权代理地址失败: {e}"))?;
  {
    let mut qp = proxy.query_pairs_mut();
    qp.append_pair("authorizationURL", auth_url);
    if let Some(r) = region.map(str::trim).filter(|s| !s.is_empty()) {
      qp.append_pair("hark_region", r);
    }
  }
  Ok(proxy.to_string())
}

#[cfg(mobile)]
pub fn parse_hark_callback_url(callback_url: &str) -> Option<crate::platform::HarkOAuthCallbackPayload> {
  let parsed = url::Url::parse(callback_url.trim()).ok()?;
  if !parsed.scheme().eq_ignore_ascii_case("hark-desktop") {
    return None;
  }
  let mut payload = crate::platform::HarkOAuthCallbackPayload::default();
  for (k, v) in parsed.query_pairs() {
    let val = v.trim();
    if val.is_empty() {
      continue;
    }
    match k.as_ref() {
      "nonce" => payload.nonce = Some(val.to_string()),
      "code" => payload.code = Some(val.to_string()),
      "region" | "hark_region" => payload.region = Some(val.to_string()),
      "cookie" => payload.cookie = Some(val.to_string()),
      "error" | "error_description" if payload.error.is_none() => {
        payload.error = Some(val.to_string())
      }
      _ => {}
    }
  }
  if payload.code.is_none() && payload.cookie.is_none() && payload.error.is_none() {
    return None;
  }
  Some(payload)
}

pub async fn start_hark_desktop_oauth(
  proxy_url: Option<&url::Url>,
  provider: &str,
  loopback_port: Option<u16>,
) -> Result<HarkSocialOAuthStart, String> {
  let pkce = generate_hark_pkce();
  let cb = build_hark_callback_url(&pkce.nonce, loopback_port)?;
  let client = build_protocol_http_client(proxy_url, 20)?;
  let provider_clean = match provider.trim().to_ascii_lowercase().as_str() {
    "apple" => "apple",
    _ => "google",
  };
  let body = serde_json::json!({
    "provider": provider_clean,
    "callbackURL": cb,
    "errorCallbackURL": cb,
    "disableRedirect": true,
  });

  let resp = client
    .post(format!("{HARK_API_BASE}/auth/sign-in/social"))
    .header(reqwest::header::ORIGIN, "https://app.hark.com")
    .header(reqwest::header::REFERER, "https://app.hark.com/login")
    .json(&body)
    .send()
    .await
    .map_err(|e| format!("请求 Hark OAuth 启动接口失败: {e}"))?;

  let header_region = resp
    .headers()
    .get("x-hark-region")
    .and_then(|v| v.to_str().ok())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let retry_after_secs = resp
    .headers()
    .get(reqwest::header::RETRY_AFTER)
    .and_then(|v| v.to_str().ok())
    .and_then(|s| s.trim().parse::<u64>().ok());
  let status = resp.status();
  let text = resp
    .text()
    .await
    .map_err(|e| format!("读取 Hark OAuth 启动响应失败: {e}"))?;
  if !status.is_success() {
    if status.as_u16() == 429 {
      let wait_hint = match retry_after_secs {
        Some(s) if s >= 60 => format!("，约需等待 {} 分钟，或更换该账号代理节点后重试", (s + 59) / 60),
        Some(s) => format!("，约需等待 {s} 秒，或更换该账号代理节点后重试"),
        None => "，请稍后或更换该账号代理节点后重试".to_string(),
      };
      return Err(format!("Hark 接口触发临时限流（HTTP 429{wait_hint}）"));
    }
    let msg = serde_json::from_str::<Value>(&text)
      .ok()
      .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(ToString::to_string))
      .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    return Err(format!("Hark OAuth 启动失败: {msg}"));
  }

  let parsed: Value =
    serde_json::from_str(&text).map_err(|_| "Hark OAuth 启动响应格式异常".to_string())?;
  let auth_url = parsed
    .get("url")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "Hark OAuth 响应缺少授权地址".to_string())?;
  let region = header_region.or_else(|| Some("us".to_string()));
  let browser_url = build_hark_expo_proxy_url(auth_url, region.as_deref())?;
  Ok(HarkSocialOAuthStart {
    browser_url,
    region,
    pkce,
  })
}

fn push_set_cookie_string(raw_line: &str, out: &mut Vec<Value>, now_secs: i64) {
  let trimmed = raw_line.trim();
  if trimmed.is_empty() {
    return;
  }
  let mut parts = trimmed.split(';');
  let Some(kv) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
    return;
  };
  let Some((name, value)) = kv.split_once('=') else {
    return;
  };
  let name = name.trim();
  if name.is_empty() {
    return;
  }

  let mut domain = "app.hark.com".to_string();
  let mut path = "/".to_string();
  let mut secure = name.starts_with("__Secure-") || name.starts_with("__Host-");
  let mut http_only = false;
  let mut same_site: Option<String> = None;
  let mut expiration_date: Option<i64> = None;

  for attr in parts {
    let attr = attr.trim();
    if attr.is_empty() {
      continue;
    }
    if attr.eq_ignore_ascii_case("secure") {
      secure = true;
      continue;
    }
    if attr.eq_ignore_ascii_case("httponly") {
      http_only = true;
      continue;
    }
    let Some((k, v)) = attr.split_once('=') else {
      continue;
    };
    let k = k.trim();
    let v = v.trim();
    if k.eq_ignore_ascii_case("domain") && !v.is_empty() {
      let clean = v.trim_start_matches('.');
      if !clean.is_empty() {
        domain = if name.starts_with("__Host-") {
          clean.to_string()
        } else {
          format!(".{clean}")
        };
      }
    } else if k.eq_ignore_ascii_case("path") && !v.is_empty() {
      path = v.to_string();
    } else if k.eq_ignore_ascii_case("samesite") && !v.is_empty() {
      same_site = Some(v.to_ascii_lowercase());
    } else if k.eq_ignore_ascii_case("max-age") {
      if let Ok(secs) = v.parse::<i64>() {
        if secs <= 0 {
          return;
        }
        expiration_date = Some(now_secs + secs);
      }
    }
  }

  let mut obj = serde_json::json!({
    "name": name,
    "value": value.trim(),
    "domain": domain,
    "path": path,
    "secure": secure,
    "httpOnly": http_only,
  });
  if let Some(ss) = same_site {
    obj["sameSite"] = Value::String(ss);
  }
  if let Some(exp) = expiration_date {
    obj["expirationDate"] = Value::Number(exp.into());
  }
  out.push(obj);
}

pub fn serialize_hark_redeemed_cookies(
  set_cookies: &[String],
  body_json: Option<&Value>,
  now_secs: i64,
) -> Result<String, String> {
  let mut items = Vec::new();
  for line in set_cookies {
    push_set_cookie_string(line, &mut items, now_secs);
  }
  if let Some(body) = body_json {
    if let Some(arr) = body.get("cookies").and_then(|v| v.as_array()) {
      for entry in arr {
        if let Some(s) = entry.as_str() {
          push_set_cookie_string(s, &mut items, now_secs);
        } else if entry.is_object() {
          items.push(entry.clone());
        }
      }
    } else if let Some(raw) = body
      .get("cookies")
      .or_else(|| body.get("cookie"))
      .and_then(|v| v.as_str())
    {
      for line in raw.lines() {
        push_set_cookie_string(line, &mut items, now_secs);
      }
    }
  }
  if items.is_empty() {
    return Err("Hark 授权兑换响应中未包含有效 Cookie".to_string());
  }
  serde_json::to_string(&items).map_err(|e| format!("序列化 Hark Cookie 失败: {e}"))
}

pub async fn redeem_hark_desktop_code(
  proxy_url: Option<&url::Url>,
  code: &str,
  verifier: &str,
  region: Option<&str>,
) -> Result<String, String> {
  let client = build_protocol_http_client(proxy_url, 20)?;
  let mut redeem_url = url::Url::parse(&format!("{HARK_API_BASE}/auth/desktop-sign-in/redeem"))
    .map_err(|e| format!("构造 Hark 兑换地址失败: {e}"))?;
  let clean_region = region.map(str::trim).filter(|s| !s.is_empty());
  if let Some(r) = clean_region {
    redeem_url.query_pairs_mut().append_pair("hark_region", r);
  }
  let mut req = client
    .post(redeem_url)
    .header(reqwest::header::ORIGIN, "https://app.hark.com")
    .header(reqwest::header::REFERER, "https://app.hark.com/login")
    .json(&serde_json::json!({
      "code": code,
      "verifier": verifier,
      "setCookies": true,
    }));
  if let Some(r) = clean_region {
    req = req.header("X-Hark-Region", r);
  }
  let resp = req
    .send()
    .await
    .map_err(|e| format!("请求 Hark 授权兑换接口失败: {e}"))?;

  let status = resp.status();
  let set_cookies: Vec<String> = resp
    .headers()
    .get_all(reqwest::header::SET_COOKIE)
    .iter()
    .filter_map(|v| v.to_str().ok().map(ToString::to_string))
    .collect();
  let text = resp
    .text()
    .await
    .map_err(|e| format!("读取 Hark 兑换响应失败: {e}"))?;
  let body_json = serde_json::from_str::<Value>(&text).ok();
  if !status.is_success() {
    let msg = body_json
      .as_ref()
      .and_then(|v| v.get("message").or_else(|| v.get("code")).and_then(|m| m.as_str()))
      .map(ToString::to_string)
      .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    return Err(format!("Hark 授权兑换被拒绝: {msg}"));
  }

  let now_secs = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  serialize_hark_redeemed_cookies(&set_cookies, body_json.as_ref(), now_secs)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn hark_retry_reuses_persisted_idempotency_key() {
    // Same logical request (incl. conversation-switch resend):
    // reuse the receipt-persisted key so the server can dedupe.
    assert_eq!(
      hark_idempotency_key_for_attempt(Some("key-1"), false),
      "key-1"
    );
    // Proven never submitted: a fresh key is allowed.
    let fresh = hark_idempotency_key_for_attempt(Some("key-1"), true);
    assert_ne!(fresh, "key-1");
    assert!(!fresh.is_empty());
    // No persisted key yet (first attempt): mint one.
    assert!(!hark_idempotency_key_for_attempt(None, false).is_empty());
    assert!(!hark_idempotency_key_for_attempt(Some("  "), false).is_empty());
  }

    #[test]
  fn auth_hark_specs_dedupe_newest_wins() {
    let spec = |domain: &str, value: &str| crate::platform::ImportedCookieSpec {
      name: "better-auth.session_token".to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    };
    let out = normalize_hark_cookie_specs(vec![
      spec("app.hark.com", "live"),
      spec("assets.hark.com", "stale"),
      spec(".facebook.com", "foreign"),
    ]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].value, "live");
    let out = normalize_hark_cookie_specs(vec![
      spec("app.hark.com", "old"),
      spec("app.hark.com", "new"),
    ]);
    assert_eq!(out[0].value, "new");
    // Mobile export order: stale root-scope copy first, live
    // app-scope later — winner value AND position move to the end.
    let other = crate::platform::ImportedCookieSpec {
      name: "theme".to_string(),
      value: "dark".to_string(),
      domain: "app.hark.com".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: false,
      same_site: None,
      max_age_secs: None,
    };
    let out = normalize_hark_cookie_specs(vec![
      spec(".hark.com", "stale"),
      other,
      spec("app.hark.com", "live"),
    ]);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].name, "theme");
    assert_eq!(out[1].value, "live");
  }

  #[test]
  fn auth_hark_billing_and_403_never_judge_logout() {
    assert!(!hark_billing_is_auth_failure(403, true));
    assert!(!hark_billing_is_auth_failure(401, true));
    assert_eq!(classify_hark_session_http(403, ""), HarkAuthClass::Blocked);
    assert_eq!(classify_hark_session_http(200, ""), HarkAuthClass::Blocked);
    assert_eq!(classify_hark_session_http(200, "null"), HarkAuthClass::NeedsAuth);
    assert_eq!(classify_hark_session_http(401, ""), HarkAuthClass::NeedsAuth);
    // Every send/poll/upload/approval path gates on this helper.
    assert!(hark_http_is_needs_auth(401));
    assert!(!hark_http_is_needs_auth(403));
    assert!(!hark_http_is_needs_auth(429));
    assert_eq!(
      classify_hark_session_http(200, "{\"user\":{\"id\":\"1\"}}"),
      HarkAuthClass::Ok
    );
  }


  #[test]
  fn hark_group_outcome_carries_completeness_only_on_ok() {
    let reply = || ProtocolReply {
      text: "partial".to_string(),
      media: Vec::new(),
      thread_url: None,
    };
    match hark_group_outcome(ProtocolOutcome::Ok(reply()), false) {
      ProtocolOutcome::Ok(group) => {
        assert!(!group.complete);
        assert_eq!(group.reply.text, "partial");
      }
      _ => panic!("expected Ok"),
    }
    match hark_group_outcome(ProtocolOutcome::Ok(reply()), true) {
      ProtocolOutcome::Ok(group) => assert!(group.complete),
      _ => panic!("expected Ok"),
    }
    // Non-Ok outcomes pass through untouched; the flag is dropped.
    assert!(matches!(
      hark_group_outcome(ProtocolOutcome::FallbackWebView("x".to_string()), false),
      ProtocolOutcome::FallbackWebView(_)
    ));
    assert!(matches!(
      hark_group_outcome(ProtocolOutcome::NeedsAuth("x".to_string()), false),
      ProtocolOutcome::NeedsAuth(_)
    ));
  }

  #[test]
  fn apply_hark_snapshot_and_patch_extracts_text_and_artifacts() {
    let mut map = HashMap::new();
    let snap = serde_json::json!({
      "type": "snapshot",
      "messages": [{
        "id": "m1",
        "role": "assistant",
        "content": "生成中",
        "isStreaming": true,
        "jobStatus": "running"
      }]
    })
    .to_string();
    apply_hark_frame(&snap, &mut map);
    assert_eq!(map.get("m1").unwrap().content, "生成中");

    let patch = serde_json::json!({
      "type": "patches",
      "patches": [{
        "op": "message_update",
        "id": "m1",
        "content": "已完成图片生成",
        "isStreaming": false,
        "jobStatus": "completed",
        "artifacts": [{
          "name": "output.png",
          "path": "/tmp/output.png",
          "downloadUrl": "/api/files/download/output.png",
          "mimeType": "image/png"
        }]
      }]
    })
    .to_string();
    apply_hark_frame(&patch, &mut map);
    let m = map.get("m1").unwrap();
    assert!(!m.is_streaming);
    assert_eq!(m.content, "已完成图片生成");
    assert_eq!(m.artifacts.len(), 1);
    assert_eq!(
      parse_hark_cid_from_thread_url("https://app.hark.com/chat/abc-123"),
      Some("abc-123".to_string())
    );
    assert_eq!(
      parse_hark_cid_from_thread_url("https://app.hark.com/?cid=xyz-789"),
      Some("xyz-789".to_string())
    );
    assert_eq!(parse_hark_cid_from_thread_url("https://app.hark.com/"), None);

    let mut split_msgs = HashMap::new();
    split_msgs.insert(
      "job-msg".to_string(),
      HarkMsgState {
        id: "job-msg".to_string(),
        role: "assistant".to_string(),
        content: String::new(),
        is_streaming: false,
        job_status: "completed".to_string(),
        error: None,
        artifacts: Vec::new(),
        attachments: Vec::new(),
        pending_approval: None,
        seq: 1,
        echoed_response_id: None,
      },
    );
    split_msgs.insert(
      "text-msg".to_string(),
      HarkMsgState {
        id: "text-msg".to_string(),
        role: "assistant".to_string(),
        content: "OK".to_string(),
        is_streaming: false,
        job_status: String::new(),
        error: None,
        artifacts: Vec::new(),
        attachments: Vec::new(),
        pending_approval: None,
        seq: 2,
        echoed_response_id: None,
      },
    );
    // Split job/text messages: the text message has unknown (empty)
    // jobStatus, so completion waits for the 2s content settle instead of
    // finishing on first sight.
    let mut emitted = String::new();
    let t0 = Instant::now();
    let hard = t0 + Duration::from_secs(60);
    let mut idle = hard;
    let mut tracker = HarkPollTracker::default();
    let first = evaluate_hark_poll_state_inner(
      &split_msgs,
      &std::collections::HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
      None,
      &mut tracker,
      t0,
    );
    assert!(first.is_none(), "unknown jobStatus must not complete immediately");
    let res = evaluate_hark_poll_state_inner(
      &split_msgs,
      &std::collections::HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
      None,
      &mut tracker,
      t0 + Duration::from_secs(2),
    );
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "OK"));
  }

  #[test]
  fn hark_approval_frame_triggers_error_state() {
    let mut msgs = HashMap::new();
    let patch = r#"{
      "type": "patches",
      "patches": [
        { "op": "entry_add", "entry": "tool_approval", "id": "ap1" }
      ]
    }"#;
    apply_hark_frame(patch, &mut msgs);
    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let res = evaluate_hark_poll_state(
      &msgs,
      &std::collections::HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
    );
    assert!(matches!(res, Some(HarkPollDecision::Error(ref msg)) if msg.contains("网页端")));
  }

  #[cfg(any(desktop, test))]
  #[test]
  fn hark_desktop_oauth_pkce_and_cookie_serialization() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let pkce = generate_hark_pkce();
    assert!(pkce.nonce.starts_with("pkce."));
    let expected_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD
      .encode(sha2::Sha256::digest(pkce.verifier.as_bytes()));
    assert_eq!(pkce.nonce, format!("pkce.{expected_hash}"));

    let cb = build_hark_callback_url(&pkce.nonce, Some(54321)).unwrap();
    let cb_parsed = url::Url::parse(&cb).unwrap();
    assert_eq!(cb_parsed.scheme(), "hark-desktop");
    assert_eq!(cb_parsed.host_str(), Some("sign-in"));
    let pairs: HashMap<_, _> = cb_parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs.get("nonce"), Some(&pkce.nonce));
    assert_eq!(pairs.get("loopback_port").map(String::as_str), Some("54321"));

    let proxy = build_hark_expo_proxy_url("https://accounts.google.com/o/oauth2/v2/auth?a=1", Some("us")).unwrap();
    assert!(proxy.starts_with("https://app.hark.com/api/auth/expo-authorization-proxy?"));
    assert!(proxy.contains("hark_region=us"));

    let cookies_json = serialize_hark_redeemed_cookies(
      &[
        "__Secure-better-auth.session_token=tok123.sig; Max-Age=2592000; Domain=hark.com; Path=/; HttpOnly; Secure; SameSite=Lax".to_string(),
      ],
      None,
      1_700_000_000,
    )
    .unwrap();
    let parsed_vals: Vec<Value> = serde_json::from_str(&cookies_json).unwrap();
    assert_eq!(parsed_vals.len(), 1);
    assert_eq!(parsed_vals[0]["name"], "__Secure-better-auth.session_token");
    assert_eq!(parsed_vals[0]["value"], "tok123.sig");
    assert_eq!(parsed_vals[0]["domain"], ".hark.com");
    assert_eq!(parsed_vals[0]["httpOnly"], true);
    assert_eq!(parsed_vals[0]["secure"], true);
  }

  #[test]
  fn parse_hark_billing_summary_extracts_daily_and_monthly_meters() {
    let payload = serde_json::json!({
      "plan": { "name": "Hark Pro" },
      "meters": {
        "harkTokens": {
          "dailyLimit": 1000,
          "dailyUsed": 250,
          "dailyResetsAt": "2099-01-01T12:00:00Z",
          "poolLimit": 10000,
          "poolUsed": 800,
          "poolResetsAt": "2099-02-01T00:00:00Z"
        }
      }
    });
    let (qt, rem, detail) = parse_hark_billing_summary(&payload).expect("should parse meters");
    assert_eq!(qt.as_deref(), Some("已使用 25%"));
    assert_eq!(rem, Some(75));
    assert_eq!(detail.plan_label, "Pro · 每日");
    assert_eq!(detail.plan_used_percent, Some(25));
    assert_eq!(detail.extra_label.as_deref(), Some("每月上限"));
    assert_eq!(detail.extra_value.as_deref(), Some("已使用 8%"));
    assert_eq!(detail.extra_used_percent, Some(8));
  }

  #[test]
  fn hark_snapshot_and_patch_extracts_attachments_with_s3_key() {
    let mut map = HashMap::new();
    let snap = serde_json::json!({
      "type": "snapshot",
      "data": {
        "messages": [{
          "id": "a1",
          "role": "assistant",
          "content": "",
          "isStreaming": true,
          "jobStatus": "running"
        }]
      }
    })
    .to_string();
    apply_hark_frame(&snap, &mut map);

    let patch = serde_json::json!({
      "type": "patches",
      "data": [{
        "op": "message_update",
        "id": "a1",
        "fields": {
          "content": "画好了：热带雨林",
          "isStreaming": false,
          "jobStatus": "completed",
          "attachments": [{
            "s3Key": "gen/rainforest_01.png",
            "name": "rainforest.png",
            "mediaType": "image/png"
          }]
        }
      }]
    })
    .to_string();
    apply_hark_frame(&patch, &mut map);
    let m = map.get("a1").unwrap();
    assert_eq!(m.attachments.len(), 1);
    assert_eq!(m.attachments[0]["s3Key"], "gen/rainforest_01.png");

    let mut emitted = String::new();
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let res = evaluate_hark_poll_state(
      &map,
      &HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
    );
    match res {
      Some(HarkPollDecision::Complete(txt, items)) => {
        assert_eq!(txt, "画好了：热带雨林");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["s3Key"], "gen/rainforest_01.png");
      }
      _ => panic!("expected Complete with attachment"),
    }

    let mut att_only = HashMap::new();
    let add_att = serde_json::json!({
      "type": "patches",
      "data": [{
        "op": "entry_add",
        "entry": "message",
        "id": "a2",
        "value": {
          "id": "a2",
          "role": "assistant",
          "content": "",
          "isStreaming": false,
          "jobStatus": "completed",
          "attachments": [{ "s3Key": "gen/only.png", "mediaType": "image/png" }]
        }
      }]
    })
    .to_string();
    apply_hark_frame(&add_att, &mut att_only);
    let mut emitted2 = String::new();
    let res2 = evaluate_hark_poll_state(
      &att_only,
      &HashSet::new(),
      &mut emitted2,
      &None,
      &mut idle,
      hard,
    );
    match res2 {
      Some(HarkPollDecision::Complete(txt, items)) => {
        assert!(txt.is_empty());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["s3Key"], "gen/only.png");
      }
      _ => panic!("expected Complete for attachment-only message"),
    }
  }

  fn hark_test_msg(
    id: &str,
    seq: u64,
    content: &str,
    job_status: &str,
    error: Option<&str>,
  ) -> HarkMsgState {
    HarkMsgState {
      id: id.to_string(),
      role: "assistant".to_string(),
      content: content.to_string(),
      is_streaming: false,
      job_status: job_status.to_string(),
      error: error.map(ToString::to_string),
      artifacts: Vec::new(),
      attachments: Vec::new(),
      pending_approval: None,
      seq,
      echoed_response_id: None,
    }
  }

  fn eval_at(
    msgs: &HashMap<String, HarkMsgState>,
    tracker: &mut HarkPollTracker,
    now: Instant,
  ) -> Option<HarkPollDecision> {
    let mut emitted = String::new();
    let hard = now + Duration::from_secs(600);
    let mut idle = hard;
    evaluate_hark_poll_state_inner(
      msgs,
      &HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
      None,
      tracker,
      now,
    )
  }

  #[test]
  fn hark_poll_sleep_schedule_ramps_to_steady_state() {
    assert_eq!(hark_poll_sleep_ms(Duration::from_millis(0), false), 150);
    assert_eq!(hark_poll_sleep_ms(Duration::from_secs(5), false), 150);
    assert_eq!(hark_poll_sleep_ms(Duration::from_secs(6), false), 300);
    assert_eq!(hark_poll_sleep_ms(Duration::from_secs(15), false), 450);
    assert_eq!(hark_poll_sleep_ms(Duration::from_secs(60), false), 450);
    assert_eq!(hark_poll_sleep_ms(Duration::from_millis(0), true), 150);
    assert_eq!(hark_poll_sleep_ms(Duration::from_secs(6), true), 300);
    assert_eq!(hark_poll_sleep_ms(Duration::from_secs(60), true), 300);
  }

  #[test]
  fn hark_resume_unchanged_tiers() {
    // 终态 + 2 轮未变化 + 至少 3s 即可放行，不必等满 15s；
    // 3s 内不放行——审批前消息可能自带 completed 状态，
    // 恢复生成尚未启动时不能误判收尾。
    assert!(hark_resume_allow_unchanged(Duration::from_secs(3), 2, true, true));
    assert!(!hark_resume_allow_unchanged(Duration::from_secs(3), 1, true, true));
    assert!(!hark_resume_allow_unchanged(Duration::from_secs(1), 9, true, true));
    // 有部分内容：至少 6s 且 8 轮未变化。
    assert!(hark_resume_allow_unchanged(Duration::from_secs(6), 8, true, false));
    assert!(!hark_resume_allow_unchanged(Duration::from_secs(6), 7, true, false));
    assert!(!hark_resume_allow_unchanged(Duration::from_secs(5), 20, true, false));
    // 无部分内容、无终态：守原 15s 安全线。
    assert!(!hark_resume_allow_unchanged(Duration::from_secs(14), 40, false, false));
    assert!(hark_resume_allow_unchanged(Duration::from_secs(15), 1, false, false));
  }

  #[test]
  fn hark_main_cid_cache_keyed_by_session_fingerprint() {
    let cookie_a = "__Secure-better-auth.session_token=tok-a.sig; other=1";
    let cookie_a_other_changed = "__Secure-better-auth.session_token=tok-a.sig; other=2";
    let cookie_b = "__Secure-better-auth.session_token=tok-b.sig; other=1";
    assert_eq!(
      hark_cookie_fingerprint(cookie_a),
      hark_cookie_fingerprint(cookie_a_other_changed)
    );
    assert_ne!(
      hark_cookie_fingerprint(cookie_a),
      hark_cookie_fingerprint(cookie_b)
    );
    assert_eq!(cached_hark_main_cid(cookie_a), None);
    store_hark_main_cid(cookie_a, "cid-main-a");
    assert_eq!(cached_hark_main_cid(cookie_a_other_changed).as_deref(), Some("cid-main-a"));
    assert_eq!(cached_hark_main_cid(cookie_b), None);
    invalidate_hark_main_cid(cookie_a);
    assert_eq!(cached_hark_main_cid(cookie_a), None);
  }

  #[test]
  fn hark_resume_guard_defers_until_unchanged_allowed() {
    let mut msgs = HashMap::new();
    msgs.insert(
      "m1".to_string(),
      HarkMsgState {
        id: "m1".to_string(),
        role: "assistant".to_string(),
        content: "审批前的内容".to_string(),
        is_streaming: false,
        job_status: "completed".to_string(),
        error: None,
        artifacts: Vec::new(),
        attachments: Vec::new(),
        pending_approval: None,
        seq: 1,
        echoed_response_id: None,
      },
    );
    let pre_texts: HashMap<String, String> =
      HashMap::from([("m1".to_string(), "审批前的内容".to_string())]);
    let hard = Instant::now() + Duration::from_secs(60);
    let mut idle = hard;
    let mut emitted = String::new();
    let mut saw_change = false;
    let deferred = evaluate_hark_poll_state_inner(
      &msgs,
      &HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
      Some((&pre_texts, &mut saw_change, false)),
      &mut HarkPollTracker::default(),
      Instant::now(),
    );
    assert!(deferred.is_none());
    assert!(!saw_change);
    let allowed = evaluate_hark_poll_state_inner(
      &msgs,
      &HashSet::new(),
      &mut emitted,
      &None,
      &mut idle,
      hard,
      Some((&pre_texts, &mut saw_change, true)),
      &mut HarkPollTracker::default(),
      Instant::now(),
    );
    assert!(matches!(allowed, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "审批前的内容"));
  }

  #[test]
  fn hark_unknown_status_settles_and_latest_wins_over_longest() {
    let mut msgs = HashMap::new();
    msgs.insert(
      "early".to_string(),
      hark_test_msg("early", 1, "a much longer earlier draft that is not the final answer", "", None),
    );
    msgs.insert(
      "late".to_string(),
      hark_test_msg("late", 2, "final", "some_new_status", None),
    );
    let mut tracker = HarkPollTracker::default();
    let t0 = Instant::now();
    assert!(eval_at(&msgs, &mut tracker, t0).is_none());
    assert!(eval_at(&msgs, &mut tracker, t0 + Duration::from_secs(1)).is_none());
    let res = eval_at(&msgs, &mut tracker, t0 + Duration::from_secs(2));
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "final"));
  }

  #[test]
  fn hark_known_active_blocks_settle_until_terminal() {
    let mut msgs = HashMap::new();
    msgs.insert(
      "m".to_string(),
      hark_test_msg("m", 1, "partial answer", "running", None),
    );
    let mut tracker = HarkPollTracker::default();
    let t0 = Instant::now();
    assert!(eval_at(&msgs, &mut tracker, t0).is_none());
    assert!(eval_at(&msgs, &mut tracker, t0 + Duration::from_secs(30)).is_none());
    msgs.get_mut("m").unwrap().job_status = "completed".to_string();
    let res = eval_at(&msgs, &mut tracker, t0 + Duration::from_secs(31));
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "partial answer"));
  }

  #[test]
  fn hark_streaming_transition_completes_with_unknown_status() {
    let mut msgs = HashMap::new();
    let mut m = hark_test_msg("m", 1, "streamed", "", None);
    m.is_streaming = true;
    msgs.insert("m".to_string(), m);
    let mut tracker = HarkPollTracker::default();
    let t0 = Instant::now();
    assert!(eval_at(&msgs, &mut tracker, t0).is_none());
    msgs.get_mut("m").unwrap().is_streaming = false;
    let res = eval_at(&msgs, &mut tracker, t0 + Duration::from_millis(300));
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "streamed"));
  }

  #[test]
  fn hark_empty_error_is_not_an_error_and_submessage_error_settles() {
    // Empty error string on a completed message completes normally.
    let mut msgs = HashMap::new();
    msgs.insert(
      "m".to_string(),
      hark_test_msg("m", 1, "done", "completed", Some("")),
    );
    let mut tracker = HarkPollTracker::default();
    let res = eval_at(&msgs, &mut tracker, Instant::now());
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "done"));

    // A failed sub-message does not kill the turn when a later payload
    // arrives; it is observed through the settle window.
    let mut msgs = HashMap::new();
    msgs.insert(
      "sub".to_string(),
      hark_test_msg("sub", 1, "", "failed", Some("tool blew up")),
    );
    msgs.insert(
      "main".to_string(),
      hark_test_msg("main", 2, "recovered answer", "", None),
    );
    let mut tracker = HarkPollTracker::default();
    let t0 = Instant::now();
    assert!(eval_at(&msgs, &mut tracker, t0).is_none());
    let res = eval_at(&msgs, &mut tracker, t0 + Duration::from_secs(2));
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "recovered answer"));

    // But a terminal error on the latest message ends the turn at once.
    let mut msgs = HashMap::new();
    msgs.insert(
      "main".to_string(),
      hark_test_msg("main", 1, "draft", "", None),
    );
    msgs.insert(
      "late".to_string(),
      hark_test_msg("late", 2, "", "failed", Some("quota exhausted")),
    );
    let mut tracker = HarkPollTracker::default();
    let res = eval_at(&msgs, &mut tracker, Instant::now());
    assert!(matches!(res, Some(HarkPollDecision::Error(ref msg)) if msg.contains("quota")));
  }

  #[test]
  fn hark_response_message_id_filters_candidates_when_echoed() {
    let mut msgs = HashMap::new();
    msgs.insert(
      "stale".to_string(),
      hark_test_msg("stale", 5, "old reply that must not be claimed", "completed", None),
    );
    let mut mine = hark_test_msg("mine", 2, "my reply", "completed", None);
    mine.echoed_response_id = Some("resp-123".to_string());
    msgs.insert("mine".to_string(), mine);
    let mut tracker = HarkPollTracker::new(Some("resp-123"));
    let res = eval_at(&msgs, &mut tracker, Instant::now());
    assert!(matches!(res, Some(HarkPollDecision::Complete(ref txt, _)) if txt == "my reply"));
  }


  #[test]
  fn hark_history_lookup_matches_strictly_by_response_id() {
    // Another turn's completed reply, even the latest, is never
    // claimed without an ID match.
    let mut msgs = HashMap::new();
    msgs.insert(
      "other".to_string(),
      hark_test_msg("other", 9, "someone else's reply", "completed", None),
    );
    assert!(matches!(
      lookup_hark_history_reply(&msgs, "resp-mine"),
      HarkHistoryLookup::NotReady(_)
    ));

    // Match by message id.
    msgs.insert(
      "resp-mine".to_string(),
      hark_test_msg("resp-mine", 2, "my reply", "completed", None),
    );
    match lookup_hark_history_reply(&msgs, "resp-mine") {
      HarkHistoryLookup::Completed { text, .. } => assert_eq!(text, "my reply"),
      _ => panic!("expected Completed by message id"),
    }

    // Match by echoed response/parent id.
    let mut msgs = HashMap::new();
    let mut mine = hark_test_msg("srv-1", 1, "echoed reply", "completed", None);
    mine.echoed_response_id = Some("resp-mine".to_string());
    msgs.insert("srv-1".to_string(), mine);
    match lookup_hark_history_reply(&msgs, "resp-mine") {
      HarkHistoryLookup::Completed { text, .. } => assert_eq!(text, "echoed reply"),
      _ => panic!("expected Completed by echoed id"),
    }
  }

  #[test]
  fn hark_history_lookup_distinguishes_not_ready_from_failed() {
    // Still generating (known-active / streaming) -> NotReady.
    let mut msgs = HashMap::new();
    let mut m = hark_test_msg("resp-1", 1, "partial", "running", None);
    m.is_streaming = true;
    msgs.insert("resp-1".to_string(), m);
    assert!(matches!(
      lookup_hark_history_reply(&msgs, "resp-1"),
      HarkHistoryLookup::NotReady(_)
    ));

    // Payload with unknown status and no streaming is not proof of
    // completion: it needs the settle re-poll, never Completed.
    let mut msgs = HashMap::new();
    msgs.insert(
      "resp-1".to_string(),
      hark_test_msg("resp-1", 1, "maybe done", "", None),
    );
    assert!(matches!(
      lookup_hark_history_reply(&msgs, "resp-1"),
      HarkHistoryLookup::NeedsSettle { .. }
    ));

    // Terminal error on the matched message -> Failed, not NotReady.
    let mut msgs = HashMap::new();
    msgs.insert(
      "resp-1".to_string(),
      hark_test_msg("resp-1", 1, "", "failed", Some("quota exhausted")),
    );
    match lookup_hark_history_reply(&msgs, "resp-1") {
      HarkHistoryLookup::Failed(reason) => assert!(reason.contains("quota")),
      _ => panic!("expected Failed for terminal error"),
    }
  }

  #[test]
  fn hark_partial_still_generating_guard() {
    let mut msgs = HashMap::new();
    let mut m = hark_test_msg(
      "resp-1",
      1,
      "a substantial partial that is still being written by the model",
      "running",
      None,
    );
    m.is_streaming = true;
    msgs.insert("resp-1".to_string(), m);
    assert!(hark_partial_still_generating(
      &msgs,
      &HashSet::new(),
      Some("resp-1")
    ));

    // Completed / unknown-status non-streaming partials keep the
    // legacy timeout return.
    msgs.get_mut("resp-1").unwrap().is_streaming = false;
    msgs.get_mut("resp-1").unwrap().job_status = "completed".to_string();
    assert!(!hark_partial_still_generating(
      &msgs,
      &HashSet::new(),
      Some("resp-1")
    ));
    msgs.get_mut("resp-1").unwrap().job_status = String::new();
    assert!(!hark_partial_still_generating(
      &msgs,
      &HashSet::new(),
      Some("resp-1")
    ));

    // A still-running message from another turn does not block this
    // turn's matched, completed partial.
    let mut other = hark_test_msg("other", 2, "other partial", "running", None);
    other.is_streaming = true;
    msgs.insert("other".to_string(), other);
    msgs.get_mut("resp-1").unwrap().job_status = "completed".to_string();
    assert!(!hark_partial_still_generating(
      &msgs,
      &HashSet::new(),
      Some("resp-1")
    ));
  }

  #[test]
  fn hark_send_body_error_extraction() {
    assert_eq!(
      extract_hark_body_error(&serde_json::json!({"error": "quota exceeded"})),
      Some("quota exceeded".to_string())
    );
    assert_eq!(
      extract_hark_body_error(&serde_json::json!({"success": false, "message": "nope"})),
      Some("nope".to_string())
    );
    assert_eq!(
      extract_hark_body_error(&serde_json::json!({"error": "", "message": "queued"})),
      None
    );
    assert_eq!(extract_hark_body_error(&serde_json::json!({"ok": true})), None);
    assert!(hark_send_rejection_message(200, "quota exceeded").contains("额度"));
    assert!(hark_send_rejection_message(429, "slow down").contains("限流"));
  }

  #[test]
  fn hark_sync_http_transient_vs_terminal_matrix() {
    // Conclusive auth expiry only.
    assert_eq!(classify_hark_sync_http(401), HarkSyncHttpClass::Auth);
    // Transient: block / timeout-ish / rate limit / server error
    // must stay NotReady so the auto-retry chain does not break.
    for status in [403, 408, 425, 429, 500, 502, 503, 504] {
      assert_eq!(
        classify_hark_sync_http(status),
        HarkSyncHttpClass::Transient,
        "HTTP {status}"
      );
    }
    // Terminal: conversation gone / bad receipt or request.
    for status in [400, 404, 410, 422] {
      assert_eq!(
        classify_hark_sync_http(status),
        HarkSyncHttpClass::Terminal,
        "HTTP {status}"
      );
    }
  }

  #[test]
  fn hark_sync_missing_frames_transient_unless_conclusive() {
    // Shape anomaly without an error detail: transient.
    assert!(matches!(
      hark_sync_missing_frames_outcome(&serde_json::json!({})),
      HarkHistorySyncOutcome::NotReady(_)
    ));
    assert!(matches!(
      hark_sync_missing_frames_outcome(
        &serde_json::json!({"error": "upstream temporarily unavailable"})
      ),
      HarkHistorySyncOutcome::NotReady(_)
    ));
    // Conclusive errors carried in the body stay Failed.
    assert!(matches!(
      hark_sync_missing_frames_outcome(
        &serde_json::json!({"error": "conversation not found"})
      ),
      HarkHistorySyncOutcome::Failed(_)
    ));
    assert!(matches!(
      hark_sync_missing_frames_outcome(&serde_json::json!({"error": "unauthorized"})),
      HarkHistorySyncOutcome::Failed(_)
    ));
  }
}
