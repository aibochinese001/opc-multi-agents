use crate::providers::ProviderId;
use crate::session_manager::SessionManager;
use crate::storage::{
  CloudSyncProvider, GroupChatMessage, GroupChatRecord, NoteRecord, OAuthBinding, WebDavConfig,
};
use crate::sync_bundle::{
  cloud_http_request, normalize_http_sync_url, CloudSyncTestResult, MAX_SYNC_BODY_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tauri::AppHandle;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header, HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

pub(crate) const EVENT_SCOPE_DEFAULT: &str = "diehao-self-hosted-v1";
const RAW_OFFICIAL_SERVER_URL: &str = match option_env!("DIEHAO_SERVER_URL") {
  Some(v) => v,
  None => "",
};

/// Commerce server: the one place release info (latest_version +
/// installers) is published, and the fixed target of update checks.
pub const COMMERCE_SERVER_URL: &str = "https://ai.opcgrow.org";

pub fn official_server_url() -> Option<String> {
  let clean = RAW_OFFICIAL_SERVER_URL.trim().trim_end_matches('/');
  if clean.starts_with("https://") || clean.starts_with("http://") {
    Some(clean.to_string())
  } else {
    None
  }
}

/// Commerce (trial/paid service) error channel: server error codes that the UI
/// must handle structurally are returned as
/// `COMMERCE_ERROR:<code>:<raw json body>` instead of a plain message.
pub const COMMERCE_ERROR_PREFIX: &str = "COMMERCE_ERROR:";

pub fn commerce_error(code: &str, body: &str) -> String {
  format!("{COMMERCE_ERROR_PREFIX}{code}:{body}")
}

/// Extract a machine-readable error code (`code` / `error` / `errorCode`,
/// possibly nested under `error`) from a server error body.
pub fn error_code_of(body: &str) -> Option<String> {
  let val: Value = serde_json::from_str(body).ok()?;
  for key in ["code", "errorCode", "error"] {
    if let Some(code) = val.get(key).and_then(|v| v.as_str()).map(str::trim) {
      if !code.is_empty() {
        return Some(code.to_string());
      }
    }
  }
  val
    .get("error")
    .and_then(|e| e.get("code"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|c| !c.is_empty())
    .map(ToString::to_string)
}

fn is_commerce_code(code: &str) -> bool {
  matches!(code, "trial_expired" | "account_disabled")
}

/// Login needs a TOTP code: returned as this sentinel error so the UI can
/// prompt for the 6-digit code and resubmit the login with `totpCode`.
/// Generic across instances (personal first_only servers may require it;
/// commercial instances simply never send it).
pub const TOTP_REQUIRED_ERROR: &str = "TOTP_REQUIRED";

/// True when a login response body says a TOTP code is required, in any
/// of the shapes the server may use (`totpRequired: true` at the top
/// level or nested, or a machine code such as `totp_required`).
pub fn body_requires_totp(body: &str) -> bool {
  let Ok(val) = serde_json::from_str::<Value>(body) else {
    return false;
  };
  let mut scopes: Vec<&Value> = vec![&val];
  for key in ["user", "account", "data", "profile", "error"] {
    if let Some(v) = val.get(key).filter(|v| v.is_object()) {
      scopes.push(v);
    }
  }
  for scope in &scopes {
    for key in ["totpRequired", "totp_required", "requiresTotp", "twoFactorRequired"] {
      if scope.get(key).and_then(|v| v.as_bool()) == Some(true) {
        return true;
      }
    }
  }
  matches!(
    error_code_of(body).as_deref(),
    Some("totp_required" | "totpRequired" | "2fa_required" | "two_factor_required")
  )
}

/// TOTP state for the signed-in account. `available` is false when the
/// server instance does not offer TOTP at all (commercial instances):
/// the client must not show any binding entry then. `enabled` is the
/// per-account binding state.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpStatus {
  pub available: bool,
  pub enabled: bool,
}

/// Parse a status body tolerantly: the server may report the feature
/// gate as `available` / `featureEnabled` and the binding as `enabled`
/// or `bound`. A bare `{enabled}` means the endpoint exists (feature
/// on) and `enabled` is the binding state.
pub fn parse_totp_status(body: &str) -> Option<TotpStatus> {
  let val: Value = serde_json::from_str(body).ok()?;
  let mut scopes: Vec<&Value> = vec![&val];
  for key in ["data", "totp", "status"] {
    if let Some(v) = val.get(key).filter(|v| v.is_object()) {
      scopes.push(v);
    }
  }
  let pick = |keys: &[&str]| -> Option<bool> {
    for scope in &scopes {
      for key in keys {
        if let Some(b) = scope.get(*key).and_then(|v| v.as_bool()) {
          return Some(b);
        }
      }
    }
    None
  };
  let available = pick(&["available", "featureEnabled", "totpAvailable", "supported"]);
  let bound = pick(&["bound", "configured", "enrolled"]);
  let enabled = pick(&["enabled"]);
  let status = match (available, bound, enabled) {
    (Some(avail), bound, enabled) => TotpStatus {
      available: avail,
      enabled: bound.or(enabled).unwrap_or(false),
    },
    (None, Some(bound), enabled) => TotpStatus {
      available: enabled.unwrap_or(true),
      enabled: bound,
    },
    (None, None, enabled) => TotpStatus {
      available: true,
      enabled: enabled.unwrap_or(false),
    },
  };
  Some(status)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetup {
  #[serde(default)]
  pub secret: String,
  #[serde(default)]
  pub otpauth_url: String,
  #[serde(default)]
  pub recovery_codes: Vec<String>,
}

/// Parse a server time value into epoch milliseconds. Accepts epoch
/// seconds/milliseconds (number or numeric string) and ISO-8601 /
/// "YYYY-MM-DD HH:MM:SS" strings (treated as UTC when no offset given).
pub fn parse_time_value_ms(v: Option<&Value>) -> u64 {
  match v {
    Some(Value::Number(n)) => n.as_f64().map(epoch_to_ms).unwrap_or(0),
    Some(Value::String(s)) => parse_time_str_ms(s),
    _ => 0,
  }
}

fn epoch_to_ms(f: f64) -> u64 {
  if !f.is_finite() || f <= 0.0 {
    0
  } else if f < 10_000_000_000.0 {
    (f * 1000.0) as u64
  } else {
    f as u64
  }
}

fn parse_time_str_ms(raw: &str) -> u64 {
  let s = raw.trim();
  if s.is_empty() {
    return 0;
  }
  if let Ok(f) = s.parse::<f64>() {
    return epoch_to_ms(f);
  }
  // ISO-8601-ish: YYYY-MM-DD[T ]HH:MM:SS(.fff)?(Z|±HH:MM)?
  let bytes = s.as_bytes();
  if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' {
    return 0;
  }
  let num = |a: usize, b: usize| -> Option<i64> { s.get(a..b)?.parse::<i64>().ok() };
  let (Some(year), Some(month), Some(day)) = (num(0, 4), num(5, 7), num(8, 10)) else {
    return 0;
  };
  let (Some(hour), Some(min), Some(sec)) = (num(11, 13), num(14, 16), num(17, 19)) else {
    return 0;
  };
  if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
    return 0;
  }
  let mut frac_ms: i64 = 0;
  let mut rest = &s[19..];
  if let Some(stripped) = rest.strip_prefix('.') {
    let digits: String = stripped.chars().take_while(|c| c.is_ascii_digit()).collect();
    if !digits.is_empty() {
      let mut padded = digits.clone();
      while padded.len() < 3 {
        padded.push('0');
      }
      frac_ms = padded[..3].parse::<i64>().unwrap_or(0);
      rest = &stripped[digits.len()..];
    }
  }
  let mut offset_secs: i64 = 0;
  let rest = rest.trim();
  if !rest.is_empty() && rest != "Z" && rest != "z" {
    let sign: i64 = if rest.starts_with('-') { -1 } else { 1 };
    let body = rest.trim_start_matches(['+', '-']).replace(':', "");
    if body.len() >= 4 {
      if let (Ok(oh), Ok(om)) = (body[..2].parse::<i64>(), body[2..4].parse::<i64>()) {
        offset_secs = sign * (oh * 3600 + om * 60);
      }
    }
  }
  // Days from civil (Howard Hinnant's algorithm).
  let y = if month <= 2 { year - 1 } else { year };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let mp = (month + 9) % 12;
  let doy = (153 * mp + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146_097 + doe - 719_468;
  let secs = days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs;
  if secs < 0 {
    0
  } else {
    (secs as u64) * 1000 + frac_ms.max(0) as u64
  }
}

/// Optional string that distinguishes "field absent" (None, older
/// servers) from "field present but null/empty" (Some(""), e.g. an
/// account with no bound email yet).
fn de_opt_string_present<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let v = Option::<Value>::deserialize(deserializer)?;
  Ok(Some(match v {
    Some(Value::String(s)) => s.trim().to_string(),
    Some(Value::Number(n)) => n.to_string(),
    _ => String::new(),
  }))
}

fn de_time_ms<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let v = Option::<Value>::deserialize(deserializer)?;
  Ok(parse_time_value_ms(v.as_ref()))
}

pub fn now_epoch_ms() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

/// True only for an explicit commerce trial whose expiry has passed.
/// Personal/free/pro/paid-service accounts are never restricted by this.
pub fn is_trial_expired(plan: &str, trial_expires_at_ms: u64) -> bool {
  plan.trim().eq_ignore_ascii_case("trial")
    && trial_expires_at_ms > 0
    && trial_expires_at_ms <= now_epoch_ms()
}

/// Normalize a provider id from the server profile `bindings` field.
/// Only the three supported authorization providers are kept; common
/// aliases fold onto them.
fn normalize_binding_provider(raw: &str) -> Option<String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "google" | "gmail" => Some("google".to_string()),
    "github" => Some("github".to_string()),
    "microsoft" | "azure" | "microsoftonline" | "ms" => Some("microsoft".to_string()),
    _ => None,
  }
}

fn binding_label_of(obj: &Value) -> String {
  for key in ["email", "label", "displayName", "name", "login", "username", "account"] {
    if let Some(v) = obj.get(key).and_then(|v| v.as_str()).map(str::trim) {
      if !v.is_empty() {
        return v.to_string();
      }
    }
  }
  String::new()
}

fn binding_bound_at_ms(obj: &Value) -> u64 {
  for key in ["boundAtMs", "boundAt", "createdAtMs", "createdAt"] {
    let ms = parse_time_value_ms(obj.get(key));
    if ms > 0 {
      return ms;
    }
  }
  0
}

/// Defensive parse of the profile `bindings` field. Accepted shapes:
/// `["google", ...]`, `[{provider, email|label|name, boundAtMs}, ...]`,
/// or `{google: true | {email, ...} | "label", ...}`. Unknown providers
/// and explicitly unbound entries (`bound: false`) are dropped.
pub fn parse_bindings_value(val: &Value) -> Vec<OAuthBinding> {
  let mut out: Vec<OAuthBinding> = Vec::new();
  let mut push = |binding: OAuthBinding, out: &mut Vec<OAuthBinding>| {
    if let Some(existing) = out.iter_mut().find(|b| b.provider == binding.provider) {
      if existing.label.is_empty() {
        existing.label = binding.label;
      }
      if existing.bound_at_ms == 0 {
        existing.bound_at_ms = binding.bound_at_ms;
      }
    } else {
      out.push(binding);
    }
  };
  match val {
    Value::Array(items) => {
      for item in items {
        match item {
          Value::String(id) => {
            if let Some(provider) = normalize_binding_provider(id) {
              push(
                OAuthBinding { provider, label: String::new(), bound_at_ms: 0 },
                &mut out,
              );
            }
          }
          Value::Object(_) => {
            let explicitly_unbound = ["bound", "linked", "connected"]
              .iter()
              .any(|k| item.get(*k).and_then(|v| v.as_bool()) == Some(false));
            if explicitly_unbound {
              continue;
            }
            let raw = ["provider", "id", "type", "name"]
              .iter()
              .find_map(|k| item.get(*k).and_then(|v| v.as_str()))
              .unwrap_or("");
            if let Some(provider) = normalize_binding_provider(raw) {
              push(
                OAuthBinding {
                  provider,
                  label: binding_label_of(item),
                  bound_at_ms: binding_bound_at_ms(item),
                },
                &mut out,
              );
            }
          }
          _ => {}
        }
      }
    }
    Value::Object(map) => {
      for (key, value) in map {
        let Some(provider) = normalize_binding_provider(key) else {
          continue;
        };
        match value {
          Value::Bool(true) => push(
            OAuthBinding { provider, label: String::new(), bound_at_ms: 0 },
            &mut out,
          ),
          Value::String(label) => push(
            OAuthBinding { provider, label: label.trim().to_string(), bound_at_ms: 0 },
            &mut out,
          ),
          Value::Object(_) => {
            let explicitly_unbound = ["bound", "linked", "connected"]
              .iter()
              .any(|k| value.get(*k).and_then(|v| v.as_bool()) == Some(false));
            if !explicitly_unbound {
              push(
                OAuthBinding {
                  provider,
                  label: binding_label_of(value),
                  bound_at_ms: binding_bound_at_ms(value),
                },
                &mut out,
              );
            }
          }
          _ => {}
        }
      }
    }
    _ => {}
  }
  out
}

/// Parse the server user-center `oauthIdentities` field: always one entry
/// per provider (`{provider,label,bound,configured,email,nickname,
/// avatarUrl,boundAtMs,lastLoginAtMs}`), unbound providers included.
/// Only an explicit `bound: true` counts as bound. `label` in this shape
/// is the provider display name (GitHub/谷歌/微软), not the account
/// identity, so email/nickname win and `label` is only a fallback.
pub fn parse_oauth_identities_value(val: &Value) -> Vec<OAuthBinding> {
  let mut out: Vec<OAuthBinding> = Vec::new();
  let Value::Array(items) = val else {
    return out;
  };
  for item in items {
    if item.get("bound").and_then(|v| v.as_bool()) != Some(true) {
      continue;
    }
    let raw = item.get("provider").and_then(|v| v.as_str()).unwrap_or("");
    let Some(provider) = normalize_binding_provider(raw) else {
      continue;
    };
    let label = [
      "email",
      "nickname",
      "label",
      "displayName",
      "name",
      "login",
      "username",
      "account",
    ]
    .iter()
    .find_map(|k| {
      item
        .get(*k)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    })
    .unwrap_or("")
    .to_string();
    let binding = OAuthBinding {
      provider,
      label,
      bound_at_ms: binding_bound_at_ms(item),
    };
    if let Some(existing) = out.iter_mut().find(|b| b.provider == binding.provider) {
      if existing.label.is_empty() {
        existing.label = binding.label;
      }
      if existing.bound_at_ms == 0 {
        existing.bound_at_ms = binding.bound_at_ms;
      }
    } else {
      out.push(binding);
    }
  }
  out
}

/// `bindings` present (even as null / []) means the server reports the
/// binding state: Some(list). Absent means an older server: None, and
/// the client keeps whatever it already knows.
fn de_bindings_present<'de, D>(deserializer: D) -> Result<Option<Vec<OAuthBinding>>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let v = Option::<Value>::deserialize(deserializer)?;
  Ok(Some(match v {
    Some(value) => parse_bindings_value(&value),
    None => Vec::new(),
  }))
}

/// Same presence semantics as `de_bindings_present` for
/// `oauthIdentities`: present (even all-unbound) means the server reports
/// the binding state, so an all-unbound list yields Some([]) and clears
/// any stale local bindings; absent yields None (older server).
fn de_oauth_identities_present<'de, D>(
  deserializer: D,
) -> Result<Option<Vec<OAuthBinding>>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let v = Option::<Value>::deserialize(deserializer)?;
  Ok(Some(match v {
    Some(value) => parse_oauth_identities_value(&value),
    None => Vec::new(),
  }))
}

fn de_opt_bool_present<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let v = Option::<Value>::deserialize(deserializer)?;
  Ok(match v {
    Some(Value::Bool(b)) => Some(b),
    _ => None,
  })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedAuthResult {
  pub user_id: String,
  pub username: String,
  pub device_id: String,
  pub access_token: String,
  #[serde(default)]
  pub plan: String,
  /// Server-computed effective plan (exempt/personal accounts report
  /// "buyout" here while raw `plan` may still say "trial").
  #[serde(default)]
  pub effective_plan: String,
  /// Personal-instance exempt account: no commerce UI must be shown.
  /// Option so responses without entitlement fields don't clear it.
  #[serde(default)]
  pub exempt: Option<bool>,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub plan_expires_at_ms: u64,
  // Server sends both trialExpiresAt and trialExpiresAtMs; an alias for
  // the legacy name makes serde reject the pair as a duplicate field, so
  // capture legacy names in shadow fields and merge in normalize_times().
  #[serde(default, deserialize_with = "de_time_ms")]
  pub trial_expires_at_ms: u64,
  #[serde(default, rename = "trialExpiresAt", deserialize_with = "de_time_ms", skip_serializing)]
  pub trial_expires_at_legacy_ms: u64,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub paid_at_ms: u64,
  #[serde(default, rename = "paidAt", deserialize_with = "de_time_ms", skip_serializing)]
  pub paid_at_legacy_ms: u64,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub paid_until_ms: u64,
  #[serde(default)]
  pub avatar_url: Option<String>,
  /// Bound email; None when the server does not report it (older
  /// servers), Some("") when the account has no email bound yet.
  #[serde(default, deserialize_with = "de_opt_string_present")]
  pub email: Option<String>,
  /// Server truth: a verified email is bound. The client must trust
  /// this over heuristics (bound email may equal a provider email).
  #[serde(default, deserialize_with = "de_opt_bool_present", skip_serializing)]
  pub email_bound: Option<bool>,
  #[serde(default, deserialize_with = "de_opt_string_present")]
  pub nickname: Option<String>,
  /// Third-party bindings reported by the server profile; None when the
  /// server does not report them (older build).
  #[serde(default, deserialize_with = "de_bindings_present", skip_serializing)]
  pub bindings: Option<Vec<OAuthBinding>>,
  #[serde(
    default,
    rename = "oauthBindings",
    deserialize_with = "de_bindings_present",
    skip_serializing
  )]
  pub oauth_bindings: Option<Vec<OAuthBinding>>,
  #[serde(
    default,
    rename = "oauthIdentities",
    deserialize_with = "de_oauth_identities_present",
    skip_serializing
  )]
  pub oauth_identities: Option<Vec<OAuthBinding>>,
  #[serde(default, deserialize_with = "de_opt_bool_present", skip_serializing)]
  pub has_password: Option<bool>,
  #[serde(
    default,
    rename = "passwordSet",
    deserialize_with = "de_opt_bool_present",
    skip_serializing
  )]
  pub password_set: Option<bool>,
  /// Trial expired: session may only be used to reach the payment flow,
  /// never to link/enable sync.
  #[serde(default, skip_serializing)]
  pub restricted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedDevicesResponse {
  #[serde(default)]
  pub username: String,
  #[serde(default)]
  pub plan: String,
  /// Server-computed effective plan (exempt/personal accounts report
  /// "buyout" here while raw `plan` may still say "trial").
  #[serde(default)]
  pub effective_plan: String,
  /// Personal-instance exempt account: no commerce UI must be shown.
  /// Option so responses without entitlement fields don't clear it.
  #[serde(default)]
  pub exempt: Option<bool>,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub plan_expires_at_ms: u64,
  // Server sends both trialExpiresAt and trialExpiresAtMs; an alias for
  // the legacy name makes serde reject the pair as a duplicate field, so
  // capture legacy names in shadow fields and merge in normalize_times().
  #[serde(default, deserialize_with = "de_time_ms")]
  pub trial_expires_at_ms: u64,
  #[serde(default, rename = "trialExpiresAt", deserialize_with = "de_time_ms", skip_serializing)]
  pub trial_expires_at_legacy_ms: u64,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub paid_at_ms: u64,
  #[serde(default, rename = "paidAt", deserialize_with = "de_time_ms", skip_serializing)]
  pub paid_at_legacy_ms: u64,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub paid_until_ms: u64,
  #[serde(default)]
  pub max_devices: u32,
  #[serde(default)]
  pub avatar_url: Option<String>,
  #[serde(default, deserialize_with = "de_opt_string_present")]
  pub email: Option<String>,
  /// Server truth: a verified email is bound. The client must trust
  /// this over heuristics (bound email may equal a provider email).
  #[serde(default, deserialize_with = "de_opt_bool_present", skip_serializing)]
  pub email_bound: Option<bool>,
  #[serde(default, deserialize_with = "de_opt_string_present")]
  pub nickname: Option<String>,
  #[serde(default, deserialize_with = "de_bindings_present", skip_serializing)]
  pub bindings: Option<Vec<OAuthBinding>>,
  #[serde(
    default,
    rename = "oauthBindings",
    deserialize_with = "de_bindings_present",
    skip_serializing
  )]
  pub oauth_bindings: Option<Vec<OAuthBinding>>,
  #[serde(
    default,
    rename = "oauthIdentities",
    deserialize_with = "de_oauth_identities_present",
    skip_serializing
  )]
  pub oauth_identities: Option<Vec<OAuthBinding>>,
  #[serde(default, deserialize_with = "de_opt_bool_present", skip_serializing)]
  pub has_password: Option<bool>,
  #[serde(
    default,
    rename = "passwordSet",
    deserialize_with = "de_opt_bool_present",
    skip_serializing
  )]
  pub password_set: Option<bool>,
  #[serde(default)]
  pub devices: Vec<SelfHostedDeviceInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedProfileResponse {
  #[serde(default)]
  pub user_id: String,
  #[serde(default)]
  pub username: String,
  #[serde(default)]
  pub plan: String,
  /// Server-computed effective plan (exempt/personal accounts report
  /// "buyout" here while raw `plan` may still say "trial").
  #[serde(default)]
  pub effective_plan: String,
  /// Personal-instance exempt account: no commerce UI must be shown.
  /// Option so responses without entitlement fields don't clear it.
  #[serde(default)]
  pub exempt: Option<bool>,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub plan_expires_at_ms: u64,
  // Server sends both trialExpiresAt and trialExpiresAtMs; an alias for
  // the legacy name makes serde reject the pair as a duplicate field, so
  // capture legacy names in shadow fields and merge in normalize_times().
  #[serde(default, deserialize_with = "de_time_ms")]
  pub trial_expires_at_ms: u64,
  #[serde(default, rename = "trialExpiresAt", deserialize_with = "de_time_ms", skip_serializing)]
  pub trial_expires_at_legacy_ms: u64,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub paid_at_ms: u64,
  #[serde(default, rename = "paidAt", deserialize_with = "de_time_ms", skip_serializing)]
  pub paid_at_legacy_ms: u64,
  #[serde(default, deserialize_with = "de_time_ms")]
  pub paid_until_ms: u64,
  #[serde(default)]
  pub max_devices: u32,
  #[serde(default)]
  pub avatar_url: Option<String>,
  #[serde(default, deserialize_with = "de_opt_string_present")]
  pub email: Option<String>,
  /// Server truth: a verified email is bound. The client must trust
  /// this over heuristics (bound email may equal a provider email).
  #[serde(default, deserialize_with = "de_opt_bool_present", skip_serializing)]
  pub email_bound: Option<bool>,
  #[serde(default, deserialize_with = "de_opt_string_present")]
  pub nickname: Option<String>,
  #[serde(default, deserialize_with = "de_bindings_present", skip_serializing)]
  pub bindings: Option<Vec<OAuthBinding>>,
  #[serde(
    default,
    rename = "oauthBindings",
    deserialize_with = "de_bindings_present",
    skip_serializing
  )]
  pub oauth_bindings: Option<Vec<OAuthBinding>>,
  #[serde(
    default,
    rename = "oauthIdentities",
    deserialize_with = "de_oauth_identities_present",
    skip_serializing
  )]
  pub oauth_identities: Option<Vec<OAuthBinding>>,
  #[serde(default, deserialize_with = "de_opt_bool_present", skip_serializing)]
  pub has_password: Option<bool>,
  #[serde(
    default,
    rename = "passwordSet",
    deserialize_with = "de_opt_bool_present",
    skip_serializing
  )]
  pub password_set: Option<bool>,
}


macro_rules! normalize_legacy_times {
  ($($t:ty),+) => {$(
    impl $t {
      pub fn normalize_times(&mut self) {
        if self.trial_expires_at_ms == 0 {
          self.trial_expires_at_ms = self.trial_expires_at_legacy_ms;
        }
        if self.paid_at_ms == 0 {
          self.paid_at_ms = self.paid_at_legacy_ms;
        }
        let oauth_bindings = self.oauth_bindings.take();
        let oauth_identities = self.oauth_identities.take();
        if self.bindings.is_none() {
          self.bindings = oauth_bindings.or(oauth_identities);
        }
        if self.has_password.is_none() {
          self.has_password = self.password_set;
        }
      }
    }
  )+};
}
normalize_legacy_times!(
  SelfHostedAuthResult,
  SelfHostedDevicesResponse,
  SelfHostedProfileResponse
);

// ---- Commerce payment (paid service) ----

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayMethodInfo {
  pub id: String,
  #[serde(default)]
  pub label: String,
}

fn de_pay_methods<'de, D>(deserializer: D) -> Result<Vec<PayMethodInfo>, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let raw = Vec::<Value>::deserialize(deserializer).unwrap_or_default();
  let mut out = Vec::new();
  for item in raw {
    match item {
      Value::String(id) if !id.trim().is_empty() => out.push(PayMethodInfo {
        id: id.trim().to_string(),
        label: String::new(),
      }),
      Value::Object(map) => {
        let id = ["id", "method", "code"]
          .iter()
          .find_map(|k| map.get(*k).and_then(|v| v.as_str()))
          .unwrap_or("")
          .trim()
          .to_string();
        if id.is_empty() {
          continue;
        }
        let label = ["label", "name", "title"]
          .iter()
          .find_map(|k| map.get(*k).and_then(|v| v.as_str()))
          .unwrap_or("")
          .trim()
          .to_string();
        out.push(PayMethodInfo { id, label });
      }
      _ => {}
    }
  }
  Ok(out)
}

/// Public app-update info from GET /v1/app/version. Empty latest_version
/// or download_url means no update is published.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppVersionInfo {
  #[serde(default, alias = "latest_version")]
  pub latest_version: String,
  #[serde(default, alias = "download_url")]
  pub download_url: String,
  #[serde(default)]
  pub download_url_android: String,
  #[serde(default)]
  pub download_url_windows: String,
  #[serde(default)]
  pub download_url_macos: String,
  #[serde(default)]
  pub changelog: String,
  #[serde(default, alias = "force_update")]
  pub force_update: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayConfigInfo {
  #[serde(default)]
  pub price_cents: u64,
  #[serde(default)]
  pub original_price_cents: u64,
  #[serde(default)]
  pub service_years: u64,
  #[serde(default, deserialize_with = "de_pay_methods")]
  pub methods: Vec<PayMethodInfo>,
}

fn de_string_flex<'de, D>(deserializer: D) -> Result<String, D::Error>
where
  D: serde::Deserializer<'de>,
{
  let v = Value::deserialize(deserializer)?;
  Ok(match v {
    Value::String(s) => s,
    Value::Number(n) => n.to_string(),
    _ => String::new(),
  })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayOrderInfo {
  #[serde(default, deserialize_with = "de_string_flex")]
  pub order_id: String,
  #[serde(default)]
  pub pay_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayOrderStatusInfo {
  #[serde(default)]
  pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedDeviceInfo {
  pub device_id: String,
  pub device_name: String,
  pub platform: String,
  pub created_at_ms: u64,
  pub last_seen_ms: u64,
  pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedEventEnvelope {
  pub seq: u64,
  pub event_id: String,
  pub device_id: String,
  pub kind: String,
  pub entity_id: String,
  pub ciphertext: String,
  pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SyncEventPayload {
  GroupUpsert {
    group: GroupChatRecord,
  },
  GroupMessageUpsert {
    #[serde(rename = "groupId")]
    group_id: String,
    message: GroupChatMessage,
  },
  GroupDelete {
    #[serde(rename = "groupId")]
    group_id: String,
    #[serde(rename = "deletedAtMs")]
    deleted_at_ms: u64,
  },
  DirectMessageUpsert {
    #[serde(rename = "providerId")]
    provider_id: ProviderId,
    #[serde(rename = "accountUuid")]
    account_uuid: String,
    #[serde(default, rename = "threadUrl")]
    thread_url: Option<String>,
    message: GroupChatMessage,
  },
  NoteUpsert {
    note: NoteRecord,
  },
  NoteDelete {
    #[serde(rename = "noteId")]
    note_id: String,
    #[serde(rename = "deletedAtMs")]
    deleted_at_ms: u64,
  },
  RemoteHostPresence {
    #[serde(rename = "deviceId")]
    device_id: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    platform: String,
    #[serde(rename = "remoteControlEnabled")]
    remote_control_enabled: bool,
    #[serde(default, rename = "hostedAgentIds")]
    hosted_agent_ids: Vec<String>,
    #[serde(rename = "updatedAtMs")]
    updated_at_ms: u64,
  },
  RemoteTaskDispatch {
    #[serde(rename = "targetDeviceId")]
    target_device_id: String,
    #[serde(rename = "sourceDeviceId")]
    source_device_id: String,
    #[serde(rename = "providerId")]
    provider_id: ProviderId,
    #[serde(rename = "accountUuid")]
    account_uuid: String,
    #[serde(rename = "userMsgId")]
    user_msg_id: String,
    #[serde(rename = "assistantMsgId")]
    assistant_msg_id: String,
    content: String,
    #[serde(default)]
    attachments: Vec<crate::protocol_client::DirectUploadAttachment>,
    #[serde(rename = "createdAtMs")]
    created_at_ms: u64,
  },
  RemoteApprovalDecision {
    #[serde(rename = "targetDeviceId")]
    target_device_id: String,
    #[serde(rename = "providerId")]
    provider_id: ProviderId,
    #[serde(rename = "accountUuid")]
    account_uuid: String,
    #[serde(rename = "msgId")]
    msg_id: String,
    #[serde(rename = "approvalId")]
    approval_id: String,
    decision: String,
  },
  RemoteTaskCancel {
    #[serde(rename = "targetDeviceId")]
    target_device_id: String,
    #[serde(rename = "providerId")]
    provider_id: ProviderId,
    #[serde(rename = "accountUuid")]
    account_uuid: String,
    #[serde(rename = "msgId")]
    msg_id: String,
  },
  RemoteToolCall {
    #[serde(rename = "callId")]
    call_id: String,
    #[serde(rename = "targetDeviceId")]
    target_device_id: String,
    #[serde(rename = "sourceDeviceId")]
    source_device_id: String,
    tool: String,
    args: serde_json::Value,
    #[serde(rename = "callerName")]
    caller_name: String,
    #[serde(rename = "approvedByUser")]
    approved_by_user: bool,
  },
  RemoteToolResult {
    #[serde(rename = "callId")]
    call_id: String,
    #[serde(rename = "targetDeviceId")]
    target_device_id: String,
    #[serde(rename = "sourceDeviceId")]
    source_device_id: String,
    ok: bool,
    text: String,
    #[serde(rename = "screenshotJpegB64")]
    screenshot_jpeg_b64: Option<String>,
    #[serde(rename = "outboundFileName")]
    outbound_file_name: Option<String>,
    #[serde(rename = "outboundFileBlobSha256")]
    outbound_file_blob_sha256: Option<String>,
    #[serde(rename = "outboundFileMime")]
    outbound_file_mime: Option<String>,
    #[serde(rename = "outboundFileSizeBytes")]
    outbound_file_size_bytes: Option<u64>,
  },
}

impl SyncEventPayload {
  pub fn expected_kind(&self) -> &'static str {
    match self {
      Self::GroupUpsert { .. } => "group_upsert",
      Self::GroupMessageUpsert { .. } => "group_message_upsert",
      Self::GroupDelete { .. } => "group_delete",
      Self::DirectMessageUpsert { .. } => "direct_message_upsert",
      Self::NoteUpsert { .. } => "note_upsert",
      Self::NoteDelete { .. } => "note_delete",
      Self::RemoteHostPresence { .. } => "remote_host_presence",
      Self::RemoteTaskDispatch { .. } => "remote_task_dispatch",
      Self::RemoteApprovalDecision { .. } => "remote_approval_decision",
      Self::RemoteTaskCancel { .. } => "remote_task_cancel",
      Self::RemoteToolCall { .. } => "remote_tool_call",
      Self::RemoteToolResult { .. } => "remote_tool_result",
    }
  }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SelfHostedSyncStatus {
  pub connected: bool,
  pub connecting: bool,
  pub latest_seq: u64,
  pub last_error: Option<String>,
}

pub fn same_server_origin(a: &str, b: &str) -> bool {
  let Ok(ua) = Url::parse(a.trim()) else {
    return false;
  };
  let Ok(ub) = Url::parse(b.trim()) else {
    return false;
  };
  ua.scheme().eq_ignore_ascii_case(ub.scheme())
    && ua
      .host_str()
      .zip(ub.host_str())
      .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
    && ua.port_or_known_default() == ub.port_or_known_default()
}

pub fn normalize_self_hosted_url(raw_url: &str) -> Result<String, String> {
  let clean = normalize_http_sync_url(raw_url, "自建同步服务")?;
  let mut parsed = Url::parse(&clean).map_err(|_| "自建同步服务地址格式无效".to_string())?;
  parsed.set_query(None);
  parsed.set_fragment(None);
  Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn build_ws_url(base_http_url: &str) -> Result<String, String> {
  let clean_base = normalize_self_hosted_url(base_http_url)?;
  let mut parsed = Url::parse(&clean_base).map_err(|_| "自建同步服务地址格式无效".to_string())?;
  let ws_scheme = match parsed.scheme().to_ascii_lowercase().as_str() {
    "https" => "wss",
    "http" => "ws",
    _ => return Err("自建同步服务协议无效".to_string()),
  };
  let _ = parsed.set_scheme(ws_scheme);
  let base_path = parsed.path().trim_end_matches('/');
  parsed.set_path(&format!("{base_path}/v1/ws"));
  Ok(parsed.to_string())
}

fn bearer_headers(token: &str, json_body: bool) -> Result<HashMap<String, String>, String> {
  let tok = token.trim();
  if tok.is_empty() {
    return Err("请先登录或注册自建同步账号".to_string());
  }
  if tok.contains('\r') || tok.contains('\n') {
    return Err("访问令牌包含非法换行符".to_string());
  }
  let mut headers = HashMap::new();
  headers.insert("Authorization".to_string(), format!("Bearer {tok}"));
  if json_body {
    headers.insert(
      "Content-Type".to_string(),
      "application/json; charset=utf-8".to_string(),
    );
  }
  Ok(headers)
}

fn parse_error_message(body: &str, fallback: String) -> String {
  if let Ok(val) = serde_json::from_str::<Value>(body) {
    for key in ["message", "errorMessage", "error"] {
      if let Some(msg) = val.get(key).and_then(|v| v.as_str()).map(str::trim) {
        if msg.is_empty() {
          continue;
        }
        // `error` often carries a machine code (invalid_credentials);
        // only surface it when it reads like a human message.
        if key == "error"
          && msg
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        {
          continue;
        }
        return msg.to_string();
      }
    }
  }
  fallback
}

/// Commerce codes (trial_expired / account_disabled) keep their raw body so
/// the UI can read plan info; everything else collapses to a message.
fn commerce_or_message(body: &str, fallback: String) -> String {
  match error_code_of(body) {
    Some(code) if is_commerce_code(&code) => commerce_error(&code, body),
    _ => parse_error_message(body, fallback),
  }
}

/// A trial_expired login response may still carry a session token so the
/// client can create a payment order. Extract it (top level or nested
/// under user/account/data/profile) as a restricted auth result.
fn extract_restricted_auth(
  body: &str,
  fallback_username: &str,
  fallback_device_id: &str,
) -> Option<SelfHostedAuthResult> {
  let root: Value = serde_json::from_str(body).ok()?;
  let mut scopes: Vec<&Value> = vec![&root];
  for key in ["user", "account", "data", "profile"] {
    if let Some(v) = root.get(key) {
      if v.is_object() {
        scopes.push(v);
      }
    }
  }
  let pick_str = |keys: &[&str]| -> String {
    for scope in &scopes {
      for key in keys {
        if let Some(v) = scope.get(*key).and_then(|v| v.as_str()).map(str::trim) {
          if !v.is_empty() {
            return v.to_string();
          }
        }
        if let Some(n) = scope.get(*key).and_then(|v| v.as_i64()) {
          return n.to_string();
        }
      }
    }
    String::new()
  };
  let pick_time = |keys: &[&str]| -> u64 {
    for scope in &scopes {
      for key in keys {
        let ms = parse_time_value_ms(scope.get(*key));
        if ms > 0 {
          return ms;
        }
      }
    }
    0
  };
  let access_token = pick_str(&["accessToken", "token", "access_token"]);
  if access_token.is_empty() {
    return None;
  }
  let plan = pick_str(&["plan"]);
  Some(SelfHostedAuthResult {
    user_id: pick_str(&["userId", "id"]),
    username: {
      let u = pick_str(&["username"]);
      if u.is_empty() {
        fallback_username.to_string()
      } else {
        u
      }
    },
    device_id: {
      let d = pick_str(&["deviceId"]);
      if d.is_empty() {
        fallback_device_id.to_string()
      } else {
        d
      }
    },
    access_token,
    plan: if plan.is_empty() { "trial".to_string() } else { plan },
    effective_plan: pick_str(&["effectivePlan"]),
    exempt: scopes.iter().find_map(|s| s.get("exempt").and_then(|v| v.as_bool())),
    plan_expires_at_ms: pick_time(&["planExpiresAtMs", "planExpiresAt"]),
    trial_expires_at_ms: pick_time(&["trialExpiresAt", "trialExpiresAtMs"]),
    paid_at_ms: pick_time(&["paidAt", "paidAtMs"]),
    paid_until_ms: pick_time(&["paidUntilMs", "planExpiresAtMs"]),
    avatar_url: {
      let a = pick_str(&["avatarUrl"]);
      if a.is_empty() { None } else { Some(a) }
    },
    email: Some(pick_str(&["email"])),
    email_bound: scopes.iter().find_map(|s| s.get("emailBound").and_then(|v| v.as_bool())),
    nickname: Some(pick_str(&["nickname"])),
    bindings: scopes
      .iter()
      .find_map(|s| s.get("bindings").or_else(|| s.get("oauthBindings")))
      .map(parse_bindings_value)
      .or_else(|| {
        scopes
          .iter()
          .find_map(|s| s.get("oauthIdentities"))
          .map(parse_oauth_identities_value)
      }),
    oauth_bindings: None,
    oauth_identities: None,
    has_password: scopes
      .iter()
      .find_map(|s| s.get("hasPassword").or_else(|| s.get("passwordSet")))
      .and_then(|v| v.as_bool()),
    password_set: None,
    trial_expires_at_legacy_ms: 0,
    paid_at_legacy_ms: 0,
    restricted: true,
  })
}

static STABLE_HW_ID_CACHE: OnceLock<Option<String>> = OnceLock::new();
static DESKTOP_DEVICE_NAME_CACHE: OnceLock<String> = OnceLock::new();
#[cfg(mobile)]
static MOBILE_DEVICE_IDENTITY_CACHE: StdMutex<Option<(String, String)>> = StdMutex::new(None);

fn format_stable_device_id(prefix: &str, seed: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(b"diehao-dev-v1:");
  hasher.update(prefix.as_bytes());
  hasher.update(b":");
  hasher.update(seed.trim().as_bytes());
  let digest = hasher.finalize();
  let mut hex = String::with_capacity(24);
  for b in &digest[..12] {
    hex.push_str(&format!("{b:02x}"));
  }
  format!("dev_{prefix}_{hex}")
}

#[cfg(target_os = "macos")]
fn read_platform_hardware_seed() -> Option<(&'static str, String)> {
  let out = std::process::Command::new("ioreg")
    .args(["-rd1", "-c", "IOPlatformExpertDevice"])
    .output()
    .ok()?;
  if !out.status.success() {
    return None;
  }
  let stdout = String::from_utf8_lossy(&out.stdout);
  for line in stdout.lines() {
    if !line.contains("IOPlatformUUID") {
      continue;
    }
    if let Some((_, rhs)) = line.split_once('=') {
      let cleaned = rhs
        .trim()
        .trim_matches('"')
        .trim()
        .to_ascii_lowercase();
      if cleaned.len() >= 8 {
        return Some(("mac", cleaned));
      }
    }
  }
  None
}

#[cfg(windows)]
fn read_platform_hardware_seed() -> Option<(&'static str, String)> {
  use std::os::windows::process::CommandExt;
  const CREATE_NO_WINDOW: u32 = 0x0800_0000;
  let out = std::process::Command::new("reg")
    .args([
      "query",
      r"HKLM\SOFTWARE\Microsoft\Cryptography",
      "/v",
      "MachineGuid",
    ])
    .creation_flags(CREATE_NO_WINDOW)
    .output()
    .ok()?;
  if !out.status.success() {
    return None;
  }
  let stdout = String::from_utf8_lossy(&out.stdout);
  for line in stdout.lines() {
    if !line.contains("MachineGuid") {
      continue;
    }
    if let Some(val) = line.split_whitespace().last() {
      let cleaned = val.trim().to_ascii_lowercase();
      if cleaned.len() >= 8 {
        return Some(("win", cleaned));
      }
    }
  }
  None
}

#[cfg(all(not(target_os = "macos"), not(windows), not(mobile)))]
fn read_platform_hardware_seed() -> Option<(&'static str, String)> {
  for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
    if let Ok(raw) = std::fs::read_to_string(path) {
      let cleaned = raw.trim().to_ascii_lowercase();
      if cleaned.len() >= 8 {
        return Some(("lin", cleaned));
      }
    }
  }
  None
}

#[cfg(mobile)]
fn read_platform_hardware_seed() -> Option<(&'static str, String)> {
  None
}

pub fn stable_hardware_device_id() -> Option<String> {
  if let Some(cached) = STABLE_HW_ID_CACHE.get() {
    if cached.is_some() {
      return cached.clone();
    }
  }
  let computed = read_platform_hardware_seed().map(|(prefix, seed)| format_stable_device_id(prefix, &seed));
  if computed.is_some() {
    let _ = STABLE_HW_ID_CACHE.set(computed.clone());
    return computed;
  }
  #[cfg(mobile)]
  if let Ok(guard) = MOBILE_DEVICE_IDENTITY_CACHE.lock() {
    if let Some((id, _)) = guard.as_ref() {
      if id.trim().len() >= 8 {
        return Some(id.trim().to_string());
      }
    }
  }
  None
}

fn read_desktop_os_device_name() -> String {
  #[cfg(target_os = "macos")]
  {
    for key in ["ComputerName", "LocalHostName"] {
      if let Ok(out) = std::process::Command::new("scutil").args(["--get", key]).output() {
        if out.status.success() {
          let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
          if !name.is_empty() {
            return name;
          }
        }
      }
    }
    if let Ok(host) = std::env::var("HOSTNAME") {
      let clean = host.trim().trim_end_matches(".local").trim();
      if !clean.is_empty() {
        return clean.to_string();
      }
    }
    return "macOS".to_string();
  }
  #[cfg(windows)]
  {
    if let Ok(host) = std::env::var("COMPUTERNAME") {
      let clean = host.trim();
      if !clean.is_empty() {
        return clean.to_string();
      }
    }
    return "Windows".to_string();
  }
  #[cfg(all(not(target_os = "macos"), not(windows), not(mobile)))]
  {
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
      let clean = raw.trim();
      if !clean.is_empty() {
        return clean.to_string();
      }
    }
    if let Ok(host) = std::env::var("HOSTNAME") {
      let clean = host.trim();
      if !clean.is_empty() {
        return clean.to_string();
      }
    }
    return "Linux".to_string();
  }
  #[cfg(mobile)]
  {
    match crate::platform::current_platform_name() {
      "android" => "Android".to_string(),
      "ios" => "iOS".to_string(),
      _ => "Mobile".to_string(),
    }
  }
}

pub fn default_device_name() -> String {
  #[cfg(mobile)]
  if let Ok(guard) = MOBILE_DEVICE_IDENTITY_CACHE.lock() {
    if let Some((_, name)) = guard.as_ref() {
      let clean = name.trim();
      if !clean.is_empty() {
        return clean.to_string();
      }
    }
  }
  DESKTOP_DEVICE_NAME_CACHE
    .get_or_init(read_desktop_os_device_name)
    .clone()
}

pub async fn resolve_stable_device_identity(app: &AppHandle, fallback_id: &str) -> (String, String) {
  #[cfg(mobile)]
  {
    if let Ok(ident) = crate::platform::mobile::get_device_identity(app).await {
      let id = ident.device_id.trim().to_string();
      let name = ident.device_name.trim().to_string();
      let resolved_id = if id.len() >= 8 {
        id
      } else {
        fallback_id.to_string()
      };
      let resolved_name = if !name.is_empty() {
        name
      } else {
        default_device_name()
      };
      if let Ok(mut guard) = MOBILE_DEVICE_IDENTITY_CACHE.lock() {
        *guard = Some((resolved_id.clone(), resolved_name.clone()));
      }
      return (resolved_id, resolved_name);
    }
  }
  #[cfg(not(mobile))]
  let _ = app;
  let id = stable_hardware_device_id().unwrap_or_else(|| fallback_id.to_string());
  let name = default_device_name();
  (id, name)
}


// ---- OAuth authorization login (GitHub / Google / Microsoft) ----

/// Providers the server has fully configured; empty when none, so the
/// login page only shows buttons that actually work.
pub async fn oauth_providers(app: &AppHandle, base_url: &str) -> Result<Vec<String>, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let url = format!("{clean_base}/v1/auth/oauth/providers");
  let (status, body) = cloud_http_request(app, "GET", &url, HashMap::new(), None, false).await?;
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&body, format!("获取授权登录方式失败（HTTP {status}）")));
  }
  let parsed: Value = serde_json::from_str(&body).map_err(|_| "解析授权登录方式失败".to_string())?;
  let mut out = Vec::new();
  if let Some(list) = parsed.get("providers").and_then(|v| v.as_array()) {
    for item in list {
      if let Some(id) = item.get("id").and_then(|v| v.as_str()).map(str::trim) {
        if matches!(id, "github" | "google" | "microsoft") {
          out.push(id.to_string());
        }
      }
    }
  }
  Ok(out)
}

/// Unified auth-window capabilities of one server instance (personal
/// first_only or commercial): the client renders exactly the login /
/// register methods this server supports. `None` means the server did
/// not report the field (older build) and the client keeps its legacy
/// always-show behaviour; only an explicit `Some(false)` hides an entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthCapabilities {
  pub registration_open: Option<bool>,
  pub allow_register: Option<String>,
  pub has_users: Option<bool>,
  pub requires_invite_code: Option<bool>,
  pub email_code_available: Option<bool>,
  pub email_required_for_register: Option<bool>,
  pub oauth_providers: Vec<String>,
}

pub async fn auth_capabilities(
  app: &AppHandle,
  base_url: &str,
) -> Result<AuthCapabilities, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let health_url = format!("{clean_base}/health");
  let (status, body) =
    cloud_http_request(app, "GET", &health_url, HashMap::new(), None, false).await?;
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("获取服务器认证方式失败（HTTP {status}）"),
    ));
  }
  let health: Value =
    serde_json::from_str(&body).map_err(|_| "解析服务器认证方式失败".to_string())?;
  let bool_field = |v: &Value, key: &str| v.get(key).and_then(|b| b.as_bool());
  let email_auth = health.get("emailAuth");
  let email_code_available = email_auth.map(|ea| {
    bool_field(ea, "smtpConfigured").unwrap_or(false)
      || bool_field(ea, "devEchoCode").unwrap_or(false)
  });
  // OAuth providers live on their own endpoint; a failure there (older
  // server) simply means no authorization buttons, never a hard error.
  let oauth = oauth_providers(app, &clean_base).await.unwrap_or_default();
  Ok(AuthCapabilities {
    registration_open: bool_field(&health, "registrationOpen"),
    allow_register: health
      .get("allowRegister")
      .and_then(|v| v.as_str())
      .map(ToString::to_string),
    has_users: bool_field(&health, "hasUsers"),
    requires_invite_code: bool_field(&health, "requiresInviteCode"),
    email_code_available,
    email_required_for_register: email_auth
      .and_then(|ea| bool_field(ea, "emailRequiredForRegister")),
    oauth_providers: oauth,
  })
}

pub struct OAuthStart {
  pub authorize_url: String,
  pub poll_token: String,
}

pub async fn oauth_start(
  app: &AppHandle,
  base_url: &str,
  provider: &str,
  device_id: Option<&str>,
  privacy_consent_version: Option<&str>,
) -> Result<(String, OAuthStart), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let fallback_id = device_id.map(str::trim).unwrap_or("");
  let (resolved_device_id, resolved_device_name) =
    resolve_stable_device_identity(app, fallback_id).await;
  let mut body = json!({
    "provider": provider,
    "deviceName": resolved_device_name,
    "platform": crate::platform::current_platform_name(),
  });
  let effective_did = if resolved_device_id.trim().len() >= 8 {
    resolved_device_id.trim()
  } else {
    fallback_id
  };
  if effective_did.len() >= 8 {
    body["deviceId"] = Value::String(effective_did.to_string());
  }
  if let Some(version) = privacy_consent_version.map(str::trim).filter(|v| !v.is_empty()) {
    body["privacyConsentVersion"] = Value::String(version.to_string());
  }
  let mut headers = HashMap::new();
  headers.insert(
    "Content-Type".to_string(),
    "application/json; charset=utf-8".to_string(),
  );
  let endpoint = format!("{clean_base}/v1/auth/oauth/start");
  let (status, resp_body) =
    cloud_http_request(app, "POST", &endpoint, headers, Some(body.to_string()), false).await?;
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &resp_body,
      format!("发起授权登录失败（HTTP {status}）"),
    ));
  }
  let parsed: Value =
    serde_json::from_str(&resp_body).map_err(|_| "解析授权登录响应失败".to_string())?;
  let authorize_url = parsed
    .get("authorizeUrl")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|v| v.starts_with("https://"))
    .ok_or_else(|| "服务端未返回授权地址".to_string())?
    .to_string();
  let poll_token = parsed
    .get("pollToken")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .ok_or_else(|| "服务端未返回授权会话".to_string())?
    .to_string();
  Ok((clean_base, OAuthStart { authorize_url, poll_token }))
}

/// Poll until the browser authorization completes (server delivers the
/// session exactly once). Returns the same auth result as password login.
pub async fn oauth_poll(
  app: &AppHandle,
  clean_base: &str,
  poll_token: &str,
) -> Result<SelfHostedAuthResult, String> {
  let endpoint = format!("{clean_base}/v1/auth/oauth/poll");
  for _ in 0..150 {
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut headers = HashMap::new();
    headers.insert(
      "Content-Type".to_string(),
      "application/json; charset=utf-8".to_string(),
    );
    let body = json!({ "pollToken": poll_token }).to_string();
    let Ok((status, resp_body)) =
      cloud_http_request(app, "POST", &endpoint, headers, Some(body), false).await
    else {
      continue;
    };
    if !(200..300).contains(&status) {
      continue;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&resp_body) else {
      continue;
    };
    match parsed.get("status").and_then(|v| v.as_str()).unwrap_or("") {
      "done" => {
        let auth_value = parsed.get("auth").cloned().unwrap_or_else(|| json!({}));
        let mut auth: SelfHostedAuthResult = serde_json::from_value(auth_value)
          .map_err(|_| "解析授权登录结果失败".to_string())?;
        auth.normalize_times();
        return Ok(auth);
      }
      "error" => {
        return Err(
          parsed
            .get("message")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("授权登录失败")
            .to_string(),
        );
      }
      "expired" => return Err("授权已超时，请重新发起授权登录".to_string()),
      _ => {}
    }
  }
  Err("授权等待超时，请确认已在浏览器完成授权后重试".to_string())
}

/// Extract a profile (incl. `bindings` / `oauthIdentities`) from a body that may
/// wrap it under user/profile/account/data, or carry `bindings` alone.
/// Returns None when the body carries no profile information at all.
pub fn profile_from_body(body: &str) -> Option<SelfHostedProfileResponse> {
  let val: Value = serde_json::from_str(body).ok()?;
  profile_from_value(&val)
}

pub fn profile_from_value(val: &Value) -> Option<SelfHostedProfileResponse> {
  let mut scopes: Vec<&Value> = Vec::new();
  for key in ["profile", "user", "account", "data", "auth"] {
    if let Some(inner) = val.get(key).filter(|v| v.is_object()) {
      scopes.push(inner);
    }
  }
  scopes.push(val);
  for scope in scopes {
    if let Ok(mut parsed) =
      serde_json::from_value::<SelfHostedProfileResponse>((*scope).clone())
    {
      parsed.normalize_times();
      let meaningful = !parsed.username.trim().is_empty()
        || !parsed.user_id.trim().is_empty()
        || !parsed.plan.trim().is_empty()
        || parsed.bindings.is_some()
        || parsed.has_password.is_some()
        || parsed.email.is_some()
        || parsed.nickname.is_some();
      if meaningful {
        return Some(parsed);
      }
    }
  }
  None
}

fn parse_oauth_start_body(body: &str) -> Result<OAuthStart, String> {
  let parsed: Value =
    serde_json::from_str(body).map_err(|_| "解析授权响应失败".to_string())?;
  let authorize_url = parsed
    .get("authorizeUrl")
    .or_else(|| parsed.get("url"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|v| v.starts_with("https://"))
    .ok_or_else(|| "服务端未返回授权地址".to_string())?
    .to_string();
  let poll_token = parsed
    .get("pollToken")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .ok_or_else(|| "服务端未返回授权会话".to_string())?
    .to_string();
  Ok(OAuthStart { authorize_url, poll_token })
}

/// Start binding a third-party identity to the signed-in account.
/// Primary endpoint POST /v1/auth/oauth/bind/start (authenticated);
/// servers that fold binding into the login start endpoint get
/// POST /v1/auth/oauth/start with `bind: true` plus the session token,
/// so the callback attaches to this account instead of signing in.
pub async fn oauth_bind_start(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  provider: &str,
) -> Result<(String, OAuthStart), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let attempts: [(&str, Value); 2] = [
    (
      "/v1/auth/oauth/bind/start",
      json!({ "provider": provider }),
    ),
    (
      "/v1/auth/oauth/start",
      json!({ "provider": provider, "bind": true, "mode": "bind" }),
    ),
  ];
  let mut last_err = String::new();
  for (idx, (path, body)) in attempts.iter().enumerate() {
    let headers = bearer_headers(token, true)?;
    let endpoint = format!("{clean_base}{path}");
    let (status, resp_body) =
      cloud_http_request(app, "POST", &endpoint, headers, Some(body.to_string()), false)
        .await?;
    if (200..300).contains(&status) {
      return Ok((clean_base, parse_oauth_start_body(&resp_body)?));
    }
    if status == 401 {
      return Err("登录状态已失效，请重新登录".to_string());
    }
    last_err = parse_error_message(&resp_body, format!("发起账号绑定失败（HTTP {status}）"));
    // Only a missing endpoint falls through to the alternate shape;
    // a real rejection (already bound, provider off, ...) surfaces.
    if !matches!(status, 404 | 405) || idx + 1 == attempts.len() {
      return Err(last_err);
    }
  }
  Err(last_err)
}

/// Poll a binding authorization until it completes. Tries the bind
/// poll endpoint first and falls back to the shared login poll; the
/// done payload may carry a profile, an auth-shaped object, or just
/// the updated `bindings` / `oauthIdentities` list.
pub async fn oauth_bind_poll(
  app: &AppHandle,
  clean_base: &str,
  poll_token: &str,
) -> Result<SelfHostedProfileResponse, String> {
  let mut endpoint = format!("{clean_base}/v1/auth/oauth/bind/poll");
  let mut fell_back = false;
  for _ in 0..150 {
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let mut headers = HashMap::new();
    headers.insert(
      "Content-Type".to_string(),
      "application/json; charset=utf-8".to_string(),
    );
    let body = json!({ "pollToken": poll_token }).to_string();
    let Ok((status, resp_body)) =
      cloud_http_request(app, "POST", &endpoint, headers, Some(body), false).await
    else {
      continue;
    };
    if matches!(status, 404 | 405) && !fell_back {
      fell_back = true;
      endpoint = format!("{clean_base}/v1/auth/oauth/poll");
      continue;
    }
    if !(200..300).contains(&status) {
      continue;
    }
    let Ok(parsed) = serde_json::from_str::<Value>(&resp_body) else {
      continue;
    };
    match parsed.get("status").and_then(|v| v.as_str()).unwrap_or("") {
      "done" | "bound" | "success" | "ok" => {
        return Ok(profile_from_value(&parsed).unwrap_or_default());
      }
      "error" => {
        return Err(
          parsed
            .get("message")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("账号绑定失败")
            .to_string(),
        );
      }
      "expired" => return Err("授权已超时，请重新发起绑定".to_string()),
      _ => {
        // Some servers answer a bare profile once binding completes,
        // with no status field at all.
        if parsed.get("bindings").is_some()
          || parsed.get("oauthBindings").is_some()
          || parsed.get("oauthIdentities").is_some()
          || parsed
            .get("auth")
            .and_then(|a| a.get("oauthIdentities"))
            .is_some()
        {
          if let Some(profile) = profile_from_value(&parsed) {
            return Ok(profile);
          }
        }
      }
    }
  }
  Err("授权等待超时，请确认已在浏览器完成授权后重试".to_string())
}

/// Unbind a third-party identity. Primary POST /v1/auth/oauth/unbind
/// {provider}; fallback DELETE /v1/auth/oauth/bindings/{provider}.
/// Returns the updated profile when the server sends one.
pub async fn oauth_unbind(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  provider: &str,
) -> Result<SelfHostedProfileResponse, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let attempts: [(&str, String, Option<String>); 2] = [
    (
      "POST",
      format!("{clean_base}/v1/auth/oauth/unbind"),
      Some(json!({ "provider": provider }).to_string()),
    ),
    (
      "DELETE",
      format!("{clean_base}/v1/auth/oauth/bindings/{provider}"),
      None,
    ),
  ];
  let mut last_err = String::new();
  for (idx, (method, endpoint, body)) in attempts.iter().enumerate() {
    let headers = bearer_headers(token, body.is_some())?;
    let (status, resp_body) =
      cloud_http_request(app, method, endpoint, headers, body.clone(), false).await?;
    if (200..300).contains(&status) {
      return Ok(profile_from_body(&resp_body).unwrap_or_default());
    }
    if status == 401 {
      return Err("登录状态已失效，请重新登录".to_string());
    }
    last_err = commerce_or_message(&resp_body, format!("解绑失败（HTTP {status}）"));
    if !matches!(status, 404 | 405) || idx + 1 == attempts.len() {
      return Err(last_err);
    }
  }
  Err(last_err)
}

/// Change (or first set, for OAuth-only accounts) the account password.
/// Primary POST /v1/auth/password/change; fallback
/// POST /v1/auth/change-password. `current_password` is empty when the
/// account has no password yet; the server then requires an email
/// verification code (purpose=reset_password) sent to the bound email.
pub async fn change_password(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  current_password: &str,
  new_password: &str,
  email_code: Option<&str>,
) -> Result<SelfHostedProfileResponse, String> {
  if new_password.chars().count() < 8 || new_password.len() > 256 {
    return Err("新密码长度需为 8~256 个字符".to_string());
  }
  let clean_base = normalize_self_hosted_url(base_url)?;
  let mut body = json!({
    "currentPassword": current_password,
    "oldPassword": current_password,
    "newPassword": new_password,
  });
  if let Some(code) = email_code.map(str::trim).filter(|v| !v.is_empty()) {
    body["emailCode"] = Value::String(code.to_string());
  }
  let body = body.to_string();
  let mut last_err = String::new();
  for (idx, path) in ["/v1/auth/password/change", "/v1/auth/change-password"]
    .iter()
    .enumerate()
  {
    let headers = bearer_headers(token, true)?;
    let endpoint = format!("{clean_base}{path}");
    let (status, resp_body) =
      cloud_http_request(app, "POST", &endpoint, headers, Some(body.clone()), false).await?;
    if (200..300).contains(&status) {
      return Ok(profile_from_body(&resp_body).unwrap_or_default());
    }
    if status == 401 {
      return Err("登录状态已失效，请重新登录".to_string());
    }
    last_err = commerce_or_message(&resp_body, format!("修改密码失败（HTTP {status}）"));
    if !matches!(status, 404 | 405) || idx == 1 {
      return Err(last_err);
    }
  }
  Err(last_err)
}

#[allow(clippy::too_many_arguments)]
pub async fn auth_register_or_login(
  app: &AppHandle,
  base_url: &str,
  username: &str,
  password: &str,
  invite_code: Option<&str>,
  device_id: Option<&str>,
  is_register: bool,
  privacy_consent_version: Option<&str>,
  email: Option<&str>,
  nickname: Option<&str>,
  email_code: Option<&str>,
  totp_code: Option<&str>,
) -> Result<(String, SelfHostedAuthResult), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_user = username.trim();
  if clean_user.len() < 3 || clean_user.len() > 64 {
    return Err("用户名需为 3~64 个字符".to_string());
  }
  // New passwords need 8+ chars; legacy short passwords must still log in.
  let min_password_len = if is_register { 8 } else { 1 };
  if password.chars().count() < min_password_len || password.len() > 256 {
    return Err(if is_register {
      "密码长度需为 8~256 个字符".to_string()
    } else {
      "请输入登录密码".to_string()
    });
  }
  let endpoint = if is_register {
    format!("{clean_base}/v1/auth/register")
  } else {
    format!("{clean_base}/v1/auth/login")
  };
  let fallback_id = device_id.map(str::trim).unwrap_or("");
  let (resolved_device_id, resolved_device_name) =
    resolve_stable_device_identity(app, fallback_id).await;
  let mut body = json!({
    "username": clean_user,
    "password": password,
    "deviceName": resolved_device_name,
    "platform": crate::platform::current_platform_name(),
  });
  let effective_did = if resolved_device_id.trim().len() >= 8 {
    resolved_device_id.trim()
  } else {
    fallback_id
  };
  if effective_did.len() >= 8 {
    body["deviceId"] = Value::String(effective_did.to_string());
  }
  if is_register {
    if let Some(code) = invite_code.map(str::trim).filter(|s| !s.is_empty()) {
      body["inviteCode"] = Value::String(code.to_string());
    }
    if let Some(version) = privacy_consent_version
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      body["privacyConsentVersion"] = Value::String(version.to_string());
    }
    // Email verification registration fields; only sent when provided
    // so older/self-hosted servers without email support are unaffected.
    if let Some(email) = email.map(str::trim).filter(|s| !s.is_empty()) {
      body["email"] = Value::String(email.to_string());
    }
    if let Some(nickname) = nickname.map(str::trim).filter(|s| !s.is_empty()) {
      body["nickname"] = Value::String(nickname.to_string());
    }
    if let Some(code) = email_code.map(str::trim).filter(|s| !s.is_empty()) {
      body["emailCode"] = Value::String(code.to_string());
    }
  } else if let Some(code) = totp_code.map(str::trim).filter(|s| !s.is_empty()) {
    body["totpCode"] = Value::String(code.to_string());
  }
  let mut headers = HashMap::new();
  headers.insert(
    "Content-Type".to_string(),
    "application/json; charset=utf-8".to_string(),
  );
  let (status, resp_body) =
    cloud_http_request(app, "POST", &endpoint, headers, Some(body.to_string()), false).await?;
  let auth = finish_auth_response(
    status,
    &resp_body,
    clean_user,
    effective_did,
    if is_register { "注册" } else { "登录" },
    is_register,
  )?;
  Ok((clean_base, auth))
}

/// Shared register/login response handling, including the restricted
/// (trial-expired but token-carrying) session extraction.
fn finish_auth_response(
  status: u16,
  resp_body: &str,
  fallback_username: &str,
  fallback_device_id: &str,
  action_label: &str,
  is_register: bool,
) -> Result<SelfHostedAuthResult, String> {
  if !(200..300).contains(&status) {
    if !is_register && body_requires_totp(&resp_body) {
      return Err(TOTP_REQUIRED_ERROR.to_string());
    }
    if let Some(code) = error_code_of(&resp_body) {
      if code == "trial_expired" {
        if let Some(auth) = extract_restricted_auth(resp_body, fallback_username, fallback_device_id)
        {
          return Ok(auth);
        }
        return Err(commerce_error(&code, resp_body));
      }
      if code == "account_disabled" {
        return Err(commerce_error(&code, resp_body));
      }
    }
    return Err(parse_error_message(
      resp_body,
      format!("{action_label}失败（HTTP {status}）"),
    ));
  }
  if !is_register && body_requires_totp(&resp_body) {
    // Password accepted but a TOTP code is still required; never save
    // a session from this response, the UI resubmits with the code.
    return Err(TOTP_REQUIRED_ERROR.to_string());
  }
  let mut parsed: SelfHostedAuthResult = serde_json::from_str(&resp_body)
    .map_err(|_| "解析自建同步登录响应失败".to_string())?;
  parsed.normalize_times();
  if parsed.username.trim().is_empty() {
    parsed.username = fallback_username.to_string();
  }
  let effective = if parsed.effective_plan.trim().is_empty() {
    parsed.plan.as_str()
  } else {
    parsed.effective_plan.as_str()
  };
  if parsed.exempt != Some(true) && is_trial_expired(effective, parsed.trial_expires_at_ms) {
    parsed.restricted = true;
  }
  Ok(parsed)
}

pub fn validate_email_address(raw: &str) -> Result<String, String> {
  let email = raw.trim().to_string();
  let valid = email.len() <= 254
    && !email.contains(char::is_whitespace)
    && email
      .split_once('@')
      .is_some_and(|(local, domain)| {
        !local.is_empty()
          && domain.len() >= 3
          && domain.contains('.')
          && !domain.starts_with('.')
          && !domain.ends_with('.')
      });
  if valid {
    Ok(email)
  } else {
    Err("请输入正确的邮箱地址".to_string())
  }
}

fn validate_email_code(raw: &str) -> Result<String, String> {
  let code = raw.trim().to_string();
  if code.len() < 4 || code.len() > 10 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
    return Err("请输入邮箱验证码".to_string());
  }
  Ok(code)
}

/// Result of POST /v1/auth/email/code. Cooldown/expiry are best-effort:
/// servers may omit them, the UI then falls back to a 60s countdown.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailCodeResult {
  #[serde(default)]
  pub cooldown_seconds: u64,
  #[serde(default)]
  pub expires_in_seconds: u64,
}

fn pick_u64_field(val: &Value, keys: &[&str]) -> u64 {
  for key in keys {
    if let Some(n) = val.get(*key).and_then(|v| v.as_u64()) {
      if n > 0 {
        return n;
      }
    }
    if let Some(n) = val
      .get(*key)
      .and_then(|v| v.as_str())
      .and_then(|s| s.trim().parse::<u64>().ok())
    {
      if n > 0 {
        return n;
      }
    }
  }
  0
}

/// POST /v1/auth/email/code { email, purpose: register|login|bind }.
/// The bind purpose is authenticated; register/login send no token.
pub async fn send_email_code(
  app: &AppHandle,
  base_url: &str,
  email: &str,
  purpose: &str,
  token: Option<&str>,
) -> Result<EmailCodeResult, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_email = validate_email_address(email)?;
  let clean_purpose = purpose.trim().to_ascii_lowercase();
  if !matches!(clean_purpose.as_str(), "register" | "login" | "bind") {
    return Err("验证码用途无效".to_string());
  }
  let url = format!("{clean_base}/v1/auth/email/code");
  let mut headers = HashMap::new();
  headers.insert(
    "Content-Type".to_string(),
    "application/json; charset=utf-8".to_string(),
  );
  if clean_purpose == "bind" {
    if let Some(tok) = token.map(str::trim).filter(|t| !t.is_empty()) {
      if tok.contains('\r') || tok.contains('\n') {
        return Err("登录状态已失效，请重新登录".to_string());
      }
      headers.insert("Authorization".to_string(), format!("Bearer {tok}"));
    }
  }
  let body = json!({ "email": clean_email, "purpose": clean_purpose });
  let (status, resp_body) =
    cloud_http_request(app, "POST", &url, headers, Some(body.to_string()), false).await?;
  if status == 401 && clean_purpose == "bind" {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(
      &resp_body,
      format!("发送验证码失败（HTTP {status}）"),
    ));
  }
  let val: Value = serde_json::from_str(&resp_body).unwrap_or(Value::Null);
  Ok(EmailCodeResult {
    cooldown_seconds: pick_u64_field(
      &val,
      &["cooldownSeconds", "retryAfterSeconds", "resendAfterSeconds"],
    ),
    expires_in_seconds: pick_u64_field(&val, &["expiresInSeconds", "expireSeconds", "ttlSeconds"]),
  })
}

/// POST /v1/auth/email/login { email, code, deviceId?, deviceName,
/// platform } — same device fields as password login.
pub async fn login_email_code(
  app: &AppHandle,
  base_url: &str,
  email: &str,
  code: &str,
  device_id: Option<&str>,
) -> Result<(String, SelfHostedAuthResult), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_email = validate_email_address(email)?;
  let clean_code = validate_email_code(code)?;
  let endpoint = format!("{clean_base}/v1/auth/email/login");
  let fallback_id = device_id.map(str::trim).unwrap_or("");
  let (resolved_device_id, resolved_device_name) =
    resolve_stable_device_identity(app, fallback_id).await;
  let mut body = json!({
    "email": clean_email,
    "code": clean_code,
    "deviceName": resolved_device_name,
    "platform": crate::platform::current_platform_name(),
  });
  let effective_did = if resolved_device_id.trim().len() >= 8 {
    resolved_device_id.trim()
  } else {
    fallback_id
  };
  if effective_did.len() >= 8 {
    body["deviceId"] = Value::String(effective_did.to_string());
  }
  let mut headers = HashMap::new();
  headers.insert(
    "Content-Type".to_string(),
    "application/json; charset=utf-8".to_string(),
  );
  let (status, resp_body) =
    cloud_http_request(app, "POST", &endpoint, headers, Some(body.to_string()), false).await?;
  let auth = finish_auth_response(status, &resp_body, &clean_email, effective_did, "登录", false)?;
  Ok((clean_base, auth))
}

/// POST /v1/auth/email/bind { email, code } (authenticated). Returns the
/// updated profile when the server sends one; a bare success body yields
/// a profile carrying just the bound email.
pub async fn bind_email(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  email: &str,
  code: &str,
) -> Result<SelfHostedProfileResponse, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_email = validate_email_address(email)?;
  let clean_code = validate_email_code(code)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/email/bind");
  let body = json!({ "email": clean_email, "code": clean_code });
  let (status, resp_body) =
    cloud_http_request(app, "POST", &url, headers, Some(body.to_string()), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(
      &resp_body,
      format!("绑定邮箱失败（HTTP {status}）"),
    ));
  }
  if let Ok(val) = serde_json::from_str::<Value>(&resp_body) {
    for key in ["user", "profile", "account", "data"] {
      if let Some(inner) = val.get(key).filter(|v| v.is_object()) {
        if let Ok(mut parsed) =
          serde_json::from_value::<SelfHostedProfileResponse>(inner.clone())
        {
          parsed.normalize_times();
          if parsed.email.is_none() {
            parsed.email = Some(clean_email.clone());
          }
          return Ok(parsed);
        }
      }
    }
    if let Ok(mut parsed) = serde_json::from_value::<SelfHostedProfileResponse>(val) {
      parsed.normalize_times();
      if parsed.email.is_none() {
        parsed.email = Some(clean_email.clone());
      }
      return Ok(parsed);
    }
  }
  Ok(SelfHostedProfileResponse {
    email: Some(clean_email),
    ..Default::default()
  })
}

pub async fn list_devices_with_profile(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<SelfHostedDevicesResponse, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/auth/devices");
  let (status, body) = cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(commerce_or_message(&body, "当前账号操作未获授权（HTTP 403）".to_string()));
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(&body, format!("获取设备列表失败（HTTP {status}）")));
  }
  let mut parsed = serde_json::from_str::<SelfHostedDevicesResponse>(&body)
    .map_err(|_| "解析账号与设备列表响应失败".to_string())?;
  parsed.normalize_times();
  Ok(parsed)
}

pub async fn list_devices(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<Vec<SelfHostedDeviceInfo>, String> {
  Ok(list_devices_with_profile(app, base_url, token).await?.devices)
}

/// GET /v1/auth/profile. Older servers without the endpoint yield the
/// PROFILE_NOT_FOUND sentinel so callers can fall back to the devices call.
pub const PROFILE_NOT_FOUND: &str = "PROFILE_NOT_FOUND";

pub async fn fetch_profile(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<SelfHostedProfileResponse, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/auth/profile");
  let (status, body) = cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 404 {
    return Err(PROFILE_NOT_FOUND.to_string());
  }
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(&body, format!("获取账号状态失败（HTTP {status}）")));
  }
  // Profile may be wrapped as { user: {...} } / { profile: {...} }.
  if let Ok(val) = serde_json::from_str::<Value>(&body) {
    for key in ["user", "profile", "account", "data"] {
      if let Some(inner) = val.get(key).filter(|v| v.is_object()) {
        if let Ok(mut parsed) = serde_json::from_value::<SelfHostedProfileResponse>(inner.clone()) {
          parsed.normalize_times();
          if !parsed.plan.trim().is_empty() || !parsed.username.trim().is_empty() {
            return Ok(parsed);
          }
        }
      }
    }
  }
  let mut parsed = serde_json::from_str::<SelfHostedProfileResponse>(&body)
    .map_err(|_| "解析账号状态响应失败".to_string())?;
  parsed.normalize_times();
  Ok(parsed)
}

/// PUT /v1/auth/profile { nickname }. Returns the updated profile.
pub async fn update_nickname(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  nickname: &str,
) -> Result<SelfHostedProfileResponse, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/profile");
  let body = json!({ "nickname": nickname }).to_string();
  let (status, resp_body) =
    cloud_http_request(app, "PUT", &url, headers, Some(body), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(
      &resp_body,
      format!("修改昵称失败（HTTP {status}）"),
    ));
  }
  profile_from_body(&resp_body).ok_or_else(|| "解析昵称修改响应失败".to_string())
}

fn pay_headers(token: &str, json_body: bool) -> HashMap<String, String> {
  let mut headers = HashMap::new();
  let tok = token.trim();
  if !tok.is_empty() && !tok.contains('\r') && !tok.contains('\n') {
    headers.insert("Authorization".to_string(), format!("Bearer {tok}"));
  }
  if json_body {
    headers.insert(
      "Content-Type".to_string(),
      "application/json; charset=utf-8".to_string(),
    );
  }
  headers
}

pub async fn pay_config(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<PayConfigInfo, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let url = format!("{clean_base}/v1/pay/config");
  let (status, body) =
    cloud_http_request(app, "GET", &url, pay_headers(token, false), None, false).await?;
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(&body, format!("获取支付配置失败（HTTP {status}）")));
  }
  serde_json::from_str::<PayConfigInfo>(&body).map_err(|_| "解析支付配置响应失败".to_string())
}

pub async fn app_version(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<AppVersionInfo, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let url = format!("{clean_base}/v1/app/version");
  let (status, body) =
    cloud_http_request(app, "GET", &url, pay_headers(token, false), None, false).await?;
  if !(200..300).contains(&status) {
    return Err(format!("检查更新失败（HTTP {status}）"));
  }
  serde_json::from_str::<AppVersionInfo>(&body).map_err(|_| "解析更新信息失败".to_string())
}

pub async fn pay_create_order(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  method: &str,
) -> Result<PayOrderInfo, String> {
  let clean_method = method.trim().to_ascii_lowercase();
  if !matches!(clean_method.as_str(), "wxpay" | "alipay" | "ecny" | "usdt") {
    return Err("支付方式无效".to_string());
  }
  if token.trim().is_empty() {
    return Err("请先登录账号后再开通服务".to_string());
  }
  let clean_base = normalize_self_hosted_url(base_url)?;
  let url = format!("{clean_base}/v1/pay/orders");
  let payload = json!({ "method": clean_method }).to_string();
  let (status, body) =
    cloud_http_request(app, "POST", &url, pay_headers(token, true), Some(payload), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(&body, format!("创建支付订单失败（HTTP {status}）")));
  }
  let order: PayOrderInfo =
    serde_json::from_str(&body).map_err(|_| "解析支付订单响应失败".to_string())?;
  if order.order_id.trim().is_empty() {
    return Err("支付订单号为空".to_string());
  }
  let pay_url = order.pay_url.trim();
  if !(pay_url.starts_with("https://") || pay_url.starts_with("http://")) {
    return Err("收银台地址无效".to_string());
  }
  Ok(order)
}

pub async fn pay_order_status(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  order_id: &str,
) -> Result<PayOrderStatusInfo, String> {
  let clean_id = order_id.trim();
  if clean_id.is_empty()
    || clean_id.len() > 128
    || !clean_id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
  {
    return Err("订单号无效".to_string());
  }
  if token.trim().is_empty() {
    return Err("请先登录账号后再开通服务".to_string());
  }
  let clean_base = normalize_self_hosted_url(base_url)?;
  let url = format!("{clean_base}/v1/pay/orders/{clean_id}");
  let (status, body) =
    cloud_http_request(app, "GET", &url, pay_headers(token, false), None, false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(commerce_or_message(&body, format!("查询支付状态失败（HTTP {status}）")));
  }
  serde_json::from_str::<PayOrderStatusInfo>(&body)
    .map_err(|_| "解析支付状态响应失败".to_string())
}

pub async fn upload_avatar(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  avatar_url: &str,
) -> Result<Option<String>, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_avatar = avatar_url.trim();
  if !clean_avatar.is_empty()
    && (clean_avatar.len() > 256 * 1024
      || !["data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,"]
        .iter()
        .any(|p| clean_avatar.starts_with(p)))
  {
    return Err("头像图片无效或过大（上限 256KB）".to_string());
  }
  let url = format!("{clean_base}/v1/auth/avatar");
  let (status, body) = if clean_avatar.is_empty() {
    let headers = bearer_headers(token, false)?;
    cloud_http_request(app, "DELETE", &url, headers, None, false).await?
  } else {
    let headers = bearer_headers(token, true)?;
    let payload = json!({ "avatarUrl": clean_avatar }).to_string();
    cloud_http_request(app, "PUT", &url, headers, Some(payload), false).await?
  };
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("上传头像失败（HTTP {status}）"),
    ));
  }
  let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
  Ok(
    parsed
      .get("avatarUrl")
      .and_then(|v| v.as_str())
      .map(|v| v.to_string())
      .filter(|v| !v.trim().is_empty()),
  )
}

pub async fn submit_feedback(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  contact: &str,
  content: &str,
  client_version: &str,
) -> Result<(), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_contact = contact.trim();
  if clean_contact.chars().count() > 128 {
    return Err("联系方式不能超过 128 字".to_string());
  }
  let clean_content = content.trim();
  if clean_content.is_empty() {
    return Err("请填写意见内容".to_string());
  }
  if clean_content.chars().count() > 2000 {
    return Err("意见内容不能超过 2000 字".to_string());
  }
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/feedback");
  let payload = json!({
    "contact": clean_contact,
    "content": clean_content,
    "clientVersion": client_version.trim(),
  })
  .to_string();
  let (status, body) =
    cloud_http_request(app, "POST", &url, headers, Some(payload), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if status == 429 {
    return Err(parse_error_message(
      &body,
      "提交太频繁，请稍后再试".to_string(),
    ));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("提交意见反馈失败（HTTP {status}）"),
    ));
  }
  let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
  if parsed.get("ok").and_then(|v| v.as_bool()) == Some(false) {
    return Err(parse_error_message(
      &body,
      format!("提交意见反馈失败（HTTP {status}）"),
    ));
  }
  Ok(())
}

/// One-time token for the web user center (POST /v1/auth/web-session).
/// The server may answer `{ token, expiresAtMs }` or `{ webCenterToken }`;
/// both shapes are normalized here and `serverUrl` tells the UI which
/// origin to open (`<serverUrl>/account#token=...`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebCenterTokenResult {
  pub server_url: String,
  #[serde(default)]
  pub token: String,
  #[serde(default)]
  pub web_center_token: String,
  #[serde(default)]
  pub expires_at_ms: u64,
}

pub async fn web_center_token(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<WebCenterTokenResult, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  if token.trim().is_empty() {
    return Err("请先登录智能组织引擎账号".to_string());
  }
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/web-session");
  let payload = json!({}).to_string();
  let (status, body) =
    cloud_http_request(app, "POST", &url, headers, Some(payload), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("打开用户中心失败（HTTP {status}）"),
    ));
  }
  let parsed: Value = serde_json::from_str(&body)
    .map_err(|_| "解析用户中心响应失败".to_string())?;
  // Token may sit at the top level or nested under data/result.
  let mut scopes: Vec<&Value> = vec![&parsed];
  for key in ["data", "result"] {
    if let Some(inner) = parsed.get(key).filter(|v| v.is_object()) {
      scopes.push(inner);
    }
  }
  let mut one_time = String::new();
  let mut expires_at_ms = 0u64;
  for scope in &scopes {
    if one_time.is_empty() {
      for key in ["code", "token", "webCenterToken"] {
        if let Some(v) = scope
          .get(key)
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|v| !v.is_empty())
        {
          one_time = v.to_string();
          break;
        }
      }
    }
    if expires_at_ms == 0 {
      expires_at_ms = pick_u64_field(scope, &["expiresAtMs", "expires_at_ms"]);
    }
  }
  if one_time.is_empty() {
    return Err("服务器未返回用户中心令牌".to_string());
  }
  Ok(WebCenterTokenResult {
    server_url: clean_base,
    token: one_time.clone(),
    web_center_token: one_time,
    expires_at_ms,
  })
}

fn totp_unavailable(status: u16, body: &str) -> bool {
  if status == 404 {
    return true;
  }
  matches!(
    error_code_of(body).as_deref(),
    Some(
      "totp_not_available"
        | "totp_disabled"
        | "feature_disabled"
        | "not_available"
        | "not_found"
    )
  )
}

/// GET /v1/auth/totp/status. Instances without TOTP (commercial) answer
/// 404 / a feature-disabled code, reported as `available: false` so the
/// client hides the binding entry entirely instead of erroring.
pub async fn totp_status(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<TotpStatus, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/auth/totp/status");
  let (status, body) = cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if totp_unavailable(status, &body) {
    return Ok(TotpStatus {
      available: false,
      enabled: false,
    });
  }
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("获取二次验证状态失败（HTTP {status}）"),
    ));
  }
  parse_totp_status(&body).ok_or_else(|| "解析二次验证状态响应失败".to_string())
}

/// POST /v1/auth/totp/setup: start binding, returns the secret, the
/// otpauth:// URL and one-time recovery codes for the authenticator app.
pub async fn totp_setup(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<TotpSetup, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/totp/setup");
  let (status, body) =
    cloud_http_request(app, "POST", &url, headers, Some("{}".to_string()), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("生成二次验证密钥失败（HTTP {status}）"),
    ));
  }
  // Tolerate a wrapped { data: {...} } setup payload.
  if let Ok(val) = serde_json::from_str::<Value>(&body) {
    for key in ["data", "totp"] {
      if let Some(inner) = val.get(key).filter(|v| v.is_object()) {
        if let Ok(setup) = serde_json::from_value::<TotpSetup>(inner.clone()) {
          if !setup.secret.trim().is_empty() {
            return Ok(setup);
          }
        }
      }
    }
  }
  let setup: TotpSetup =
    serde_json::from_str(&body).map_err(|_| "解析二次验证密钥响应失败".to_string())?;
  if setup.secret.trim().is_empty() {
    return Err("服务器未返回二次验证密钥".to_string());
  }
  Ok(setup)
}

fn clean_totp_code(raw: &str) -> Result<String, String> {
  let code: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
  if code.len() < 6 || code.len() > 16 || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
    return Err("请输入验证器中的 6 位动态码".to_string());
  }
  Ok(code)
}

/// POST /v1/auth/totp/enable {code}: confirm binding with a live code.
pub async fn totp_enable(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  code: &str,
) -> Result<TotpStatus, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let code = clean_totp_code(code)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/totp/enable");
  let payload = json!({ "code": code }).to_string();
  let (status, body) =
    cloud_http_request(app, "POST", &url, headers, Some(payload), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("开启二次验证失败（HTTP {status}）"),
    ));
  }
  Ok(parse_totp_status(&body).unwrap_or(TotpStatus {
    available: true,
    enabled: true,
  }))
}

/// POST /v1/auth/totp/disable {password, code}: unbind, re-checking both
/// the account password and a current dynamic (or recovery) code.
pub async fn totp_disable(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  password: &str,
  code: &str,
) -> Result<TotpStatus, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  if password.is_empty() {
    return Err("请输入账号登录密码".to_string());
  }
  let code = clean_totp_code(code)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/totp/disable");
  let payload = json!({ "password": password, "code": code }).to_string();
  let (status, body) =
    cloud_http_request(app, "POST", &url, headers, Some(payload), false).await?;
  if status == 401 {
    return Err("登录状态已失效，请重新登录".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("关闭二次验证失败（HTTP {status}）"),
    ));
  }
  Ok(parse_totp_status(&body).unwrap_or(TotpStatus {
    available: true,
    enabled: false,
  }))
}

/// Irreversible account deletion: POST /v1/auth/delete-account with the
/// bearer token plus a password re-check. Server cascade-deletes the
/// account and cloud data and anonymizes orders.
pub async fn delete_account(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  password: &str,
) -> Result<(), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  if password.is_empty() {
    return Err("请输入密码确认注销".to_string());
  }
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/auth/delete-account");
  let payload = json!({ "password": password }).to_string();
  let (status, body) =
    cloud_http_request(app, "POST", &url, headers, Some(payload), false).await?;
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("注销账号失败（HTTP {status}）"),
    ));
  }
  Ok(())
}

pub async fn revoke_device(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  device_id: &str,
) -> Result<(), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_id = device_id.trim();
  if clean_id.is_empty()
    || !clean_id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
  {
    return Err("目标设备 ID 无效".to_string());
  }
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/auth/devices/{clean_id}");
  let (status, body) = cloud_http_request(app, "DELETE", &url, headers, None, false).await?;
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&body, format!("下线设备失败（HTTP {status}）")));
  }
  Ok(())
}

pub async fn logout(app: &AppHandle, base_url: &str, token: &str) -> Result<(), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/auth/logout");
  let _ = cloud_http_request(app, "POST", &url, headers, None, false).await;
  Ok(())
}

pub async fn test_connection(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<CloudSyncTestResult, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let health_url = format!("{clean_base}/health");
  let (h_status, h_body) =
    cloud_http_request(app, "GET", &health_url, HashMap::new(), None, false).await?;
  if !(200..300).contains(&h_status) {
    return Err(format!("自建同步服务不可达（HTTP {h_status}）"));
  }
  let health_val = serde_json::from_str::<Value>(&h_body).ok();
  if token.trim().is_empty() {
    let reg_open = health_val
      .as_ref()
      .and_then(|v| v.get("registrationOpen").and_then(|b| b.as_bool()))
      .unwrap_or(false);
    let hint = if reg_open {
      "自建同步服务连通，尚未登录（当前开放注册，请先注册或登录账号）"
    } else {
      "自建同步服务连通，尚未登录（请用已有账号密码登录）"
    };
    return Ok(CloudSyncTestResult {
      ok: true,
      remote_url: clean_base,
      file_exists: false,
      resolved_gist_id: None,
      message: hint.to_string(),
    });
  }

  let headers = bearer_headers(token, false)?;
  let snap_url = format!("{clean_base}/v1/snapshot");
  let (status, body) = cloud_http_request(app, "GET", &snap_url, headers, None, false).await?;
  if status == 401 {
    return Err("自建同步登录已失效或被下线，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&body, "当前账号无权访问云端同步服务（HTTP 403）".to_string()));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&body, format!("测试自建同步失败（HTTP {status}）")));
  }
  let val = serde_json::from_str::<Value>(&body).ok();
  let exists = val
    .as_ref()
    .and_then(|v| v.get("exists").and_then(|b| b.as_bool()))
    .unwrap_or(false);
  let rev = val
    .as_ref()
    .and_then(|v| v.get("revision").and_then(|r| r.as_u64()))
    .unwrap_or(0);
  Ok(CloudSyncTestResult {
    ok: true,
    remote_url: clean_base,
    file_exists: exists,
    resolved_gist_id: None,
    message: if exists {
      format!("自建同步连接成功，云端已有快照（版本 #{rev}）")
    } else {
      "自建同步账号已就绪（尚无快照，上传后将自动同步）".to_string()
    },
  })
}

pub async fn push_snapshot(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  encrypted_json: &str,
  expected_revision: Option<u64>,
) -> Result<String, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/snapshot");
  // Build the JSON body directly: routing a multi-MB envelope
  // through a serde_json::Value copies it twice more.
  let mut req_body = String::with_capacity(encrypted_json.len() + 64);
  req_body.push_str("{\"payload\":");
  req_body.push_str(
    &serde_json::to_string(encrypted_json).map_err(|e| format!("编码快照请求失败: {e}"))?,
  );
  if let Some(rev) = expected_revision {
    req_body.push_str(&format!(",\"expectedRevision\":{rev}"));
  }
  req_body.push('}');
  let (status, body) =
    cloud_http_request(app, "PUT", &url, headers, Some(req_body), false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&body, "上传快照未获授权（HTTP 403）".to_string()));
  }
  if status == 409 {
    return Err("云端快照已被其他设备更新，请先拉取一次再上传".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&body, format!("上传快照到自建服务失败（HTTP {status}）")));
  }
  Ok(clean_base)
}

/// Parse a GET /v1/snapshot body into (payload, revision). The
/// revision feeds the optimistic-lock `expectedRevision` on the
/// next PUT; absent on old servers, hence Option.
pub fn parse_snapshot_response(body: &str) -> Result<(String, Option<u64>), String> {
  #[derive(Deserialize)]
  #[serde(rename_all = "camelCase")]
  struct SnapResp {
    #[serde(default)]
    exists: bool,
    #[serde(default)]
    payload: String,
    #[serde(default)]
    revision: Option<u64>,
  }
  let parsed: SnapResp =
    serde_json::from_str(body).map_err(|_| "解析自建服务快照失败".to_string())?;
  let trimmed = parsed.payload.trim().to_string();
  if !parsed.exists || trimmed.is_empty() {
    return Err("自建同步服务尚无云端快照".to_string());
  }
  if trimmed.len() > MAX_SYNC_BODY_BYTES {
    return Err("自建同步快照体积超出限制".to_string());
  }
  Ok((trimmed, parsed.revision))
}

pub async fn pull_snapshot(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<(String, Option<u64>), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/snapshot");
  let (status, body) = cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&body, "拉取快照未获授权（HTTP 403）".to_string()));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&body, format!("从自建服务拉取快照失败（HTTP {status}）")));
  }
  parse_snapshot_response(&body)
}

pub async fn push_single_event(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  passphrase: &str,
  event_id: &str,
  kind: &str,
  entity_id: &str,
  payload: &SyncEventPayload,
) -> Result<u64, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, true)?;
  let ciphertext =
    crate::sync_bundle::encrypt_sync_event_json(payload, passphrase, EVENT_SCOPE_DEFAULT)?;
  let url = format!("{clean_base}/v1/events");
  let body = json!({
    "events": [{
      "eventId": event_id,
      "kind": kind,
      "entityId": entity_id,
      "ciphertext": ciphertext,
    }]
  })
  .to_string();
  let (status, resp_body) =
    cloud_http_request(app, "POST", &url, headers, Some(body), false).await?;
  if status == 401 {
    return Err("自建同步登录已失效".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&resp_body, "当前增量事件未获服务端授权（HTTP 403）".to_string()));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&resp_body, format!("推送增量事件失败（HTTP {status}）")));
  }
  let latest_seq = serde_json::from_str::<Value>(&resp_body)
    .ok()
    .and_then(|v| v.get("latestSeq").and_then(|n| n.as_u64()))
    .unwrap_or(0);
  Ok(latest_seq)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullEventsResult {
  #[serde(default)]
  pub latest_seq: u64,
  #[serde(default)]
  pub has_more: bool,
  #[serde(default)]
  pub events: Vec<SelfHostedEventEnvelope>,
}

pub async fn pull_events(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  since_seq: u64,
  limit: usize,
) -> Result<PullEventsResult, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!(
    "{clean_base}/v1/events?since={since_seq}&limit={}",
    limit.clamp(1, 200)
  );
  let (status, body) = cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&body, "拉取增量事件未获授权（HTTP 403）".to_string()));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&body, format!("拉取增量事件失败（HTTP {status}）")));
  }
  serde_json::from_str::<PullEventsResult>(&body)
    .map_err(|_| "解析自建服务增量事件失败".to_string())
}

pub fn decrypt_event_payload(
  ciphertext: &str,
  passphrase: &str,
) -> Result<SyncEventPayload, String> {
  crate::sync_bundle::decrypt_sync_event_json(ciphertext, passphrase, EVENT_SCOPE_DEFAULT)
}

fn validate_blob_sha256_hex(raw: &str) -> Result<String, String> {
  let clean = raw.trim().to_ascii_lowercase();
  if clean.len() != 64 || !clean.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
    return Err("同步附件 SHA-256 标识无效".to_string());
  }
  Ok(clean)
}

pub async fn upload_encrypted_blob(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  passphrase: &str,
  plaintext: &[u8],
) -> Result<String, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let (sha256, envelope_json) =
    crate::sync_bundle::encrypt_sync_blob_envelope(plaintext, passphrase, EVENT_SCOPE_DEFAULT)?;
  let head_headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/blobs/{sha256}");
  if let Ok((head_status, _)) = cloud_http_request(app, "HEAD", &url, head_headers, None, false).await {
    if head_status == 200 {
      return Ok(sha256);
    }
  }
  let mut put_headers = bearer_headers(token, false)?;
  put_headers.insert(
    "Content-Type".to_string(),
    "application/octet-stream".to_string(),
  );
  let (status, resp_body) =
    cloud_http_request(app, "PUT", &url, put_headers, Some(envelope_json), false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&resp_body, "上传加密附件未获授权（HTTP 403）".to_string()));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&resp_body, format!("上传加密附件失败（HTTP {status}）")));
  }
  Ok(sha256)
}

pub async fn download_encrypted_blob(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  passphrase: &str,
  sha256: &str,
) -> Result<Vec<u8>, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_hash = validate_blob_sha256_hex(sha256)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/blobs/{clean_hash}");
  let (status, resp_body) =
    cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(&resp_body, "下载加密附件未获授权（HTTP 403）".to_string()));
  }
  if status == 404 {
    return Err("云端暂未同步该附件（请先在原设备上传同步）".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(&resp_body, format!("下载加密附件失败（HTTP {status}）")));
  }
  let actual = crate::sync_bundle::sha256_hex_bytes(resp_body.as_bytes());
  if actual != clean_hash {
    return Err("同步附件哈希校验失败".to_string());
  }
  crate::sync_bundle::decrypt_sync_blob_envelope(&resp_body, passphrase, EVENT_SCOPE_DEFAULT)
}

// ---------------------------------------------------------------------------
// Dual-bundle (core + large) server feature: probe + manifest + chunks.
// Contract with the sync server:
//   GET  /health                         -> features.snapshotLargeV1
//   PUT  /v1/snapshot/large              -> { manifest, expectedRevision }
//                                           commit (publish point, 409 on race)
//   GET  /v1/snapshot/large              -> { exists, revision, manifest }
//   HEAD/PUT/GET /v1/blobs/:sha256       -> encrypted chunk envelopes (existing)
// Parsing is tolerant about the exact feature spelling so the
// client and server can land independently.
// ---------------------------------------------------------------------------

pub fn parse_dual_bundle_feature(body: &str) -> bool {
  let Ok(val) = serde_json::from_str::<Value>(body) else {
    return false;
  };
  fn name_matches(name: &str) -> bool {
    let normalized: String = name
      .trim()
      .to_ascii_lowercase()
      .chars()
      .filter(|c| c.is_ascii_alphanumeric())
      .collect();
    matches!(
      normalized.as_str(),
      "dualbundle" | "dualbundlev1" | "largesnapshot" | "largesnapshotv1" | "snapshotlargev1" | "splitbundle"
    )
  }
  fn value_matches(v: &Value) -> bool {
    match v {
      Value::Bool(b) => *b,
      Value::String(s) => name_matches(s),
      Value::Array(items) => items.iter().any(value_matches),
      Value::Object(map) => map
        .iter()
        .any(|(k, v)| name_matches(k) && value_matches(v)),
      _ => false,
    }
  }
  for key in ["features", "capabilities", "dualBundle", "dual_bundle"] {
    if let Some(v) = val.get(key) {
      if value_matches(v) {
        return true;
      }
      // {"dualBundle": true} handled above; a features object
      // like {"dualBundleV1": true} too.
      if let Value::Object(map) = v {
        if map.iter().any(|(k, v)| name_matches(k) && v.as_bool() == Some(true)) {
          return true;
        }
      }
    }
  }
  false
}

/// Probe GET /health for the dual-bundle feature. Any failure
/// (old server, network) reads as "not supported" so push
/// falls back to the legacy single bundle / core-only path
/// instead of failing the account sync.
pub async fn dual_bundle_supported(app: &AppHandle, base_url: &str) -> bool {
  let Ok(clean_base) = normalize_self_hosted_url(base_url) else {
    return false;
  };
  let url = format!("{clean_base}/health");
  match cloud_http_request(app, "GET", &url, HashMap::new(), None, false).await {
    Ok((status, body)) if (200..300).contains(&status) => {
      parse_dual_bundle_feature(&body)
    }
    _ => false,
  }
}

pub async fn push_large_manifest(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  manifest: &crate::sync_bundle::LargeSnapshotManifest,
  expected_revision: u64,
) -> Result<(), String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, true)?;
  let url = format!("{clean_base}/v1/snapshot/large");
  let body = json!({
    "manifest": {
      "chunkSha256s": manifest.chunk_sha256s,
      "totalBytes": manifest.total_bytes,
      "sha256": manifest.sha256,
      "exportedAtMs": manifest.exported_at_ms,
    },
    "expectedRevision": expected_revision,
  })
  .to_string();
  let (status, resp_body) =
    cloud_http_request(app, "PUT", &url, headers, Some(body), false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(
      &resp_body,
      "提交消息同步清单未获授权（HTTP 403）".to_string(),
    ));
  }
  if status == 409 {
    return Err(
      "云端消息包已被其他设备更新（revision_conflict），消息待重试".to_string(),
    );
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &resp_body,
      format!("提交消息同步清单失败（HTTP {status}）"),
    ));
  }
  Ok(())
}

pub fn parse_large_manifest_response(
  body: &str,
) -> Result<Option<crate::sync_bundle::LargeSnapshotManifest>, String> {
  let val: Value =
    serde_json::from_str(body).map_err(|_| "解析消息同步清单失败".to_string())?;
  if val.get("exists").and_then(|v| v.as_bool()) == Some(false) {
    return Ok(None);
  }
  let manifest_val = match val.get("manifest") {
    Some(Value::Null) => return Ok(None),
    Some(m) => m.clone(),
    None => val.clone(),
  };
  let mut manifest: crate::sync_bundle::LargeSnapshotManifest =
    serde_json::from_value(manifest_val).map_err(|_| "解析消息同步清单失败".to_string())?;
  manifest.revision = val.get("revision").and_then(|v| v.as_u64());
  manifest.validate()?;
  Ok(Some(manifest))
}

/// Ok(None) = server has no large manifest yet (first dual
/// push has not committed, or legacy-only history).
pub async fn pull_large_manifest(
  app: &AppHandle,
  base_url: &str,
  token: &str,
) -> Result<Option<crate::sync_bundle::LargeSnapshotManifest>, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/snapshot/large");
  let (status, body) = cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 404 {
    return Ok(None);
  }
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(
      &body,
      "拉取消息同步清单未获授权（HTTP 403）".to_string(),
    ));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &body,
      format!("拉取消息同步清单失败（HTTP {status}）"),
    ));
  }
  parse_large_manifest_response(&body)
}

/// Upload one already-encrypted blob envelope with HEAD dedup.
/// Returns true when bytes were actually PUT.
pub async fn upload_blob_envelope(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  sha256: &str,
  envelope_json: String,
) -> Result<bool, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_hash = validate_blob_sha256_hex(sha256)?;
  let url = format!("{clean_base}/v1/blobs/{clean_hash}");
  let head_headers = bearer_headers(token, false)?;
  if let Ok((head_status, _)) =
    cloud_http_request(app, "HEAD", &url, head_headers, None, false).await
  {
    if head_status == 200 {
      return Ok(false);
    }
  }
  let mut put_headers = bearer_headers(token, false)?;
  put_headers.insert(
    "Content-Type".to_string(),
    "application/octet-stream".to_string(),
  );
  // Server GC only collects snapshot-chunk blobs; media blobs
  // (no header) are retained forever.
  put_headers.insert("X-Blob-Kind".to_string(), "snapshot-chunk".to_string());
  let (status, resp_body) =
    cloud_http_request(app, "PUT", &url, put_headers, Some(envelope_json), false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(
      &resp_body,
      "上传加密分片未获授权（HTTP 403）".to_string(),
    ));
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &resp_body,
      format!("上传加密分片失败（HTTP {status}）"),
    ));
  }
  Ok(true)
}

/// Download one encrypted blob envelope and verify its hash.
pub async fn download_blob_envelope(
  app: &AppHandle,
  base_url: &str,
  token: &str,
  sha256: &str,
) -> Result<String, String> {
  let clean_base = normalize_self_hosted_url(base_url)?;
  let clean_hash = validate_blob_sha256_hex(sha256)?;
  let headers = bearer_headers(token, false)?;
  let url = format!("{clean_base}/v1/blobs/{clean_hash}");
  let (status, resp_body) =
    cloud_http_request(app, "GET", &url, headers, None, false).await?;
  if status == 401 {
    return Err("自建同步登录已失效，请重新登录".to_string());
  }
  if status == 403 {
    return Err(parse_error_message(
      &resp_body,
      "下载加密分片未获授权（HTTP 403）".to_string(),
    ));
  }
  if status == 404 {
    return Err("云端缺少消息同步分片（请在原设备重新同步）".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(parse_error_message(
      &resp_body,
      format!("下载加密分片失败（HTTP {status}）"),
    ));
  }
  let actual = crate::sync_bundle::sha256_hex_bytes(resp_body.as_bytes());
  if actual != clean_hash {
    return Err("消息同步分片哈希校验失败".to_string());
  }
  Ok(resp_body)
}

pub struct SelfHostedRealtimeRuntime {
  stop_tx: watch::Sender<u64>,
  generation: AtomicU64,
  status: StdMutex<SelfHostedSyncStatus>,
}

impl SelfHostedRealtimeRuntime {
  pub fn new() -> Arc<Self> {
    let (stop_tx, _) = watch::channel(0u64);
    Arc::new(Self {
      stop_tx,
      generation: AtomicU64::new(0),
      status: StdMutex::new(SelfHostedSyncStatus::default()),
    })
  }

  pub fn status(&self) -> SelfHostedSyncStatus {
    self
      .status
      .lock()
      .map(|g| g.clone())
      .unwrap_or_default()
  }

  fn set_status(&self, next: SelfHostedSyncStatus) {
    if let Ok(mut g) = self.status.lock() {
      *g = next;
    }
  }

  fn update_status<F: FnOnce(&mut SelfHostedSyncStatus)>(&self, gen_id: u64, f: F) {
    if self.generation.load(Ordering::SeqCst) != gen_id {
      return;
    }
    if let Ok(mut g) = self.status.lock() {
      f(&mut g);
    }
  }

  pub fn stop(&self) {
    let next = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = self.stop_tx.send(next);
    self.set_status(SelfHostedSyncStatus::default());
  }

  pub fn advance_seq(&self, seq: u64) {
    if seq == 0 {
      return;
    }
    if let Ok(mut g) = self.status.lock() {
      if seq > g.latest_seq {
        g.latest_seq = seq;
      }
    }
  }

  pub fn sync_with_config(
    self: &Arc<Self>,
    mgr: Arc<SessionManager>,
    app: AppHandle,
    cfg: WebDavConfig,
  ) {
    let next_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = self.stop_tx.send(next_gen);

    let active = cfg.provider == CloudSyncProvider::SelfHosted
      && cfg.auto_sync_enabled
      && cfg.sync_realtime_enabled
      && !cfg.url.trim().is_empty()
      && !cfg.auth_token.trim().is_empty()
      && cfg.sync_passphrase.trim().chars().count() >= 4;

    if !active {
      self.set_status(SelfHostedSyncStatus::default());
      return;
    }

    let Ok(ws_url) = build_ws_url(&cfg.url) else {
      self.set_status(SelfHostedSyncStatus {
        connected: false,
        connecting: false,
        latest_seq: cfg.sync_events_cursor,
        last_error: Some("自建同步地址格式无效".to_string()),
      });
      return;
    };

    self.set_status(SelfHostedSyncStatus {
      connected: false,
      connecting: true,
      latest_seq: cfg.sync_events_cursor,
      last_error: None,
    });

    let rt = Arc::clone(self);
    let mut stop_rx = self.stop_tx.subscribe();
    let local_device_id = cfg.sync_device_id.clone();

    tauri::async_runtime::spawn(async move {
      let mut backoff_secs = 2u64;
      loop {
        if rt.generation.load(Ordering::SeqCst) != next_gen {
          break;
        }
        rt.update_status(next_gen, |st| {
          st.connecting = true;
          st.connected = false;
        });

        let _ = mgr.self_hosted_sync_pull_events_internal(&app).await;

        let mut req = match ws_url.as_str().into_client_request() {
          Ok(r) => r,
          Err(err) => {
            rt.update_status(next_gen, |st| {
              st.connecting = false;
              st.connected = false;
              st.last_error = Some(format!("构造 WS 请求失败: {err}"));
            });
            mgr.emit_current_snapshot(&app).await;
            break;
          }
        };
        if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {}", cfg.auth_token.trim())) {
          req.headers_mut().insert(header::AUTHORIZATION, hv);
        }

        let ws_connect = tokio::select! {
          _ = stop_rx.changed() => break,
          res = tokio_tungstenite::connect_async(req) => res,
        };

        let (ws_stream, _) = match ws_connect {
          Ok(pair) => pair,
          Err(err) => {
            let mut fatal_auth_or_policy = false;
            let err_text = match &err {
              tokio_tungstenite::tungstenite::Error::Http(resp)
                if resp.status() == StatusCode::UNAUTHORIZED =>
              {
                fatal_auth_or_policy = true;
                "自建同步登录已失效，请重新登录".to_string()
              }
              tokio_tungstenite::tungstenite::Error::Http(resp)
                if resp.status() == StatusCode::FORBIDDEN =>
              {
                fatal_auth_or_policy = true;
                let body_str = resp
                  .body()
                  .as_deref()
                  .map(|b| String::from_utf8_lossy(b).into_owned())
                  .unwrap_or_default();
                parse_error_message(
                  &body_str,
                  "当前同步服务未授权该账号或需要服务权益".to_string(),
                )
              }
              _ => format!("连接实时同步通道失败: {err}"),
            };
            rt.update_status(next_gen, |st| {
              st.connecting = false;
              st.connected = false;
              st.last_error = Some(err_text);
            });
            mgr.emit_current_snapshot(&app).await;
            if fatal_auth_or_policy {
              break;
            }
            tokio::select! {
              _ = stop_rx.changed() => break,
              _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            }
            backoff_secs = (backoff_secs * 2).min(30);
            continue;
          }
        };

        backoff_secs = 2;
        rt.update_status(next_gen, |st| {
          st.connecting = false;
          st.connected = true;
          st.last_error = None;
        });
        mgr.emit_current_snapshot(&app).await;
        {
          let mgr_hb = Arc::clone(&mgr);
          let app_hb = app.clone();
          tauri::async_runtime::spawn(async move {
            mgr_hb.push_local_host_presence(&app_hb).await;
          });
        }

        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        let mut heartbeat = tokio::time::interval(Duration::from_secs(25));
        heartbeat.tick().await;
        let mut hb_ticks = 0u64;

        loop {
          if rt.generation.load(Ordering::SeqCst) != next_gen {
            let _ = ws_tx.close().await;
            return;
          }
          tokio::select! {
            _ = stop_rx.changed() => {
              let _ = ws_tx.close().await;
              return;
            }
            _ = heartbeat.tick() => {
              let ping_msg = json!({ "type": "ping" }).to_string();
              if ws_tx.send(Message::Text(ping_msg.into())).await.is_err() {
                break;
              }
              hb_ticks = hb_ticks.wrapping_add(1);
              if hb_ticks % 2 == 0 {
                let mgr_hb = Arc::clone(&mgr);
                let app_hb = app.clone();
                tauri::async_runtime::spawn(async move {
                  mgr_hb.push_local_host_presence(&app_hb).await;
                });
              }
            }
            msg_opt = ws_rx.next() => {
              let Some(msg_res) = msg_opt else {
                break;
              };
              let Ok(msg) = msg_res else {
                break;
              };
              match msg {
                Message::Text(txt) => {
                  if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    match msg_type {
                      "welcome" => {
                        let srv_seq = val.get("latestSeq").and_then(|v| v.as_u64()).unwrap_or(0);
                        let snap_rev = val.get("snapshotRevision").and_then(|v| v.as_u64()).unwrap_or(0);
                        let large_rev = val.get("snapshotLargeRevision").and_then(|v| v.as_u64()).unwrap_or(0);
                        rt.update_status(next_gen, |st| {
                          st.latest_seq = st.latest_seq.max(srv_seq);
                        });
                        let cur_cursor = mgr.current_self_hosted_cursor().await;
                        if srv_seq > cur_cursor {
                          let _ = mgr.self_hosted_sync_pull_events_internal(&app).await;
                        }
                        if snap_rev > 0 || large_rev > 0 {
                          let mgr_pull = Arc::clone(&mgr);
                          let app_pull = app.clone();
                          tauri::async_runtime::spawn(async move {
                            mgr_pull.run_cloud_auto_pull(&app_pull, false).await;
                          });
                        }
                      }
                      "events" => {
                        let source_dev = val.get("sourceDeviceId").and_then(|v| v.as_str()).unwrap_or("");
                        let srv_seq = val.get("latestSeq").and_then(|v| v.as_u64()).unwrap_or(0);
                        if srv_seq > 0 {
                          rt.update_status(next_gen, |st| {
                            st.latest_seq = st.latest_seq.max(srv_seq);
                          });
                        }
                        if source_dev != local_device_id {
                          if let Some(ev_val) = val.get("events") {
                            if let Ok(envelopes) = serde_json::from_value::<Vec<SelfHostedEventEnvelope>>(ev_val.clone()) {
                              if !envelopes.is_empty() {
                                let _ = mgr.apply_self_hosted_sync_events(&app, envelopes).await;
                              }
                            }
                          }
                        }
                      }
                      "snapshot_updated" => {
                        let source_dev = val.get("sourceDeviceId").and_then(|v| v.as_str()).unwrap_or("");
                        if source_dev != local_device_id {
                          let mgr_pull = Arc::clone(&mgr);
                          let app_pull = app.clone();
                          tauri::async_runtime::spawn(async move {
                            mgr_pull.run_cloud_auto_pull(&app_pull, false).await;
                          });
                        }
                      }
                      _ => {}
                    }
                  }
                }
                Message::Close(_) => break,
                _ => {}
              }
            }
          }
        }

        rt.update_status(next_gen, |st| {
          st.connected = false;
          st.connecting = true;
        });
        mgr.emit_current_snapshot(&app).await;
        tokio::select! {
          _ = stop_rx.changed() => break,
          _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(30);
      }
    });
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::NoteRecord;

  #[test]
  fn totp_status_and_required_parsing() {
    // Bare {enabled}: endpoint exists, enabled is the binding state.
    let st = parse_totp_status(r#"{"enabled":false}"#).unwrap();
    assert!(st.available && !st.enabled);
    let st = parse_totp_status(r#"{"enabled":true}"#).unwrap();
    assert!(st.available && st.enabled);
    // Feature gate reported separately (commercial: available=false).
    let st = parse_totp_status(r#"{"available":false,"enabled":false}"#).unwrap();
    assert!(!st.available && !st.enabled);
    let st = parse_totp_status(r#"{"featureEnabled":true,"bound":true}"#).unwrap();
    assert!(st.available && st.enabled);
    assert!(body_requires_totp(r#"{"totpRequired":true}"#));
    assert!(body_requires_totp(r#"{"code":"totp_required"}"#));
    assert!(!body_requires_totp(r#"{"accessToken":"x"}"#));
    assert!(!body_requires_totp("not json"));
  }

  #[test]
  fn dual_bundle_feature_probe_is_tolerant() {
    assert!(parse_dual_bundle_feature(
      r#"{"ok":true,"features":["dual-bundle-v1"]}"#
    ));
    assert!(parse_dual_bundle_feature(
      r#"{"features":{"dualBundle":true}}"#
    ));
    assert!(parse_dual_bundle_feature(r#"{"dualBundle":true}"#));
    assert!(parse_dual_bundle_feature(
      r#"{"capabilities":["large-snapshot"]}"#
    ));
    assert!(parse_dual_bundle_feature(
      r#"{"ok":true,"features":{"snapshotLargeV1":true},"snapshotLarge":{"maxChunks":256}}"#
    ));
    assert!(!parse_dual_bundle_feature(r#"{"ok":true}"#));
    assert!(!parse_dual_bundle_feature(
      r#"{"features":{"dualBundle":false}}"#
    ));
    assert!(!parse_dual_bundle_feature("not json"));
  }

  #[test]
  fn large_manifest_response_parsing() {
    let manifest = crate::sync_bundle::LargeSnapshotManifest {
      chunk_sha256s: vec!["b".repeat(64)],
      total_bytes: 20,
      sha256: "a".repeat(64),
      exported_at_ms: 42,
      revision: None,
    };
    let body =
      json!({ "exists": true, "revision": 7, "manifest": manifest }).to_string();
    let parsed = parse_large_manifest_response(&body)
      .expect("parse ok")
      .expect("manifest present");
    assert_eq!(parsed.exported_at_ms, 42);
    assert_eq!(parsed.chunk_sha256s.len(), 1);
    assert_eq!(parsed.revision, Some(7));
    assert!(parse_large_manifest_response(r#"{"exists":false}"#)
      .expect("absent ok")
      .is_none());
    assert!(parse_large_manifest_response(r#"{"manifest":null}"#)
      .expect("null ok")
      .is_none());
  }

  #[test]
  fn parse_snapshot_response_returns_payload_and_revision() {
    let (payload, revision) =
      parse_snapshot_response(r#"{"exists":true,"revision":7,"payload":"enc"}"#).unwrap();
    assert_eq!(payload, "enc");
    assert_eq!(revision, Some(7));
    // Old server without revision: payload still usable, no lock.
    let (_, revision) = parse_snapshot_response(r#"{"exists":true,"payload":"enc"}"#).unwrap();
    assert_eq!(revision, None);
    // Absent snapshot is an error the caller treats as first upload.
    assert!(parse_snapshot_response(r#"{"exists":false,"revision":0,"payload":""}"#).is_err());
  }

  #[test]
  fn profile_bindings_defensive_parsing() {
    // Array of objects (the agreed profile shape).
    let profile = profile_from_body(
      r#"{"username":"u1","bindings":[{"provider":"google","email":"a@example.com","boundAtMs":1700000000000},{"provider":"github","login":"octo"}],"hasPassword":true}"#,
    )
    .unwrap();
    let bindings = profile.bindings.unwrap();
    assert_eq!(bindings.len(), 2);
    assert_eq!(bindings[0].provider, "google");
    assert_eq!(bindings[0].label, "a@example.com");
    assert_eq!(bindings[0].bound_at_ms, 1700000000000);
    assert_eq!(bindings[1].label, "octo");
    assert_eq!(profile.has_password, Some(true));
    // Array of provider ids + alias key.
    let profile = profile_from_body(r#"{"oauthBindings":["microsoft","google"]}"#).unwrap();
    assert_eq!(profile.bindings.unwrap().len(), 2);
    // Object map shape, explicit unbound dropped.
    let profile = profile_from_body(
      r#"{"profile":{"bindings":{"google":{"email":"g@example.com"},"github":false,"microsoft":true}}}"#,
    )
    .unwrap();
    let bindings = profile.bindings.unwrap();
    assert_eq!(bindings.len(), 2);
    assert!(bindings.iter().any(|b| b.provider == "google" && b.label == "g@example.com"));
    // Explicit empty list = reported, none bound; absent = not reported.
    let profile = profile_from_body(r#"{"username":"u1","bindings":[]}"#).unwrap();
    assert_eq!(profile.bindings, Some(Vec::new()));
    let profile = profile_from_body(r#"{"username":"u1"}"#).unwrap();
    assert_eq!(profile.bindings, None);
    assert_eq!(profile.has_password, None);
    // Unknown providers never surface.
    assert!(parse_bindings_value(&json!(["gitlab", {"provider": "apple"}])).is_empty());
  }

  #[test]
  fn profile_oauth_identities_parsing() {
    // Server user-center profile shape: always 3 entries, unbound ones
    // included; only bound=true counts. `label` is the provider display
    // name, so email (then nickname) is the account identity shown.
    let profile = profile_from_body(
      r#"{"username":"u1","passwordSet":false,"hasPassword":false,"oauthIdentities":[
        {"provider":"github","label":"GitHub","bound":true,"configured":true,"email":"octo@example.com","nickname":"octo","avatarUrl":null,"boundAtMs":1700000000000,"lastLoginAtMs":1700000001000},
        {"provider":"google","label":"谷歌","bound":false,"configured":true,"email":null,"nickname":null,"avatarUrl":null,"boundAtMs":null,"lastLoginAtMs":null},
        {"provider":"microsoft","label":"微软","bound":true,"configured":false,"email":null,"nickname":"ms-user","avatarUrl":null,"boundAtMs":1700000002000,"lastLoginAtMs":null}
      ]}"#,
    )
    .unwrap();
    let bindings = profile.bindings.clone().unwrap();
    assert_eq!(bindings.len(), 2);
    assert_eq!(bindings[0].provider, "github");
    assert_eq!(bindings[0].label, "octo@example.com");
    assert_eq!(bindings[0].bound_at_ms, 1700000000000);
    assert_eq!(bindings[1].provider, "microsoft");
    assert_eq!(bindings[1].label, "ms-user");
    assert_eq!(profile.has_password, Some(false));

    // All unbound = reported state with none bound (clears stale local
    // bindings), distinct from the field being absent (older server).
    let profile = profile_from_body(
      r#"{"username":"u1","oauthIdentities":[
        {"provider":"github","label":"GitHub","bound":false,"email":null,"nickname":null,"boundAtMs":null},
        {"provider":"google","label":"谷歌","bound":false,"email":null,"nickname":null,"boundAtMs":null},
        {"provider":"microsoft","label":"微软","bound":false,"email":null,"nickname":null,"boundAtMs":null}
      ]}"#,
    )
    .unwrap();
    assert_eq!(profile.bindings, Some(Vec::new()));

    // Strict bound check: missing / non-boolean `bound` never counts,
    // unknown providers never surface, label is the identity fallback.
    let parsed = parse_oauth_identities_value(&json!([
      {"provider": "github", "label": "GitHub", "email": "a@example.com"},
      {"provider": "google", "label": "谷歌", "bound": "true", "email": "g@example.com"},
      {"provider": "gitlab", "label": "GitLab", "bound": true, "email": "l@example.com"},
      {"provider": "microsoft", "label": "微软", "bound": true, "email": null, "nickname": null, "boundAtMs": null}
    ]));
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].provider, "microsoft");
    assert_eq!(parsed[0].label, "微软");
    assert_eq!(parsed[0].bound_at_ms, 0);

    // Legacy `bindings` still wins when a server sends both shapes.
    let profile = profile_from_body(
      r#"{"bindings":[{"provider":"google","email":"g@example.com"}],
          "oauthIdentities":[{"provider":"github","label":"GitHub","bound":true,"email":"o@example.com","boundAtMs":1}]}"#,
    )
    .unwrap();
    let bindings = profile.bindings.unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].provider, "google");
  }

  #[test]
  fn oauth_bind_poll_and_unbind_oauth_identities() {
    // Bind poll done payload: {status:"done", auth:{...,oauthIdentities}}.
    let profile = profile_from_body(
      r#"{"status":"done","auth":{"ok":true,"mode":"bind","provider":"github","alreadyBound":false,
        "identity":{"provider":"github","label":"GitHub","bound":true,"email":"octo@example.com","nickname":"octo"},
        "oauthIdentities":[
          {"provider":"github","label":"GitHub","bound":true,"configured":true,"email":"octo@example.com","nickname":"octo","boundAtMs":1700000000000},
          {"provider":"google","label":"谷歌","bound":false,"configured":true,"email":null,"nickname":null,"boundAtMs":null},
          {"provider":"microsoft","label":"微软","bound":false,"configured":true,"email":null,"nickname":null,"boundAtMs":null}
        ]}}"#,
    )
    .unwrap();
    let bindings = profile.bindings.unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].provider, "github");
    assert_eq!(bindings[0].label, "octo@example.com");

    // Unbind response: {ok, provider, oauthIdentities} with the removed
    // provider now bound=false; the remaining binding survives.
    let profile = profile_from_body(
      r#"{"ok":true,"provider":"github","oauthIdentities":[
        {"provider":"github","label":"GitHub","bound":false,"configured":true,"email":null,"nickname":null,"boundAtMs":null},
        {"provider":"google","label":"谷歌","bound":true,"configured":true,"email":"g@example.com","nickname":null,"boundAtMs":1700000003000},
        {"provider":"microsoft","label":"微软","bound":false,"configured":true,"email":null,"nickname":null,"boundAtMs":null}
      ]}"#,
    )
    .unwrap();
    let bindings = profile.bindings.unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].provider, "google");
    assert_eq!(bindings[0].bound_at_ms, 1700000003000);

    // Auth-shaped payload (login/bind poll `auth` object) parses the same.
    let mut auth: SelfHostedAuthResult = serde_json::from_value(json!({
      "userId": "u1",
      "username": "u1",
      "deviceId": "d1",
      "accessToken": "tok",
      "passwordSet": true,
      "oauthIdentities": [
        {"provider": "google", "label": "谷歌", "bound": true, "email": "g@example.com", "nickname": null, "boundAtMs": 1700000004000i64},
        {"provider": "github", "label": "GitHub", "bound": false, "email": null, "nickname": null, "boundAtMs": null}
      ]
    }))
    .unwrap();
    auth.normalize_times();
    let bindings = auth.bindings.unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].provider, "google");
    assert_eq!(auth.has_password, Some(true));
  }

  #[test]
  fn normalize_self_hosted_url_and_ws_conversion() {
    assert_eq!(
      normalize_self_hosted_url("https://sync.example.com/").unwrap(),
      "https://sync.example.com"
    );
    assert_eq!(
      normalize_self_hosted_url("http://192.168.1.20:8787/").unwrap(),
      "http://192.168.1.20:8787"
    );
    assert!(normalize_self_hosted_url("http://sync.example.com").is_err());
    assert_eq!(
      build_ws_url("https://sync.example.com/base/").unwrap(),
      "wss://sync.example.com/base/v1/ws"
    );
    assert_eq!(
      build_ws_url("http://127.0.0.1:8787").unwrap(),
      "ws://127.0.0.1:8787/v1/ws"
    );
  }

  #[test]
  fn sync_event_payload_encrypt_decrypt_roundtrip_and_wrong_passphrase() {
    let payload = SyncEventPayload::NoteUpsert {
      note: NoteRecord {
        id: "note-1".to_string(),
        title: "Test".to_string(),
        content: "Secret note body".to_string(),
        tags: vec!["tag1".to_string()],
        pinned: true,
        source_label: None,
        created_at_ms: 1000,
        updated_at_ms: 2000,
      },
    };
    let ct = crate::sync_bundle::encrypt_sync_event_json(&payload, "pass1234", EVENT_SCOPE_DEFAULT)
      .expect("encrypt event");
    let dec = decrypt_event_payload(&ct, "pass1234").expect("decrypt event");
    match dec {
      SyncEventPayload::NoteUpsert { note } => {
        assert_eq!(note.id, "note-1");
        assert_eq!(note.content, "Secret note body");
      }
      _ => panic!("unexpected payload variant"),
    }
    assert!(decrypt_event_payload(&ct, "wrong-pass").is_err());
  }

  #[test]
  fn sync_blob_envelope_deterministic_roundtrip_and_wrong_passphrase() {
    let raw = b"binary-media-payload-\x00\x01\xff-hello";
    let (h1, env1) =
      crate::sync_bundle::encrypt_sync_blob_envelope(raw, "pass1234", EVENT_SCOPE_DEFAULT)
        .expect("encrypt blob 1");
    let (h2, env2) =
      crate::sync_bundle::encrypt_sync_blob_envelope(raw, "pass1234", EVENT_SCOPE_DEFAULT)
        .expect("encrypt blob 2");
    assert_eq!(h1.len(), 64);
    assert_eq!(h1, h2);
    assert_eq!(env1, env2);
    let plain =
      crate::sync_bundle::decrypt_sync_blob_envelope(&env1, "pass1234", EVENT_SCOPE_DEFAULT)
        .expect("decrypt blob");
    assert_eq!(plain, raw);
    assert!(
      crate::sync_bundle::decrypt_sync_blob_envelope(&env1, "wrong-pass", EVENT_SCOPE_DEFAULT)
        .is_err()
    );
  }

  #[test]
  fn remote_control_sync_event_variants_roundtrip() {
    let variants = vec![
      SyncEventPayload::RemoteHostPresence {
        device_id: "dev-mac-1".to_string(),
        device_name: "Diehao macOS".to_string(),
        platform: "macos".to_string(),
        remote_control_enabled: true,
        hosted_agent_ids: vec!["agent-1".to_string()],
        updated_at_ms: 123456,
      },
      SyncEventPayload::RemoteTaskDispatch {
        target_device_id: "dev-mac-1".to_string(),
        source_device_id: "dev-phone-1".to_string(),
        provider_id: ProviderId::api(),
        account_uuid: "00000000-0000-4000-8000-000000000b01".to_string(),
        user_msg_id: "u-1".to_string(),
        assistant_msg_id: "a-1".to_string(),
        content: "打开Safari查天气".to_string(),
        attachments: vec![crate::protocol_client::DirectUploadAttachment {
          name: "a.png".to_string(),
          mime_type: "image/png".to_string(),
          data_base64: "AA==".to_string(),
          size: 1,
          local_path: None,
          extracted_text: None,
        }],
        created_at_ms: 234567,
      },
      SyncEventPayload::RemoteApprovalDecision {
        target_device_id: "dev-mac-1".to_string(),
        provider_id: ProviderId::api(),
        account_uuid: "00000000-0000-4000-8000-000000000b01".to_string(),
        msg_id: "a-1".to_string(),
        approval_id: "ap-1".to_string(),
        decision: "allow_once".to_string(),
      },
      SyncEventPayload::RemoteTaskCancel {
        target_device_id: "dev-mac-1".to_string(),
        provider_id: ProviderId::api(),
        account_uuid: "00000000-0000-4000-8000-000000000b01".to_string(),
        msg_id: "a-1".to_string(),
      },
      SyncEventPayload::RemoteToolCall {
        call_id: "call-1".to_string(),
        target_device_id: "dev-mac-1".to_string(),
        source_device_id: "dev-phone-1".to_string(),
        tool: "desktop_shell".to_string(),
        args: serde_json::json!({ "command": "uptime" }),
        caller_name: "Muse".to_string(),
        approved_by_user: true,
      },
      SyncEventPayload::RemoteToolResult {
        call_id: "call-1".to_string(),
        target_device_id: "dev-phone-1".to_string(),
        source_device_id: "dev-mac-1".to_string(),
        ok: true,
        text: "up 2 days".to_string(),
        screenshot_jpeg_b64: None,
        outbound_file_name: Some("report.txt".to_string()),
        outbound_file_blob_sha256: Some("abc123".to_string()),
        outbound_file_mime: Some("text/plain".to_string()),
        outbound_file_size_bytes: Some(128),
      },
    ];
    for p in variants {
      let ct = crate::sync_bundle::encrypt_sync_event_json(&p, "pass1234", EVENT_SCOPE_DEFAULT)
        .expect("encrypt remote event");
      let dec = decrypt_event_payload(&ct, "pass1234").expect("decrypt remote event");
      let raw1 = serde_json::to_value(&p).unwrap();
      let raw2 = serde_json::to_value(&dec).unwrap();
      assert_eq!(raw1, raw2);
    }
  }

  #[test]
  fn device_name_has_no_diehao_prefix_and_hw_id_is_stable() {
    let name = default_device_name();
    assert!(!name.trim().is_empty());
    assert!(!name.starts_with("Diehao "));
    if let Some(id1) = stable_hardware_device_id() {
      let id2 = stable_hardware_device_id().expect("second call returns id");
      assert_eq!(id1, id2);
      assert!((8..=64).contains(&id1.len()));
      assert!(id1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }
    let f1 = format_stable_device_id("mac", "ABC-123");
    let f2 = format_stable_device_id("mac", "ABC-123");
    assert_eq!(f1, f2);
    assert_eq!(f1.len(), 32);
  }

  #[test]
  fn auth_result_parses_dual_time_fields() {
    // Commerce server sends both legacy and Ms-suffixed time fields.
    let body = r#"{"userId":"u1","username":"probe","deviceId":"d1","accessToken":"t","plan":"trial","effectivePlan":"trial","trialExpiresAt":1893456000000,"trialExpiresAtMs":1893456000000,"paidAt":null,"paidAtMs":null,"exempt":false,"restricted":false,"entitlementStatus":"trial","avatarUrl":null}"#;
    let mut parsed: SelfHostedAuthResult = serde_json::from_str(body).unwrap();
    parsed.normalize_times();
    assert_eq!(parsed.trial_expires_at_ms, 1893456000000);
    assert_eq!(parsed.paid_at_ms, 0);
    // Legacy-only servers still parse via the shadow fields.
    let legacy = r#"{"userId":"u1","username":"probe","deviceId":"d1","accessToken":"t","trialExpiresAt":1893456000000,"paidAt":1700000000000}"#;
    let mut parsed: SelfHostedAuthResult = serde_json::from_str(legacy).unwrap();
    parsed.normalize_times();
    assert_eq!(parsed.trial_expires_at_ms, 1893456000000);
    assert_eq!(parsed.paid_at_ms, 1700000000000);
  }
}
