//! App PIN lock (local only).
//!
//! The lock config lives in its own file (`app-lock.json`) inside the app
//! data directory. It is deliberately NOT part of `AppSettings` or the
//! synced store: it never enters cloud-sync snapshots or app-settings sync,
//! so each device keeps its own PIN. The locked/unlocked state is
//! authoritative in backend memory (mirrored into
//! `SessionManager`/`InnerState` for stage hiding and snapshot redaction);
//! when a PIN is enabled the app always starts locked.
//!
//! PINs are stored as Argon2id PHC strings. Failed verification attempts
//! (unlock, change, disable, auto-lock change share one counter) trigger a
//! persisted backoff that survives restarts.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Error prefix returned for every command rejected by the lock gate.
/// The frontend matches on this prefix to show the lock screen.
pub const APP_LOCKED_ERROR: &str = "APP_LOCKED: 应用已锁定，请先解锁";

const CONFIG_FILE: &str = "app-lock.json";
const DEFAULT_AUTO_LOCK_MINUTES: u32 = 5;
/// Failures before backoff starts; the 5th failure already waits.
const BACKOFF_START_FAILURES: u32 = 5;

/// Commands that stay reachable while locked (gate audit): the lock
/// commands themselves, window/theme/language/zoom basics, update checks,
/// stop/cancel safety valves, the two read-only auth-capability queries,
/// and `get_manager_state` (which returns a redacted snapshot while
/// locked). Cloud login commands are NOT allowlisted: they may only run
/// inside the PIN-reset commands. Everything else — accounts, messages,
/// sync, settings, credentials — is denied by default, including commands
/// added in the future.
const ALLOWED_WHILE_LOCKED: &[&str] = &[
  "app_lock_status",
  "app_lock_set_pin",
  "app_lock_disable",
  "app_lock_unlock",
  "app_lock_lock_now",
  "app_lock_set_auto_lock",
  "app_lock_send_reset_email_code",
  "app_lock_reset_pin",
  "app_lock_reset_pin_oauth",
  "app_lock_clear_local",
  "window_control",
  "set_app_theme",
  "set_app_language",
  "set_ui_zoom",
  "account_oauth_providers",
  "account_auth_capabilities",
  "check_app_update",
  "check_for_updates",
  "stop_group_relay",
  "cancel_direct_message",
  "stop_desktop_control",
  "cancel_cue_browser_waiting",
  "cancel_hark_browser_waiting",
  "cancel_dot_browser_login",
  "get_manager_state",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppLockStatus {
  pub enabled: bool,
  pub locked: bool,
  pub auto_lock_minutes: u32,
  pub retry_after_ms: u64,
}

impl Default for AppLockStatus {
  fn default() -> Self {
    Self {
      enabled: false,
      locked: false,
      auto_lock_minutes: DEFAULT_AUTO_LOCK_MINUTES,
      retry_after_ms: 0,
    }
  }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct AppLockConfig {
  version: u32,
  pin_hash: Option<String>,
  auto_lock_minutes: Option<u32>,
  failed_attempts: u32,
  locked_until_ms: u64,
}

impl AppLockConfig {
  fn enabled(&self) -> bool {
    self.pin_hash.as_deref().is_some_and(|h| !h.is_empty())
  }

  fn auto_lock_minutes(&self) -> u32 {
    self.auto_lock_minutes.unwrap_or(DEFAULT_AUTO_LOCK_MINUTES)
  }
}

struct Inner {
  dir: Option<PathBuf>,
  config: AppLockConfig,
  /// Config file exists but could not be parsed: fail closed (enabled +
  /// locked) until the user resets via cloud verification or clears the
  /// local config while logged out of the cloud account.
  config_corrupt: bool,
  locked: bool,
  hidden_since: Option<Instant>,
}

impl Inner {
  fn enabled(&self) -> bool {
    self.config.enabled() || self.config_corrupt
  }

  fn status(&self) -> AppLockStatus {
    AppLockStatus {
      enabled: self.enabled(),
      locked: self.locked && self.enabled(),
      auto_lock_minutes: self.config.auto_lock_minutes(),
      retry_after_ms: self.config.locked_until_ms.saturating_sub(now_ms()),
    }
  }

  fn persist(&self) -> Result<(), String> {
    let Some(dir) = &self.dir else {
      return Err("应用锁尚未初始化".to_string());
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("创建应用数据目录失败: {e}"))?;
    let raw = serde_json::to_string(&self.config).map_err(|e| format!("保存应用锁配置失败: {e}"))?;
    let tmp = dir.join(format!(".app-lock.{}.tmp", std::process::id()));
    write_private_file(&tmp, raw.as_bytes())?;
    let target = dir.join(CONFIG_FILE);
    std::fs::rename(&tmp, &target).map_err(|e| {
      let _ = std::fs::remove_file(&tmp);
      format!("保存应用锁配置失败: {e}")
    })?;
    set_private_permissions(&target);
    Ok(())
  }
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
  use std::io::Write;
  let mut options = std::fs::OpenOptions::new();
  options.write(true).create(true).truncate(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
  }
  let mut file = options
    .open(path)
    .map_err(|e| format!("保存应用锁配置失败: {e}"))?;
  file
    .write_all(bytes)
    .map_err(|e| format!("保存应用锁配置失败: {e}"))?;
  Ok(())
}

fn set_private_permissions(path: &std::path::Path) {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
  }
  #[cfg(not(unix))]
  let _ = path;
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

pub(crate) fn validate_pin(pin: &str) -> Result<(), String> {
  let len = pin.chars().count();
  if !(6..=64).contains(&len) || !pin.chars().all(|c| c.is_ascii_alphanumeric()) {
    return Err("PIN 至少 6 位，只能包含数字和字母".to_string());
  }
  Ok(())
}

fn backoff_ms(failed_attempts: u32) -> u64 {
  if failed_attempts < BACKOFF_START_FAILURES {
    return 0;
  }
  // 5th failure: 30s, then 1m / 5m / 15m, capped at 15m.
  let step = (failed_attempts - BACKOFF_START_FAILURES).min(3);
  [30_000, 60_000, 300_000, 900_000][step as usize]
}

fn hash_pin(pin: &str) -> Result<String, String> {
  use argon2::password_hash::{PasswordHasher, SaltString};
  use rand::RngCore;
  // OWASP-recommended Argon2id parameters (19 MiB, t=2, p=1): strong
  // enough for a local PIN, still fast on mobile.
  let params = argon2::Params::new(19_456, 2, 1, Some(32))
    .map_err(|e| format!("PIN 哈希参数无效: {e}"))?;
  let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
  let mut salt_bytes = [0u8; 16];
  rand::thread_rng().fill_bytes(&mut salt_bytes);
  let salt = SaltString::encode_b64(&salt_bytes).map_err(|e| format!("PIN 盐生成失败: {e}"))?;
  argon
    .hash_password(pin.as_bytes(), &salt)
    .map(|h| h.to_string())
    .map_err(|e| format!("PIN 哈希失败: {e}"))
}

fn verify_pin_hash(pin: &str, phc: &str) -> bool {
  use argon2::password_hash::{PasswordHash, PasswordVerifier};
  PasswordHash::new(phc)
    .map(|hash| {
      argon2::Argon2::default()
        .verify_password(pin.as_bytes(), &hash)
        .is_ok()
    })
    .unwrap_or(false)
}

pub struct AppLock {
  inner: Mutex<Inner>,
}

impl Default for AppLock {
  fn default() -> Self {
    Self::new()
  }
}

impl AppLock {
  pub fn new() -> Self {
    Self {
      inner: Mutex::new(Inner {
        dir: None,
        config: AppLockConfig::default(),
        config_corrupt: false,
        locked: false,
        hidden_since: None,
      }),
    }
  }

  fn lock_inner(&self) -> std::sync::MutexGuard<'_, Inner> {
    self.inner.lock().unwrap_or_else(|e| e.into_inner())
  }

  /// Load the config from the app data directory. Called once when the
  /// `SessionManager` is constructed; an enabled lock starts locked.
  pub fn init(&self, dir: PathBuf) {
    let mut inner = self.lock_inner();
    let path = dir.join(CONFIG_FILE);
    inner.dir = Some(dir);
    match std::fs::read_to_string(&path) {
      Ok(raw) => match serde_json::from_str::<AppLockConfig>(&raw) {
        Ok(config) => {
          inner.locked = config.enabled();
          inner.config = config;
          inner.config_corrupt = false;
        }
        Err(err) => {
          eprintln!("[app-lock] config parse failed, failing closed: {err}");
          inner.config = AppLockConfig::default();
          inner.config_corrupt = true;
          inner.locked = true;
        }
      },
      Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
        inner.config = AppLockConfig::default();
        inner.config_corrupt = false;
        inner.locked = false;
      }
      Err(err) => {
        eprintln!("[app-lock] config read failed, failing closed: {err}");
        inner.config = AppLockConfig::default();
        inner.config_corrupt = true;
        inner.locked = true;
      }
    }
  }

  pub fn status(&self) -> AppLockStatus {
    self.lock_inner().status()
  }

  pub fn is_locked(&self) -> bool {
    let inner = self.lock_inner();
    inner.locked && inner.enabled()
  }

  /// Invoke-layer gate: while locked, only the allowlist passes.
  pub fn guard_command(&self, command: &str) -> Result<(), String> {
    if self.is_locked() && !ALLOWED_WHILE_LOCKED.contains(&command) {
      return Err(APP_LOCKED_ERROR.to_string());
    }
    Ok(())
  }

  /// Verify a PIN against the stored hash, applying the shared persisted
  /// backoff. Caller must hold the inner lock. On success the failure
  /// counter resets; on failure it increments (and may start a backoff).
  fn verify_current_pin(inner: &mut Inner, pin: &str) -> Result<(), String> {
    let retry_after = inner.config.locked_until_ms.saturating_sub(now_ms());
    if retry_after > 0 {
      return Err(format!(
        "尝试次数过多，请 {} 秒后重试",
        retry_after.div_ceil(1000)
      ));
    }
    let Some(phc) = inner.config.pin_hash.clone() else {
      return Err("应用锁配置损坏，请通过忘记 PIN 重置或清除本地锁配置".to_string());
    };
    if verify_pin_hash(pin, &phc) {
      if inner.config.failed_attempts > 0 || inner.config.locked_until_ms > 0 {
        inner.config.failed_attempts = 0;
        inner.config.locked_until_ms = 0;
        if let Err(err) = inner.persist() {
          eprintln!("[app-lock] persist after successful verify failed: {err}");
        }
      }
      Ok(())
    } else {
      inner.config.failed_attempts = inner.config.failed_attempts.saturating_add(1);
      let wait = backoff_ms(inner.config.failed_attempts);
      if wait > 0 {
        inner.config.locked_until_ms = now_ms() + wait;
      }
      if let Err(err) = inner.persist() {
        eprintln!("[app-lock] persist after failed verify failed: {err}");
      }
      if wait > 0 {
        Err(format!(
          "PIN 不正确，尝试次数过多，请 {} 秒后重试",
          wait.div_ceil(1000)
        ))
      } else {
        Err("PIN 不正确".to_string())
      }
    }
  }

  fn apply_new_pin(inner: &mut Inner, pin: &str) -> Result<AppLockStatus, String> {
    inner.config.version = 1;
    inner.config.pin_hash = Some(hash_pin(pin)?);
    inner.config.failed_attempts = 0;
    inner.config.locked_until_ms = 0;
    inner.config_corrupt = false;
    inner.locked = false;
    inner.hidden_since = None;
    inner.persist()?;
    Ok(inner.status())
  }

  /// Enable the lock, or change the PIN. When already enabled the current
  /// PIN must be correct; proving it while locked also unlocks.
  pub fn set_pin(&self, pin: &str, current_pin: Option<&str>) -> Result<AppLockStatus, String> {
    validate_pin(pin)?;
    let mut inner = self.lock_inner();
    if inner.enabled() {
      let current = current_pin
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "修改 PIN 需要输入当前 PIN".to_string())?;
      Self::verify_current_pin(&mut inner, current)?;
    }
    Self::apply_new_pin(&mut inner, pin)
  }

  pub fn disable(&self, current_pin: &str) -> Result<AppLockStatus, String> {
    let mut inner = self.lock_inner();
    if !inner.enabled() {
      inner.locked = false;
      return Ok(inner.status());
    }
    Self::verify_current_pin(&mut inner, current_pin.trim())?;
    inner.config.pin_hash = None;
    inner.config.failed_attempts = 0;
    inner.config.locked_until_ms = 0;
    inner.config_corrupt = false;
    inner.locked = false;
    inner.hidden_since = None;
    inner.persist()?;
    Ok(inner.status())
  }

  pub fn unlock(&self, pin: &str) -> Result<AppLockStatus, String> {
    let mut inner = self.lock_inner();
    if !inner.enabled() {
      inner.locked = false;
      return Ok(inner.status());
    }
    if !inner.locked {
      return Ok(inner.status());
    }
    Self::verify_current_pin(&mut inner, pin.trim())?;
    inner.locked = false;
    inner.hidden_since = None;
    Ok(inner.status())
  }

  pub fn lock_now(&self) -> AppLockStatus {
    let mut inner = self.lock_inner();
    if inner.enabled() {
      inner.locked = true;
      inner.hidden_since = None;
    }
    inner.status()
  }

  /// Set the auto-lock delay. `minutes` is one of 0 (lock immediately when
  /// the app goes to background), 1, 5, 15. When the lock is enabled the
  /// current PIN is required; before enabling, the value is just stored.
  pub fn set_auto_lock(
    &self,
    minutes: u32,
    current_pin: Option<&str>,
  ) -> Result<AppLockStatus, String> {
    if !matches!(minutes, 0 | 1 | 5 | 15) {
      return Err("自动锁定时间只能是 0、1、5 或 15 分钟".to_string());
    }
    let mut inner = self.lock_inner();
    if inner.enabled() {
      let current = current_pin
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "修改自动锁定需要输入当前 PIN".to_string())?;
      Self::verify_current_pin(&mut inner, current)?;
    }
    inner.config.version = 1;
    inner.config.auto_lock_minutes = Some(minutes);
    inner.persist()?;
    Ok(inner.status())
  }

  /// Forgot-PIN reset after a fresh cloud-account verification performed
  /// by the caller (lib.rs: email-code login or OAuth poll checked against
  /// the locally stored cloud account). There is intentionally no
  /// unverified reset path exposed as a command.
  pub fn reset_pin_verified(&self, new_pin: &str) -> Result<AppLockStatus, String> {
    validate_pin(new_pin)?;
    let mut inner = self.lock_inner();
    if !inner.enabled() {
      return Err("尚未启用应用锁".to_string());
    }
    Self::apply_new_pin(&mut inner, new_pin)
  }

  /// Remove the local lock config entirely. The caller (lib.rs) only
  /// allows this while no cloud account is logged in.
  pub fn clear_local(&self, confirm: bool) -> Result<AppLockStatus, String> {
    if !confirm {
      return Err("清除本地锁配置需要确认".to_string());
    }
    let mut inner = self.lock_inner();
    if let Some(dir) = &inner.dir {
      let path = dir.join(CONFIG_FILE);
      match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("清除本地锁配置失败: {err}")),
      }
    }
    inner.config = AppLockConfig::default();
    inner.config_corrupt = false;
    inner.locked = false;
    inner.hidden_since = None;
    Ok(inner.status())
  }

  /// Backend auto-lock timing driven by the existing window focus events:
  /// losing focus records the hidden moment (or locks immediately when the
  /// delay is 0); regaining focus locks if the delay has elapsed. Returns
  /// true when this call transitioned to locked, so the caller can hide
  /// the account stage.
  pub fn on_focus_changed(&self, focused: bool) -> bool {
    let mut inner = self.lock_inner();
    if !inner.enabled() || inner.locked {
      if focused {
        inner.hidden_since = None;
      }
      return false;
    }
    let minutes = inner.config.auto_lock_minutes();
    if !focused {
      if minutes == 0 {
        inner.locked = true;
        inner.hidden_since = None;
        return true;
      }
      if inner.hidden_since.is_none() {
        inner.hidden_since = Some(Instant::now());
      }
      false
    } else {
      let elapsed_enough = inner
        .hidden_since
        .take()
        .is_some_and(|since| since.elapsed() >= Duration::from_secs(u64::from(minutes) * 60));
      if elapsed_enough {
        inner.locked = true;
      }
      elapsed_enough
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn temp_lock() -> (AppLock, PathBuf) {
    let dir = std::env::temp_dir().join(format!("app-lock-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let lock = AppLock::new();
    lock.init(dir.clone());
    (lock, dir)
  }

  #[test]
  fn hash_verify_and_unlock_roundtrip() {
    let (lock, dir) = temp_lock();
    assert!(!lock.status().enabled);
    let status = lock.set_pin("123456", None).unwrap();
    assert!(status.enabled && !status.locked);
    assert_eq!(status.auto_lock_minutes, DEFAULT_AUTO_LOCK_MINUTES);
    // Restart: enabled lock starts locked.
    let restarted = AppLock::new();
    restarted.init(dir.clone());
    assert!(restarted.status().enabled && restarted.status().locked);
    assert!(restarted.unlock("654321").is_err());
    assert!(restarted.status().locked);
    let status = restarted.unlock("123456").unwrap();
    assert!(!status.locked);
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn pin_validation() {
    let (lock, dir) = temp_lock();
    assert!(lock.set_pin("12345", None).is_err());
    assert!(lock.set_pin("12345!", None).is_err());
    assert!(lock.set_pin("abc123", None).is_ok());
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn change_disable_and_auto_lock_require_current_pin() {
    let (lock, dir) = temp_lock();
    lock.set_pin("123456", None).unwrap();
    assert!(lock.set_pin("abcdef", None).is_err());
    assert!(lock.set_pin("abcdef", Some("000000")).is_err());
    assert!(lock.set_pin("abcdef", Some("123456")).is_ok());
    assert!(lock.disable("123456").is_err());
    assert!(lock.set_auto_lock(1, None).is_err());
    assert!(lock.set_auto_lock(3, Some("abcdef")).is_err());
    assert_eq!(
      lock.set_auto_lock(0, Some("abcdef")).unwrap().auto_lock_minutes,
      0
    );
    let status = lock.disable("abcdef").unwrap();
    assert!(!status.enabled && !status.locked);
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn backoff_schedule_and_persistence() {
    assert_eq!(backoff_ms(4), 0);
    assert_eq!(backoff_ms(5), 30_000);
    assert_eq!(backoff_ms(6), 60_000);
    assert_eq!(backoff_ms(7), 300_000);
    assert_eq!(backoff_ms(8), 900_000);
    assert_eq!(backoff_ms(20), 900_000);

    let (lock, dir) = temp_lock();
    lock.set_pin("123456", None).unwrap();
    lock.lock_now();
    for _ in 0..5 {
      assert!(lock.unlock("000000").is_err());
    }
    assert!(lock.status().retry_after_ms > 0);
    // Even the correct PIN is rejected during backoff, across restarts.
    assert!(lock.unlock("123456").is_err());
    let restarted = AppLock::new();
    restarted.init(dir.clone());
    assert!(restarted.status().locked);
    assert!(restarted.status().retry_after_ms > 0);
    assert!(restarted.unlock("123456").is_err());
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn gate_allows_only_allowlist_while_locked() {
    let (lock, dir) = temp_lock();
    lock.set_pin("123456", None).unwrap();
    // Unlocked: everything passes.
    assert!(lock.guard_command("send_direct_message").is_ok());
    lock.lock_now();
    for denied in [
      "send_direct_message",
      "send_group_message",
      "copy_account_cookie",
      "push_cloud_sync",
      "update_app_settings",
      "account_logout",
      "account_login_email_code",
      "account_auth",
      "account_send_email_code",
      "set_modal_active",
      "switch_account",
      "some_future_command",
    ] {
      assert!(lock.guard_command(denied).is_err(), "{denied} must be denied");
    }
    for allowed in [
      "app_lock_status",
      "app_lock_unlock",
      "app_lock_reset_pin",
      "app_lock_send_reset_email_code",
      "app_lock_reset_pin_oauth",
      "app_lock_clear_local",
      "window_control",
      "get_manager_state",
      "set_app_theme",
      "cancel_direct_message",
      "check_app_update",
    ] {
      assert!(lock.guard_command(allowed).is_ok(), "{allowed} must pass");
    }
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn reset_verified_replaces_pin() {
    let (lock, dir) = temp_lock();
    assert!(lock.reset_pin_verified("abcdef").is_err());
    lock.set_pin("123456", None).unwrap();
    lock.lock_now();
    let status = lock.reset_pin_verified("abcdef").unwrap();
    assert!(status.enabled && !status.locked);
    lock.lock_now();
    assert!(lock.unlock("123456").is_err());
    assert!(lock.unlock("abcdef").is_ok());
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn clear_local_removes_config() {
    let (lock, dir) = temp_lock();
    lock.set_pin("123456", None).unwrap();
    assert!(lock.clear_local(false).is_err());
    let status = lock.clear_local(true).unwrap();
    assert!(!status.enabled && !status.locked);
    assert!(!dir.join(CONFIG_FILE).exists());
    let _ = std::fs::remove_dir_all(dir);
  }

  #[test]
  fn auto_lock_zero_locks_on_focus_loss() {
    let (lock, dir) = temp_lock();
    lock.set_auto_lock(0, None).unwrap();
    lock.set_pin("123456", None).unwrap();
    assert!(lock.on_focus_changed(false));
    assert!(lock.status().locked);
    lock.unlock("123456").unwrap();
    assert!(!lock.on_focus_changed(true));
    assert!(!lock.status().locked);
    let _ = std::fs::remove_dir_all(dir);
  }
}
