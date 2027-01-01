//! App-lock entry gate (PIN lock).
//!
//! Single source of truth, in-process, for "is the app lock enabled and
//! currently locked". The PIN backend owns verification and state
//! transitions; on every transition (enable / disable / lock / unlock,
//! including once at startup) it must call [`apply_state`], which also
//! pushes the state to the Android plugin (FLAG_SECURE + account-page
//! overlay). Entry points that can surface content (tray, global
//! shortcut, single-instance relaunch, notification click, deep link)
//! consult [`is_locked`] so that, while locked, they only bring the
//! main window (lock screen) forward and never jump to content.
//! Notifications are desensitized through [`sanitize_notification`].

// apply_state/is_enabled are the backend integration API: unused
// until the PIN backend wires its transitions through here.
#![allow(dead_code)]
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Emitter};

static ENABLED: AtomicBool = AtomicBool::new(false);
static LOCKED: AtomicBool = AtomicBool::new(false);

/// Desktop deep-link (Cue OAuth) callback received while locked: held
/// here and only processed after unlock, so a deep link cannot
/// complete a login behind the lock screen.
#[cfg(desktop)]
static PENDING_CUE_CALLBACK: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Title/body shown for every notification while locked: no account
/// name, no message text.
pub const LOCKED_NOTIFICATION_TITLE: &str = "智能组织引擎";
pub const LOCKED_NOTIFICATION_BODY: &str = "智能组织引擎有新回复";

/// Record a state transition. `locked` is forced off when the lock is
/// disabled so a stale locked flag can never gate a disabled lock.
pub fn set_state(enabled: bool, locked: bool) {
  ENABLED.store(enabled, Ordering::SeqCst);
  LOCKED.store(enabled && locked, Ordering::SeqCst);
}

pub fn is_enabled() -> bool {
  ENABLED.load(Ordering::SeqCst)
}

pub fn is_locked() -> bool {
  ENABLED.load(Ordering::SeqCst) && LOCKED.load(Ordering::SeqCst)
}

/// Record a transition and propagate it to Android (FLAG_SECURE on the
/// main / account activities and the account-page lock overlay).
/// Desktop has no native side; the frontend lock screen covers it.
pub async fn apply_state(app: &AppHandle, enabled: bool, locked: bool) {
  set_state(enabled, locked);
  #[cfg(desktop)]
  if !is_locked() {
    flush_pending_cue_callback(app);
  }
  #[cfg(target_os = "android")]
  if let Err(err) = crate::platform::mobile::set_app_lock_state(app, enabled, locked).await {
    eprintln!("[app-lock] set_app_lock_state({enabled}, {locked}) failed: {err}");
  }
  #[cfg(not(target_os = "android"))]
  let _ = app;
}

/// While locked, replace notification title/body with the generic text.
pub fn sanitize_notification(title: String, body: String) -> (String, String) {
  sanitize_notification_if(is_locked(), title, body)
}

fn sanitize_notification_if(locked: bool, title: String, body: String) -> (String, String) {
  if locked {
    (
      LOCKED_NOTIFICATION_TITLE.to_string(),
      LOCKED_NOTIFICATION_BODY.to_string(),
    )
  } else {
    (title, body)
  }
}

/// Hold a desktop Cue OAuth callback while locked. Returns true when
/// held (caller must not process it now); false when not locked.
#[cfg(desktop)]
pub fn hold_cue_callback_if_locked(url: &str) -> bool {
  if !is_locked() {
    return false;
  }
  if let Ok(mut pending) = PENDING_CUE_CALLBACK.lock() {
    *pending = Some(url.to_string());
  }
  true
}

#[cfg(desktop)]
fn flush_pending_cue_callback(app: &AppHandle) {
  use tauri::Manager;
  let pending = PENDING_CUE_CALLBACK
    .lock()
    .ok()
    .and_then(|mut slot| slot.take());
  if let Some(url) = pending {
    if let Some(mgr) = app.try_state::<std::sync::Arc<crate::session_manager::SessionManager>>() {
      let mgr = std::sync::Arc::clone(&mgr);
      let app = app.clone();
      tauri::async_runtime::spawn(async move {
        mgr.handle_cue_desktop_callback(&app, &url).await;
      });
    }
  }
}

/// Auto-lock evaluation hooks: the lock backend/frontend owns the
/// timeout policy; these events mark foreground/background edges
/// (mobile Resumed, window focus, tray hide, macOS Reopen).
pub fn emit_foreground(app: &AppHandle, source: &str) {
  let _ = app.emit(
    "app-lock-foreground",
    serde_json::json!({ "source": source }),
  );
  emit_entry_while_locked(app, source);
}

pub fn emit_background(app: &AppHandle, source: &str) {
  let _ = app.emit(
    "app-lock-background",
    serde_json::json!({ "source": source }),
  );
}

/// Notify the frontend that an external entry point (tray / shortcut /
/// single-instance / notification / deep link) surfaced the app while
/// locked, so it can (re-)assert the lock screen instead of any
/// content navigation. No-op when not locked.
pub fn emit_entry_while_locked(app: &AppHandle, source: &str) {
  if is_locked() {
    let _ = app.emit(
      "app-lock-entry",
      serde_json::json!({ "source": source }),
    );
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn gate_state_and_notification_sanitizing() {
    // One test fn: the gate is process-global state.
    set_state(false, true);
    assert!(!is_enabled());
    assert!(!is_locked(), "disabled lock must never gate");

    set_state(true, true);
    assert!(is_enabled());
    assert!(is_locked());
    let (title, body) = sanitize_notification("Muse · 小号".into(), "回复正文".into());
    assert_eq!(title, LOCKED_NOTIFICATION_TITLE);
    assert_eq!(body, "智能组织引擎有新回复");

    set_state(true, false);
    assert!(!is_locked());
    let (title, body) = sanitize_notification("Muse · 小号".into(), "回复正文".into());
    assert_eq!(title, "Muse · 小号");
    assert_eq!(body, "回复正文");

    set_state(false, false);
    let (title, body) = sanitize_notification_if(true, "t".into(), "b".into());
    assert_eq!(body, LOCKED_NOTIFICATION_BODY);
    assert_eq!(title, LOCKED_NOTIFICATION_TITLE);
  }
}
