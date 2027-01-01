use super::*;

/// Auth health ledger: append-only file log under app_data_dir/logs.
/// Lines are `ts_ms provider uuid event reason`. Cookie/token values must
/// never be passed as `reason`.
const KEEPALIVE_PROBE_INTERVAL_MS: u64 = 8 * 3600 * 1000;
const KEEPALIVE_MAX_PER_TICK: usize = 4;

/// Probe ticks can be triggered from two clocks: the tokio 30-minute
/// timer (desktop / foreground Android) and the Android foreground
/// service alarm (Doze-proof). This guard makes overlapping triggers
/// collapse into one run. Process-wide is fine: one SessionManager.
static KEEPALIVE_TICK_RUNNING: std::sync::atomic::AtomicBool =
  std::sync::atomic::AtomicBool::new(false);

struct KeepaliveTickGuard;

impl KeepaliveTickGuard {
  fn try_acquire() -> Option<Self> {
    if KEEPALIVE_TICK_RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
      None
    } else {
      Some(Self)
    }
  }
}

impl Drop for KeepaliveTickGuard {
  fn drop(&mut self) {
    KEEPALIVE_TICK_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
  }
}

pub(super) fn append_auth_event_log(
  app_data_dir: &Path,
  provider_id: &str,
  uuid: &str,
  event: &str,
  reason: &str,
) {
  crate::platform::append_auth_event_log(app_data_dir, provider_id, uuid, event, reason);
}

fn keepalive_hash(uuid: &str) -> u64 {
  // FNV-1a: stable across runs so stagger slots do not reshuffle on restart.
  let mut hash: u64 = 0xcbf29ce484222325;
  for byte in uuid.as_bytes() {
    hash ^= *byte as u64;
    hash = hash.wrapping_mul(0x100000001b3);
  }
  hash
}

/// Parse `exp` (seconds) from a JWT-shaped Cue session token, if it is one.
/// Returns expiry in ms. Any parse failure yields None and must not affect
/// the caller's normal flow. The token value itself is never logged.
pub(super) fn cue_token_exp_ms(token: &str) -> Option<u64> {
  use base64::Engine as _;
  let payload = token.trim().split('.').nth(1)?;
  let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
    .decode(payload.trim_end_matches('='))
    .ok()?;
  let value: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
  let exp_secs = value.get("exp")?.as_u64()?;
  exp_secs.checked_mul(1000)
}

impl SessionManager {
  #[cfg_attr(not(desktop), allow(dead_code))]
  pub(super) fn keepalive_pinned_keys(locked: &InnerState) -> HashSet<AccountKey> {
    locked
      .store
      .accounts
      .iter()
      .filter(|a| a.keepalive_pinned)
      .map(|a| AccountKey {
        provider_id: a.provider_id.clone(),
        uuid: a.uuid.clone(),
      })
      .collect()
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub(super) fn is_keepalive_pinned(locked: &InnerState, key: &AccountKey) -> bool {
    locked
      .store
      .accounts
      .iter()
      .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.keepalive_pinned)
  }

  /// Locked core: toggle + profile stamp + persist + mark dirty.
  /// Returns whether anything changed. Split out for tests.
  pub(super) fn apply_keepalive_pinned_locked(
    &self,
    locked: &mut InnerState,
    provider_id: &ProviderId,
    uuid: &str,
    enabled: bool,
  ) -> Result<bool, String> {
    let idx = locked
      .store
      .accounts
      .iter()
      .position(|a| &a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到对应的账号记录".to_string())?;
    if locked.store.accounts[idx].keepalive_pinned == enabled {
      return Ok(false);
    }
    let prev_pinned = locked.store.accounts[idx].keepalive_pinned;
    let prev_profile_ts = locked.store.accounts[idx].profile_updated_at_ms;
    locked.store.accounts[idx].keepalive_pinned = enabled;
    // Keepalive pin is part of the manual profile group: stamp
    // it (strictly newer than the stamp it replaces) so unpin
    // propagates instead of OR-merging back on sync.
    locked.store.accounts[idx].profile_updated_at_ms =
      now_ms().max(prev_profile_ts.saturating_add(1));
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts[idx].keepalive_pinned = prev_pinned;
      locked.store.accounts[idx].profile_updated_at_ms = prev_profile_ts;
      return Err(err);
    }
    self.mark_store_dirty();
    append_auth_event_log(
      &locked.app_data_dir,
      provider_id.as_str(),
      uuid,
      if enabled { "keepalive_pinned" } else { "keepalive_unpinned" },
      "user_toggle",
    );
    Ok(true)
  }

  pub async fn set_account_keepalive_pinned(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let snap = {
      let mut locked = self.inner.lock().await;
      self.apply_keepalive_pinned_locked(&mut locked, &provider_id, &uuid, enabled)?;
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// Manual login confirmation for generic web providers whose pages
  /// expose no reliable auth signal. The probe watcher records
  /// eligibility (primary host, off the login path, no visible login
  /// input, substantial page). On desktop a fresh eligible record is
  /// required so a stale page state cannot confirm a logged-out
  /// account; mobile (no probe record) and custom providers rely on
  /// the user's explicit assertion. A later probe that clearly
  /// reports logged-out still overrides this state through the normal
  /// apply_logged_out_state path.
  pub async fn confirm_account_logged_in(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    if !provider_id.is_custom() && !provider_id.is_generic_web() {
      return Err("该服务有专用登录判定，无需手动确认".to_string());
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let key = AccountKey {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
      };
      let record = locked.manual_confirm_eligible.get(&key).copied();
      let fresh_eligible = matches!(
        record,
        Some((true, ts)) if now_ms().saturating_sub(ts) <= 15 * 60_000
      );
      if cfg!(desktop) && !provider_id.is_custom() && !fresh_eligible {
        return Err(
          "请先打开账号页面完成登录，停留在主域名非登录页后再手动确认".to_string(),
        );
      }
      if let Some((false, ts)) = record {
        if now_ms().saturating_sub(ts) <= 15 * 60_000 {
          return Err("当前页面不满足手动确认条件（需在主域名、非登录页且无登录表单）".to_string());
        }
      }
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let acc = &mut locked.store.accounts[idx];
      Self::apply_manual_confirm(acc, now_ms());
      locked.account_page_errors.remove(&key);
      locked.manual_confirm_eligible.remove(&key);
      locked.persist_metadata()?;
      append_auth_event_log(
        &locked.app_data_dir,
        provider_id.as_str(),
        &uuid,
        "manual_confirm",
        "user_asserted_logged_in",
      );
      Self::snapshot_from_locked(&locked)
    };
    // Same push discipline as the probe path: the confirmed green
    // state (and the cookie behind it) must reach the sync snapshot
    // promptly, or other devices keep showing grey.
    self.mark_store_dirty();
    self.schedule_auth_cloud_push(app);
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// Field updates for a manual login confirmation. auth_updated_at_ms
  /// must advance (sync adjudication compares it -- an unstamped
  /// confirm lost to every other device's older copy) and
  /// synced_cookie_hash must clear (the locally confirmed cookie set
  /// is no longer "identical to what sync imported", so the next
  /// bundle re-exports it instead of skipping on hash equality).
  pub(super) fn apply_manual_confirm(acc: &mut AccountRecord, now: u64) {
    acc.auth_state = AuthState::Authenticated;
    acc.auth_updated_at_ms = now;
    acc.last_session_verified_at_ms = now;
    acc.last_auth_event = "manual_confirm".to_string();
    acc.synced_cookie_hash = String::new();
    if acc.auto_alias && (acc.alias == "待登录账号" || acc.alias.trim().is_empty()) {
      acc.alias = "已登录账号".to_string();
    }
  }

  /// Cold-account session probe. Runs every 30 minutes; an account is due
  /// when it has not been verified for over 8 hours. Never-verified
  /// accounts are staggered by uuid hash across the first 16 ticks so a
  /// fresh install does not probe everything at once. At most 4 accounts
  /// per tick, processed sequentially; consecutive same-provider probes
  /// are spaced 30-90s. Failures never pop a notice: protocol outcomes
  /// already distinguish NeedsAuth (401 only; 403 is blocked) from transient errors
  /// (429/network -> FallbackWebView), and only NeedsAuth marks logout
  /// through the existing refresh paths.
  pub(super) async fn run_keepalive_probe_tick(self: &Arc<Self>, app: &AppHandle, tick_index: u64) {
    let Some(_tick_guard) = KeepaliveTickGuard::try_acquire() else {
      return;
    };
    let now = now_ms();
    let due: Vec<AccountKey> = {
      let mut locked = self.inner.lock().await;
      let mut candidates: Vec<(u64, u64, AccountKey)> = locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          // Muse/Hark Unknown+lightweight is a pending auth
          // confirmation: keepalive must keep probing it (also
          // after a restart lost the in-memory streak) until it
          // recovers to Authenticated or confirms LoggedOut.
          (a.auth_state == AuthState::Authenticated
            || (a.auth_state == AuthState::Unknown
              && a.lightweight_chat
              && (a.provider_id.is_muse() || a.provider_id.is_hark())))
            && !a.provider_id.is_custom()
            && !a.provider_id.is_external()
        })
        .filter_map(|a| {
          let key = AccountKey {
            provider_id: a.provider_id.clone(),
            uuid: a.uuid.clone(),
          };
          if locked.store.pending_cleanup.contains(&key) {
            return None;
          }
          let pending_confirm = a.auth_state == AuthState::Unknown;
          let pacing_ms = if pending_confirm {
            MUSE_HARK_AUTH_RECENT_SEPARATION_MS
          } else {
            KEEPALIVE_PROBE_INTERVAL_MS
          };
          if locked
            .keepalive_last_probe_ms
            .get(&key)
            .is_some_and(|&t| now.saturating_sub(t) < pacing_ms)
          {
            return None;
          }
          let last = a.last_session_verified_at_ms;
          let eligible = if pending_confirm {
            true
          } else if last == 0 {
            keepalive_hash(&a.uuid) % 16 <= tick_index.min(15)
          } else {
            now.saturating_sub(last) > KEEPALIVE_PROBE_INTERVAL_MS
          };
          // Pending confirmations sort first (last = 0).
          eligible.then_some((
            if pending_confirm { 0 } else { last },
            keepalive_hash(&a.uuid),
            key,
          ))
        })
        .collect();
      candidates.sort_by_key(|(last, hash, _)| (*last, *hash));
      candidates.truncate(KEEPALIVE_MAX_PER_TICK);
      let keys: Vec<AccountKey> = candidates.into_iter().map(|(_, _, k)| k).collect();
      for key in &keys {
        locked.keepalive_last_probe_ms.insert(key.clone(), now);
      }
      keys
    };

    let mut prev_provider: Option<ProviderId> = None;
    for key in due {
      if prev_provider.as_ref() == Some(&key.provider_id) {
        let spacing_secs = 30 + (keepalive_hash(&key.uuid) % 61);
        tokio::time::sleep(std::time::Duration::from_secs(spacing_secs)).await;
      }
      prev_provider = Some(key.provider_id.clone());
      self.probe_one_account(app, &key).await;
      self.check_egress_ip(app, &key).await;
    }
  }

  async fn probe_one_account(self: &Arc<Self>, app: &AppHandle, key: &AccountKey) {
    let pid = &key.provider_id;
    if pid.is_cue() {
      let _ = self
        .refresh_cue_account_status_with_notice(app, &key.uuid, false)
        .await;
    } else if pid.is_gemini()
      && !self
        .inner
        .lock()
        .await
        .store
        .accounts
        .iter()
        .any(|a| a.provider_id == *pid && a.uuid == key.uuid && a.lightweight_chat)
    {
      // Gemini web mode: session lives in the WebView profile and is
      // judged by the page probe / cookie presence, never by protocol
      // replay (which can 403 and would mark a good web login out).
      // Exception: identity-binding backfill for a green-but-unbound
      // account, whose cookie would otherwise never sync.
      let _ = self.backfill_gemini_identity_binding(app, &key).await;
      #[cfg(desktop)]
      self.refresh_account_cookie_expiry(app, key.clone(), false).await;
    } else if pid.is_hark() || pid.is_muse() || pid.is_xiaodou() || pid.is_dot() || pid.is_gemini() {
      // These branches are pure protocol status checks; they do not depend
      // on the lightweight_chat toggle (that only gates UI/direct-chat
      // routing), so probing is safe with the toggle off.
      if pid.is_dot() {
        self.maybe_refresh_dot_token_early(key).await;
      }
      let _ = self
        .refresh_lightweight_account_status(app, key.clone(), false)
        .await;
    } else {
      // WebView-only providers (instinct / lightvela / custom sites):
      // desktop can only read cookie expiry from the profile without
      // opening a page. That does not verify the session, so it does not
      // update last_session_verified_at_ms; the attempt map still paces it.
      #[cfg(desktop)]
      self.refresh_account_cookie_expiry(app, key.clone(), false).await;
      #[cfg(not(desktop))]
      let _ = app;
    }
    let (app_data_dir, auth_label) = {
      let locked = self.inner.lock().await;
      let label = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .map(|a| match a.auth_state {
          AuthState::Authenticated => "authenticated",
          AuthState::LoggedOut => "logged_out",
          AuthState::Unknown => "unknown",
        })
        .unwrap_or("missing");
      (locked.app_data_dir.clone(), label)
    };
    append_auth_event_log(
      &app_data_dir,
      pid.as_str(),
      &key.uuid,
      "probe",
      &format!("auth_after={auth_label}"),
    );
  }

  /// Dot: refresh the OAuth token proactively when it expires within 24h,
  /// instead of waiting for the 5-minute window inside resolve_session_info
  /// (which only runs when the account is actually used).
  async fn maybe_refresh_dot_token_early(self: &Arc<Self>, key: &AccountKey) {
    let (proxy_url, profile_dir, app_data_dir) = {
      let locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return;
      };
      let proxy = Self::resolve_account_effective_proxy(&locked.store, acc)
        .ok()
        .flatten();
      (
        proxy,
        locked.app_data_dir.join("profiles").join(&key.uuid),
        locked.app_data_dir.clone(),
      )
    };
    let Some(creds) = crate::protocol_dot::load_oauth_credentials(&profile_dir) else {
      return;
    };
    let expiring_soon = creds
      .expires_at_ms
      .is_some_and(|exp| exp <= now_ms().saturating_add(24 * 3600 * 1000));
    if !expiring_soon {
      return;
    }
    let Some(refresh_token) = creds.refresh_token.clone() else {
      append_auth_event_log(
        &app_data_dir,
        key.provider_id.as_str(),
        &key.uuid,
        "dot_token_refresh_skipped",
        "no_refresh_token",
      );
      return;
    };
    match crate::protocol_dot::refresh_oauth_token(proxy_url.as_ref(), &refresh_token, Some(&creds))
      .await
    {
      Ok(refreshed) => {
        let _ = crate::protocol_dot::save_oauth_credentials(&profile_dir, &refreshed);
        append_auth_event_log(
          &app_data_dir,
          key.provider_id.as_str(),
          &key.uuid,
          "dot_token_refreshed",
          "proactive_24h_window",
        );
      }
      Err(err) => {
        append_auth_event_log(
          &app_data_dir,
          key.provider_id.as_str(),
          &key.uuid,
          "dot_token_refresh_failed",
          &err.message,
        );
      }
    }
  }

  /// Egress IP watch: request ipify through the account's effective proxy
  /// (desktop is direct/VPN by slim-build design, so this tracks the VPN
  /// exit). Silent on any failure. A change is logged and surfaced once
  /// via snapshot notice, since IP changes are a common captcha trigger.
  async fn check_egress_ip(self: &Arc<Self>, app: &AppHandle, key: &AccountKey) {
    let (proxy_url, stored_ip, still_authed) = {
      let locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return;
      };
      (
        Self::resolve_account_effective_proxy(&locked.store, acc)
          .ok()
          .flatten(),
        acc.last_egress_ip.clone(),
        acc.auth_state == AuthState::Authenticated,
      )
    };
    if !still_authed {
      return;
    }
    let Ok(client) = crate::protocol_client::build_protocol_http_client(proxy_url.as_ref(), 5)
    else {
      return;
    };
    let Ok(resp) = client.get("https://api64.ipify.org").send().await else {
      return;
    };
    if !resp.status().is_success() {
      return;
    }
    let Ok(body) = resp.text().await else {
      return;
    };
    let ip = body.trim().to_string();
    let looks_like_ip = ip.len() <= 64
      && (ip.contains('.') || ip.contains(':'))
      && ip
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == ':');
    if !looks_like_ip || ip == stored_ip {
      return;
    }
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let (changed, alias) = {
        let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        else {
          return;
        };
        let changed = !target.last_egress_ip.is_empty() && target.last_egress_ip != ip;
        target.last_egress_ip = ip.clone();
        if changed {
          target.last_auth_event = "egress_ip_changed".to_string();
        }
        (changed, target.alias.clone())
      };
      if locked.persist_metadata().is_err() {
        return;
      }
      append_auth_event_log(
        &locked.app_data_dir,
        key.provider_id.as_str(),
        &key.uuid,
        if changed { "egress_ip_changed" } else { "egress_ip_recorded" },
        &format!("ip={ip}"),
      );
      if changed {
        locked.notice = Some(format!(
          "账号「{alias}」出口 IP 已变化（{ip}），如遇验证码多与此有关"
        ));
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };
    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }
  /// Android foreground-service alarm wake. Tokio timers do not
  /// advance while the device sleeps in Doze, so the service wakes
  /// the process every 30 minutes and lands here: run one probe
  /// tick (tick_index saturated so never-verified accounts are all
  /// eligible; the per-account 8h attempt map still paces them)
  /// plus a Gemini cookie-rotation pass.
  pub(super) async fn run_keepalive_wake(self: &Arc<Self>, app: &AppHandle) {
    self.run_keepalive_probe_tick(app, u64::MAX).await;
    self.run_gemini_keepalive_tick(app).await;
  }

  /// Persist the Android keepalive-service toggle and start/stop
  /// the foreground service. Desktop/iOS: setting is stored but has
  /// no effect. Service start failure never fails the command.
  pub async fn set_android_keepalive_service(
    self: &Arc<Self>,
    app: &AppHandle,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      if locked.store.settings.android_keepalive_service != enabled {
        locked.store.settings.android_keepalive_service = enabled;
        locked.persist_metadata()?;
      }
      Self::snapshot_from_locked(&locked)
    };
    #[cfg(target_os = "android")]
    {
      if let Err(err) = crate::platform::mobile::set_keepalive_service(app, enabled).await {
        eprintln!("[keepalive] set_keepalive_service({enabled}) failed: {err}");
      }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn open_battery_optimization_settings(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
      if let Err(err) = crate::platform::mobile::open_battery_optimization_settings(app).await {
        eprintln!("[keepalive] open battery settings failed: {err}");
      }
    }
    #[cfg(not(target_os = "android"))]
    let _ = app;
    Ok(())
  }

}
