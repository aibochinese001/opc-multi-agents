use super::*;

#[derive(Debug, Clone)]
pub(crate) enum ResolvedBrainTarget {
  Protocol {
    account: AccountRecord,
    proxy_url: Option<Url>,
    timezone: Option<String>,
  },
  External(ExternalAgentRecord),
}

enum DirectOutcomeData {
  Protocol {
    target_key: AccountKey,
    proxy_url: Option<Url>,
    timezone: Option<String>,
    cookie_header: String,
    outcome: crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply>,
  },
  External {
    external_agent: ExternalAgentRecord,
    result: Result<String, String>,
  },
}

fn local_brain_display_name() -> &'static str {
  if cfg!(mobile) {
    "本机内置大脑"
  } else {
    "内置大脑"
  }
}

impl SessionManager {
  fn is_local_usable_external_agent(store: &AccountsStoreFile, ext: &ExternalAgentRecord) -> bool {
    if cfg!(not(desktop)) && ext.kind == ExternalAgentKind::LocalCli {
      return false;
    }
    let local_dev_id = store.settings.webdav.sync_device_id.trim();
    if let Some(hid) = ext.host_device_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      if !local_dev_id.is_empty() && hid != local_dev_id {
        return false;
      }
      if local_dev_id.is_empty() && cfg!(mobile) {
        return false;
      }
    }
    true
  }

  fn resolve_protocol_brain_target(
    store: &AccountsStoreFile,
    raw_pid: &str,
    raw_uuid: &str,
  ) -> Option<ResolvedBrainTarget> {
    let pid = ProviderId::parse(raw_pid)?;
    let norm_uuid = normalize_uuid(raw_uuid)?;
    let acc = store.accounts.iter().find(|a| {
      a.provider_id == pid && a.uuid == norm_uuid && a.auth_state != AuthState::LoggedOut
    })?;
    let proxy_url = Self::resolve_account_effective_proxy(store, acc).ok().flatten();
    let timezone = acc.timezone.clone().or_else(|| {
      acc.proxy_pool_id.as_deref().and_then(|pool_id| {
        store
          .proxy_pools
          .iter()
          .find(|p| p.id == pool_id)
          .and_then(|p| p.timezone.clone())
      })
    });
    Some(ResolvedBrainTarget::Protocol {
      account: acc.clone(),
      proxy_url,
      timezone,
    })
  }

  pub(crate) fn resolve_local_brain_targets(store: &AccountsStoreFile) -> Vec<ResolvedBrainTarget> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in &store.settings.computer_use.local_brain_agent_keys {
      let Some((prefix, id)) = raw.split_once(':') else {
        continue;
      };
      let prefix = prefix.trim();
      let id = id.trim();
      if id.is_empty() {
        continue;
      }
      if matches!(prefix, "api" | "cli") {
        if let Some(ext) = store.external_agents.iter().find(|e| e.id == id) {
          if Self::is_local_usable_external_agent(store, ext) && seen.insert(format!("ext:{}", ext.id)) {
            out.push(ResolvedBrainTarget::External(ext.clone()));
          }
        }
      } else if let Some(target) = Self::resolve_protocol_brain_target(store, prefix, id) {
        if let ResolvedBrainTarget::Protocol { ref account, .. } = target {
          let dedup = format!("{}:{}", account.provider_id.as_str(), account.uuid);
          if seen.insert(dedup) {
            out.push(target);
          }
        }
      }
    }
    let fallback_ids = [
      store.settings.computer_use.local_brain_agent_id.as_deref(),
      Some(crate::storage::local_brain_channel_uuid()),
    ];
    for bid_opt in fallback_ids {
      let Some(bid) = bid_opt else {
        continue;
      };
      if let Some(ext) = store.external_agents.iter().find(|e| e.id == bid) {
        if Self::is_local_usable_external_agent(store, ext) && seen.insert(format!("ext:{}", ext.id)) {
          out.push(ResolvedBrainTarget::External(ext.clone()));
        }
      }
    }
    out
  }

  fn prepare_direct_external_or_brain_send(
    locked: &InnerState,
    key: &AccountKey,
  ) -> Result<(String, Option<ExternalAgentRecord>, Option<String>, Vec<ResolvedBrainTarget>), String> {
    let ext_opt = locked
      .store
      .external_agents
      .iter()
      .find(|e| e.account_key() == *key)
      .cloned();
    if crate::storage::is_local_brain_channel_key(key) {
      let brain_targets = Self::resolve_local_brain_targets(&locked.store);
      let alias = ext_opt
        .as_ref()
        .map(|e| e.name.clone())
        .unwrap_or_else(|| local_brain_display_name().to_string());
      if brain_targets.len() == 1 {
        if let ResolvedBrainTarget::External(single_ext) = &brain_targets[0] {
          let target_dev = Self::resolve_remote_target_for_external(locked, single_ext);
          return Ok((alias, Some(single_ext.clone()), target_dev, Vec::new()));
        }
      }
      if !brain_targets.is_empty() {
        return Ok((alias, None, None, brain_targets));
      }
      if let Some(ext) = ext_opt {
        let target_dev = Self::resolve_remote_target_for_external(locked, &ext);
        return Ok((alias, Some(ext), target_dev, Vec::new()));
      }
      return Err("请先配置内置大脑模型或选择已登录的 Agent 账号".to_string());
    }
    let ext = ext_opt.ok_or_else(|| "未找到对应的 API / CLI 成员配置".to_string())?;
    let target_dev = Self::resolve_remote_target_for_external(locked, &ext);
    Ok((ext.name.clone(), Some(ext), target_dev, Vec::new()))
  }

  #[cfg(desktop)]
  #[cfg_attr(not(has_local_extensions), allow(dead_code))]
  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn run_gateway_protocol_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    target_key: &AccountKey,
    proxy_url: Option<Url>,
    timezone: Option<String>,
    prompt: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
    let dot_profile_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.join("profiles").join(&target_key.uuid)
    };
    let cookie_header = match self.read_protocol_cookie_header_for_key(app, target_key).await {
      Ok(c) => c,
      Err(hint) => {
        if target_key.provider_id.is_dot()
          && crate::protocol_dot::has_oauth_credentials(&dot_profile_dir)
        {
          String::new()
        } else {
          return crate::protocol_client::ProtocolOutcome::NeedsAuth(hint);
        }
      }
    };
    let has_dot_auth = target_key.provider_id.is_dot()
      && (crate::protocol_dot::has_oauth_credentials(&dot_profile_dir)
        || crate::protocol_dot::has_dot_auth_cookie(&cookie_header));
    if cookie_header.trim().is_empty() && !has_dot_auth {
      return crate::protocol_client::ProtocolOutcome::NeedsAuth(
        "未检测到该账号的有效登录状态，请先完成登录".to_string(),
      );
    }

    let _muse_turn = self.lock_muse_turn(target_key).await;
    let initial_outcome = if target_key.provider_id.is_hark() {
      crate::protocol_hark::send_and_poll_reply(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        prompt,
        attachments,
        None,
        progress_tx.clone(),
        None,
      )
      .await
    } else if target_key.provider_id.is_muse() {
      self
        .send_muse_side_chat_with_tracking(
          target_key,
          "智能组织引擎网关旁聊",
          proxy_url.as_ref(),
          &cookie_header,
          prompt,
          attachments,
          progress_tx.clone(),
          None,
        )
        .await
    } else if target_key.provider_id.is_cue() {
      let _cue_guard = self.acquire_cue_ws_turn(&target_key.uuid).await;
      crate::protocol_cue::send_and_stream_reply(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        prompt,
        None,
        progress_tx.clone(),
      )
      .await
    } else if target_key.provider_id.is_xiaodou() {
      crate::protocol_xiaodou::send_and_stream_reply(
        proxy_url.as_ref(),
        &cookie_header,
        prompt,
        true,
        progress_tx.clone(),
        None,
      )
      .await
    } else if target_key.provider_id.is_gemini() {
      let (bound_identity_email, bound_auth_user) =
        self.gemini_bound_identity(target_key).await;
      crate::protocol_gemini::send_and_stream_reply_with_identity(
        &dot_profile_dir,
        &target_key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
        prompt,
        attachments,
        None,
        progress_tx.clone(),
        bound_identity_email.as_deref(),
        bound_auth_user,
      )
      .await
    } else if target_key.provider_id.is_dot() {
      match crate::protocol_dot::send_and_stream_reply_with_meta(
        &dot_profile_dir,
        proxy_url.as_ref(),
        &cookie_header,
        prompt,
        None,
        progress_tx.clone(),
        None,
        false,
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(res) => {
          crate::protocol_client::ProtocolOutcome::Ok(res.reply)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(m) => {
          crate::protocol_client::ProtocolOutcome::NeedsAuth(m)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(m) => {
          crate::protocol_client::ProtocolOutcome::FallbackWebView(m)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        },
      }
    } else {
      crate::protocol_client::ProtocolOutcome::FallbackWebView(
        "本地网关仅支持协议账号（Muse / Hark / Cue / 小豆 / Dot）".to_string(),
      )
    };

    let outcome = auto_resolve_protocol_approvals(
      &target_key.provider_id,
      proxy_url.as_ref(),
      &cookie_header,
      None,
      &self.auto_approve,
      true,
      initial_outcome,
      progress_tx,
    )
    .await;
    if target_key.provider_id.is_gemini() {
      self
        .apply_gemini_pending_set_cookies(app, target_key)
        .await;
    }
    if matches!(outcome, crate::protocol_client::ProtocolOutcome::NeedsAuth(_)) {
      self.invalidate_windows_protocol_cookie_cache(&base_account_key(target_key));
    }
    outcome
  }
  pub(super) fn uses_native_direct_stage(acc: &AccountRecord) -> bool {
    acc.provider_id.is_cue()
      || acc.provider_id.is_dot()
      // Gemini is cookie-only: a logged-out Gemini account always
      // lands on the native Cookie-import card and never opens a
      // WebView (which would bounce to the Google sign-in page),
      // whatever the persisted protocol/web mode flag says. Unknown
      // (just imported/synced, pending verification) and
      // Authenticated accounts keep opening the web page as before.
      || (acc.provider_id.is_gemini()
        && (acc.lightweight_chat || acc.auth_state == AuthState::LoggedOut))
      // Claude/ChatGPT are cookie-only with no protocol mode:
      // logged out lands on the Cookie-import card, never a
      // WebView (which would bounce to claude.ai/login or
      // auth.openai.com); Unknown/Authenticated open the
      // web-isolated chat page.
      || ((acc.provider_id.is_claude() || acc.provider_id.is_chatgpt())
        && acc.auth_state == AuthState::LoggedOut)
      || (acc.provider_id.is_xiaodou() && (!cfg!(desktop) || acc.lightweight_chat))
      // Muse/Hark lightweight is a persisted user choice: an
      // auth flip (Unknown pending confirmation, or confirmed
      // LoggedOut) must not make the session stage vanish and
      // kick the user out of the chat they are typing/generating
      // in. The stage renders history/draft with a re-auth
      // warning; sending stays gated by direct_send_auth_allowed.
      // Mirrors usesNativeDirectStage in the frontend.
      || ((acc.provider_id.is_hark() || acc.provider_id.is_muse())
        && acc.lightweight_chat)
  }

  /// Direct-send auth gate. Muse/Hark Unknown+lightweight is
  /// pending confirmation, not logged out: sending must stay
  /// possible so a misjudged probe does not block the chat, and
  /// the protocol attempt itself judges the session (NeedsAuth
  /// reply if truly expired). Every other provider/state keeps
  /// the Authenticated requirement.
  pub(super) fn direct_send_auth_allowed(acc: &AccountRecord) -> bool {
    acc.auth_state == AuthState::Authenticated
      || (acc.auth_state == AuthState::Unknown
        && acc.lightweight_chat
        && (acc.provider_id.is_hark() || acc.provider_id.is_muse()))
  }

  pub(super) fn direct_generating_for(&self, key: &AccountKey) -> bool {
    self
      .direct_inflight_cancels
      .lock()
      .map(|map| {
        map
          .keys()
          .any(|(pid, uuid, _)| pid == &key.provider_id && uuid == &key.uuid)
      })
      .unwrap_or(false)
  }

  /// Claim one confirmation re-probe slot for a pending
  /// Muse/Hark verdict (deduped and capped via the streak).
  async fn claim_muse_hark_auth_reprobe(&self, key: &AccountKey) -> bool {
    if !key.provider_id.is_muse() && !key.provider_id.is_hark() {
      return false;
    }
    let mut locked = self.inner.lock().await;
    let now = now_ms();
    match locked.muse_hark_logged_out_streak.get_mut(key) {
      Some(entry)
        if entry.reprobes_scheduled < MUSE_HARK_AUTH_REPROBE_MAX
          && now >= entry.reprobe_not_before_ms =>
      {
        entry.reprobes_scheduled = entry.reprobes_scheduled.saturating_add(1);
        entry.reprobe_not_before_ms = now.saturating_add(MUSE_HARK_AUTH_REPROBE_DELAY_MS);
        true
      }
      _ => false,
    }
  }

  /// Schedule the delayed confirmation re-probe for a Muse/Hark
  /// account with a pending logged-out verdict. Synchronous
  /// spawn (claiming happens inside the task) so the refresh
  /// future stays Send. While a direct reply is still
  /// generating at fire time, the probe itself is deferred
  /// (looped, capped) instead of running against the live
  /// session.
  pub(super) fn schedule_muse_hark_auth_reprobe(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
  ) {
    if !key.provider_id.is_muse() && !key.provider_id.is_hark() {
      return;
    }
    let mgr = Arc::clone(self);
    let app_bg = app.clone();
    tauri::async_runtime::spawn(async move {
      if !mgr.claim_muse_hark_auth_reprobe(&key).await {
        return;
      }
      loop {
        tokio::time::sleep(std::time::Duration::from_millis(
          MUSE_HARK_AUTH_REPROBE_DELAY_MS,
        ))
        .await;
        // Account may have recovered / been removed meanwhile.
        let pending = {
          let locked = mgr.inner.lock().await;
          locked.muse_hark_logged_out_streak.contains_key(&key)
            && locked.store.accounts.iter().any(|a| {
              a.provider_id == key.provider_id
                && a.uuid == key.uuid
                && a.auth_state != AuthState::LoggedOut
            })
        };
        if !pending {
          return;
        }
        if mgr.direct_generating_for(&key) {
          if mgr.claim_muse_hark_auth_reprobe(&key).await {
            continue;
          }
          return;
        }
        let _ = mgr
          .refresh_lightweight_account_status(&app_bg, key, false)
          .await;
        return;
      }
    });
  }

  /// A synced-green Gemini account (sender verified the web page,
  /// cookie imported via sync) must not be judged logged out by a
  /// local protocol replay NeedsAuth: protocol replay can 403 a
  /// login the web page accepts. Downgrade to Unknown and fall
  /// back to the web stage; only the web probe / cookie-only block
  /// may then conclusively mark it logged out.
  pub(super) fn gemini_protocol_needs_auth_falls_back_to_web(
    auth_state: &AuthState,
  ) -> bool {
    // Protocol replay NeedsAuth is never conclusive for Gemini:
    // the web page may accept a login protocol replay 403s, in
    // Authenticated and Unknown alike, synced or local. Only the
    // web probe / cookie-only block may judge logged out. The
    // fallback is a local repair, not a mode decision: it does
    // not stamp mode_updated_at_ms, so it never propagates as a
    // mode change to other devices.
    *auth_state != AuthState::LoggedOut
  }

  /// Pure fallback transition: Unknown + web mode, with mode and
  /// auth timestamps untouched (a local repair, not a mode/auth
  /// decision, so it never propagates as one). LoggedOut is never
  /// revived by a protocol failure.
  pub(super) fn gemini_fallback_transition(
    auth_state: &AuthState,
    mode_updated_at_ms: u64,
    auth_updated_at_ms: u64,
  ) -> Option<(AuthState, bool, u64, u64)> {
    if *auth_state == AuthState::LoggedOut {
      return None;
    }
    Some((
      AuthState::Unknown,
      false,
      mode_updated_at_ms,
      auth_updated_at_ms,
    ))
  }

  /// User-facing copy for a transient status-check failure
  /// (FallbackWebView: network / 429 / blocked transport). Like
  /// Cue's, deliberately free of failure/error wording so the
  /// frontend keeps it an auto-dismissing info notice instead of
  /// a sticky error banner; the raw detail is logged, not shown.
  pub(super) fn transient_status_notice(provider_id: &ProviderId) -> &'static str {
    if provider_id.is_hark() {
      "Hark 网络暂时连不上，稍后自动重试"
    } else if provider_id.is_muse() {
      "Muse 网络暂时连不上，稍后自动重试"
    } else if provider_id.is_xiaodou() {
      "小豆网络暂时连不上，稍后自动重试"
    } else if provider_id.is_gemini() {
      "Gemini 网络暂时连不上，稍后自动重试"
    } else if provider_id.is_dot() {
      "ChatGPT Dot 网络暂时连不上，稍后自动重试"
    } else if provider_id.is_cue() {
      crate::protocol_cue::CUE_TRANSIENT_NOTICE
    } else {
      "网络暂时连不上，稍后自动重试"
    }
  }

  pub(super) fn log_transient_status_failure(provider_id: &ProviderId, err: &str) {
    eprintln!(
      "[status] {} status check transient failure: {}",
      provider_id.as_str(),
      crate::protocol_client::strip_url_tokens(err)
    );
  }

  /// Shared Gemini protocol-failure fallback for direct send and
  /// brain-target send: NeedsAuth and 403-blocked outcomes fall
  /// back to web mode pending confirmation, never judged logged
  /// out. 429/network outcomes must not call this. Group chat
  /// never calls this (log only, no mode switch). The mode/auth
  /// transition always lands; `emit_notice` only gates the
  /// banner (send paths pass true, background checks false).
  pub(super) async fn apply_gemini_protocol_fallback_to_web(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    reason_kind: &str,
    emit_notice: bool,
  ) -> bool {
    if !key.provider_id.is_gemini() {
      return false;
    }
    let (applied, app_data_dir) = {
      let mut locked = self.inner.lock().await;
      let app_data_dir = locked.app_data_dir.clone();
      let target = locked
        .store
        .accounts
        .iter_mut()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid);
      match target {
        Some(target) => match Self::gemini_fallback_transition(
          &target.auth_state,
          target.mode_updated_at_ms,
          target.auth_updated_at_ms,
        ) {
          Some((auth_state, lightweight, mode_ts, auth_ts)) => {
            target.auth_state = auth_state;
            target.lightweight_chat = lightweight;
            target.mode_updated_at_ms = mode_ts;
            target.auth_updated_at_ms = auth_ts;
            let _ = locked.persist_metadata();
            if emit_notice {
              locked.notice = Some(
                "Gemini 协议校验未通过，已回退网页模式待确认（未判定登出）；请打开账号网页确认，仍无法登录再重新导入 Cookie"
                  .to_string(),
              );
            }
            (true, app_data_dir)
          }
          None => (false, app_data_dir),
        },
        None => (false, app_data_dir),
      }
    };
    if applied {
      super::keepalive::append_auth_event_log(
        &app_data_dir,
        key.provider_id.as_str(),
        &key.uuid,
        "gemini_fallback_web",
        &format!("kind={reason_kind}"),
      );
      let snap = {
        let locked = self.inner.lock().await;
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
    }
    applied
  }

  /// Drain Set-Cookie rotations captured by Gemini protocol
  /// requests (rotate / /app / stream) into the profile and mark
  /// the store dirty so they sync. The queue is validated
  /// against the current profile cookie's PSID fingerprint, so
  /// rotations from a replaced login are discarded. After a
  /// successful write-back an already-Authenticated account
  /// advances its sync stamp (see gemini_rotation_sync_stamp):
  /// write-back alone never greens or downgrades an account,
  /// but a green receiver at the previous equal stamp must
  /// accept the rotated TS/OSID rather than reject it.
  pub(super) async fn apply_gemini_pending_set_cookies(
    self: &std::sync::Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
  ) {
    if !key.provider_id.is_gemini() {
      return;
    }
    let current_header = self
      .read_protocol_cookie_header_for_key(app, key)
      .await
      .unwrap_or_default();
    let specs = crate::protocol_gemini::drain_gemini_set_cookies_for(
      &key.uuid,
      &current_header,
    );
    if specs.is_empty() {
      return;
    }
    let has_live_rotation = specs.iter().any(|c| {
      crate::protocol_gemini::is_gemini_auth_cookie_name(&c.name)
        && !c.value.trim().is_empty()
        && !c.max_age_secs.is_some_and(|n| n <= 0)
    });
    // Collapse same-name scopes by domain rank, unify auth
    // domains to .google.com (host-scoped OSID/LSID keep their
    // winner domain), and expire same-name copies in every
    // other google scope/path, OSID/LSID included.
    let expanded = crate::protocol_gemini::expand_gemini_rotation_writeback(specs);
    let written = self
      .apply_protocol_set_cookies(app, key, &expanded, false)
      .await;
    if written {
      {
        let mut locked = self.inner.lock().await;
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          if let Some(stamp) = Self::gemini_rotation_sync_stamp(
            &target.auth_state,
            target.identity_mismatch,
            has_live_rotation,
            target.auth_updated_at_ms,
            now_ms(),
          ) {
            target.auth_updated_at_ms = stamp;
            let _ = locked.persist_metadata();
          }
        }
      }
      self.mark_store_dirty();
    }
  }

  /// Providers whose native-protocol direct chat is implemented.
  /// Gemini belongs here: protocol_gemini already serves group chat,
  /// IM bridge, translation and the gateway; omitting it from the
  /// direct send/retry guards was the "暂不支持原生协议单聊" bug.
  pub(super) fn supports_native_direct_chat(provider_id: &ProviderId) -> bool {
    provider_id.is_cue()
      || provider_id.is_hark()
      || provider_id.is_muse()
      || provider_id.is_xiaodou()
      || provider_id.is_dot()
      || provider_id.is_gemini()
      || provider_id.is_external()
  }

  /// URL to open when switching back to web mode. Only https thread
  /// URLs may ride pending_open_urls into the WebView; a Gemini
  /// thread state (gemini://cid/rid/rcid) is protocol-internal and
  /// must never be navigated to — Gemini falls back to its bound
  /// slot entry URL instead.
  pub(super) fn pending_open_url_for_web_mode(
    provider_id: &ProviderId,
    thread_url: Option<&str>,
    bound_auth_user: Option<u32>,
  ) -> Option<String> {
    if provider_id.is_gemini() {
      return Some(crate::protocol_gemini::gemini_entry_url(bound_auth_user));
    }
    thread_url
      .map(str::trim)
      .filter(|tu| tu.starts_with("https://") && Self::is_direct_thread_url(provider_id, tu))
      .map(str::to_string)
  }

  /// The account's bound Google identity, read fresh at send time so
  /// every Gemini protocol send (direct/group/IM/translation/gateway)
  /// resolves its session against the same binding.
  pub(super) async fn gemini_bound_identity(
    &self,
    key: &AccountKey,
  ) -> (Option<String>, Option<u32>) {
    let locked = self.inner.lock().await;
    locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      .map(|a| (a.bound_identity_email.clone(), a.bound_auth_user))
      .unwrap_or((None, None))
  }

  /// Identity-binding backfill: a Gemini account can be green
  /// locally while bound_identity_email was never read (web probe
  /// could not see it), which silently withholds its cookie from
  /// sync export forever. Probe the protocol session once to
  /// backfill email+slot; failure never downgrades auth state.
  /// On success the account becomes syncable and a push is
  /// scheduled. Returns true when binding now holds.
  pub(super) async fn backfill_gemini_identity_binding(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
  ) -> bool {
    if !key.provider_id.is_gemini() {
      return false;
    }
    let (proxy_url, profile_dir, bound_email, bound_slot) = {
      let locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return false;
      };
      if acc.auth_state != AuthState::Authenticated || acc.identity_mismatch {
        return false;
      }
      if crate::protocol_gemini::normalize_identity_email(
        acc.bound_identity_email.as_deref(),
      )
      .is_some()
        && acc.bound_auth_user.is_some()
      {
        return true;
      }
      let Ok(proxy) = Self::resolve_account_effective_proxy(&locked.store, acc) else {
        return false;
      };
      (
        proxy,
        locked.app_data_dir.join("profiles").join(&key.uuid),
        acc.bound_identity_email.clone(),
        acc.bound_auth_user,
      )
    };
    let Ok(cookie_header) = self.read_protocol_cookie_header_for_key(app, key).await else {
      return false;
    };
    let outcome = crate::protocol_gemini::resolve_session_info_with_identity(
      &profile_dir,
      &key.uuid,
      proxy_url.as_ref(),
      &cookie_header,
      true,
      bound_email.as_deref(),
      bound_slot,
    )
    .await;
    self.apply_gemini_pending_set_cookies(app, key).await;
    match outcome {
      crate::protocol_client::ProtocolOutcome::Ok(st) => {
        // Bind directly (apply_detected_metadata's future is not
        // Send, so it cannot run in the spawned backfill task).
        let email =
          crate::protocol_gemini::normalize_identity_email(st.email.as_deref());
        let snap_opt = {
          let mut locked = self.inner.lock().await;
          let mut changed = false;
          if let Some(target) = locked
            .store
            .accounts
            .iter_mut()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          {
            if let Some(slot) = st.auth_user {
              if target.bound_auth_user != Some(slot) {
                target.bound_auth_user = Some(slot);
                changed = true;
              }
            }
            if target.bound_identity_email.is_none() && email.is_some() {
              target.bound_identity_email = email;
              changed = true;
            }
          }
          if changed {
            let _ = locked.persist_metadata();
            Some(Self::snapshot_from_locked(&locked))
          } else {
            None
          }
        };
        if let Some(snap) = snap_opt {
          self.emit_snapshot(app, &snap);
        }
        let syncable = {
          let locked = self.inner.lock().await;
          locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            .is_some_and(|a| {
              Self::gemini_sync_cookie_export_allowed(
                &a.auth_state,
                a.bound_identity_email.as_deref(),
                a.identity_mismatch,
              )
            })
        };
        if syncable {
          self.mark_store_dirty();
          self.schedule_auth_cloud_push(app);
        }
        syncable
      }
      crate::protocol_client::ProtocolOutcome::FallbackWebView(err)
        if crate::protocol_gemini::is_gemini_identity_mismatch_msg(&err) =>
      {
        self.flag_gemini_identity_mismatch(key).await;
        false
      }
      _ => false,
    }
  }

  /// Flag a Gemini identity mismatch on the account record (keeps the
  /// original login state; never marks logged out).
  pub(super) async fn flag_gemini_identity_mismatch(&self, key: &AccountKey) {
    let mut locked = self.inner.lock().await;
    if let Some(target) = locked
      .store
      .accounts
      .iter_mut()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
    {
      if !target.identity_mismatch {
        target.identity_mismatch = true;
        let _ = locked.persist_metadata();
      }
    }
  }

  pub(crate) async fn read_protocol_cookie_header_for_key(
    &self,
    app: &AppHandle,
    key: &AccountKey,
  ) -> Result<String, String> {
    if key.provider_id.is_cue() {
      return self.read_cue_cookie_header_for_key(app, key).await;
    }
    if key.provider_id.is_xiaodou() {
      return self.read_xiaodou_cookie_header_for_key(app, key).await;
    }
    let spec = resolve_provider(&key.provider_id).ok_or_else(|| "未找到对应的服务配置".to_string())?;
    if key.provider_id.is_muse() {
      // muse.ai domain only (the 15 allowed hosts are for web
      // navigation, not the protocol header), same-name newest wins.
      let header = self
        .read_multi_host_cookie_header(app, key, vec!["muse.ai".to_string()])
        .await?;
      return Ok(crate::protocol_muse::sanitize_muse_cookie_header(&header));
    }
    if key.provider_id.is_hark() {
      // Multi-host spec read + normalize_hark_cookie_specs
      // (domain-rank, newest wins) on every platform. The generic
      // single-URL header read below bypassed normalize and let
      // Android/iOS duplicate scope copies replay a stale session.
      return self
        .read_multi_host_cookie_header(app, key, spec.cookie_hosts())
        .await;
    }
    if key.provider_id.is_gemini() {
      // Multi-host read so accounts-scope OSID/LSID are included,
      // then sanitize to the auth set with newest copy winning
      // (desktop profile reads can carry duplicate scopes).
      let header = self
        .read_multi_host_cookie_header(app, key, spec.cookie_hosts())
        .await?;
      return Ok(crate::protocol_gemini::sanitize_gemini_cookie_header(
        &header,
      ));
    }
    #[cfg(target_os = "macos")]
    {
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "无效的账号 UUID".to_string())?;
      let _guard = self.protocol_cookie_read_lock.lock().await;
      let mut res = platform::read_macos_cookies_for_url(app, parsed_uuid, url.clone())
        .await
        .map(|(header, _)| header);
      if res.as_ref().map_or(true, |h| h.trim().is_empty()) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        res = platform::read_macos_cookies_for_url(app, parsed_uuid, url)
          .await
          .map(|(header, _)| header);
      }
      // Fresh read is authoritative (macOS/iOS aligned): a
      // successful empty read means no cookie now — drop the
      // snapshot and return empty, never replay the stale login.
      // Only a read error may fall back to a fresh-enough cache.
      if let Ok(ref header) = res {
        if !header.trim().is_empty() {
          if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
            cache.insert(key.clone(), (header.clone(), now_ms()));
          }
          return Ok(header.clone());
        }
        if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
          cache.remove(key);
        }
        return res;
      }
      let now = now_ms();
      if let Ok(cache) = self.windows_protocol_cookie_cache.lock() {
        if let Some(header) = Self::cookie_read_fallback(&res, cache.get(key), now) {
          return Ok(header);
        }
      }
      return res;
    }
    #[cfg(windows)]
    {
      let _ = &self.protocol_cookie_read_lock;
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let in_warm_pool = {
        let locked = self.inner.lock().await;
        locked.warm_pool.contains_key(key)
      };
      if !in_warm_pool {
        let now = now_ms();
        if let Ok(cache) = self.windows_protocol_cookie_cache.lock() {
          if let Some((header, ts)) = cache.get(key) {
            if now.saturating_sub(*ts) < 300_000 && !header.trim().is_empty() {
              return Ok(header.clone());
            }
          }
        }
      }
      let mut res = self
        .read_windows_cookies_for_url(app, key, url.clone())
        .await
        .map(|(header, _)| header);
      if res.as_ref().map_or(true, |h| h.trim().is_empty()) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        res = self
          .read_windows_cookies_for_url(app, key, url)
          .await
          .map(|(header, _)| header);
      }
      // Fresh read is authoritative (macOS/iOS aligned): a
      // successful empty read means no cookie now — drop the
      // snapshot and return empty, never replay the stale login.
      // Only a read error may fall back to a fresh-enough cache.
      if let Ok(ref header) = res {
        if !header.trim().is_empty() {
          if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
            cache.insert(key.clone(), (header.clone(), now_ms()));
          }
          return Ok(header.clone());
        }
        if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
          cache.remove(key);
        }
        return res;
      }
      let now = now_ms();
      if let Ok(cache) = self.windows_protocol_cookie_cache.lock() {
        if let Some(header) = Self::cookie_read_fallback(&res, cache.get(key), now) {
          return Ok(header);
        }
      }
      return res;
    }
    #[cfg(mobile)]
    {
      let urls = Self::collect_provider_cookie_urls(&spec)
        .into_iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>();
      let _guard = self.protocol_cookie_read_lock.lock().await;
      let mut res = platform::mobile::export_profile_cookies(
        app,
        &key.uuid,
        spec.cookie_hosts(),
        urls.clone(),
      )
      .await
      .map(|specs| {
        // Gemini Android double-scope copies collapse newest-wins.
        let specs: Vec<platform::ImportedCookieSpec> = specs
          .into_iter()
          .map(|c| platform::ImportedCookieSpec {
            name: c.name,
            value: c.value,
            domain: c.domain,
            path: c.path,
            secure: c.secure,
            http_only: c.http_only,
            same_site: c.same_site,
            max_age_secs: c.max_age_secs,
          })
          .collect();
        let specs = if key.provider_id.is_gemini() {
          crate::protocol_gemini::normalize_gemini_export_specs(specs)
        } else {
          specs
        };
        specs
          .into_iter()
          .filter(|c| !c.name.trim().is_empty())
          .map(|c| format!("{}={}", c.name.trim(), c.value))
          .collect::<Vec<_>>()
          .join("; ")
      });
      if res.as_ref().map_or(true, |h| h.trim().is_empty()) {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        res = platform::mobile::export_profile_cookies(
          app,
          &key.uuid,
          spec.cookie_hosts(),
          urls,
        )
        .await
      .map(|specs| {
          // Gemini Android double-scope copies collapse newest-wins.
          let specs: Vec<platform::ImportedCookieSpec> = specs
            .into_iter()
            .map(|c| platform::ImportedCookieSpec {
              name: c.name,
              value: c.value,
              domain: c.domain,
              path: c.path,
              secure: c.secure,
              http_only: c.http_only,
              same_site: c.same_site,
              max_age_secs: c.max_age_secs,
            })
            .collect();
          let specs = if key.provider_id.is_gemini() {
            crate::protocol_gemini::normalize_gemini_export_specs(specs)
          } else {
            specs
          };
          specs
            .into_iter()
            .filter(|c| !c.name.trim().is_empty())
            .map(|c| format!("{}={}", c.name.trim(), c.value))
            .collect::<Vec<_>>()
            .join("; ")
        });
      }
      // Fresh read is authoritative (macOS/iOS aligned): a
      // successful empty read means no cookie now — drop the
      // snapshot and return empty, never replay the stale login.
      // Only a read error may fall back to a fresh-enough cache.
      if let Ok(ref header) = res {
        if !header.trim().is_empty() {
          if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
            cache.insert(key.clone(), (header.clone(), now_ms()));
          }
          return Ok(header.clone());
        }
        if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
          cache.remove(key);
        }
        return res;
      }
      let now = now_ms();
      if let Ok(cache) = self.windows_protocol_cookie_cache.lock() {
        if let Some(header) = Self::cookie_read_fallback(&res, cache.get(key), now) {
          return Ok(header);
        }
      }
      return res;
    }
    #[cfg(not(any(target_os = "macos", windows, mobile)))]
    {
      let _ = (app, spec, &self.protocol_cookie_read_lock, &self.windows_protocol_cookie_cache);
      Err("当前平台暂不支持协议 Cookie 读取".to_string())
    }
  }

  pub(super) fn is_direct_thread_url(provider_id: &ProviderId, raw_url: &str) -> bool {
    let Ok(u) = Url::parse(raw_url.trim()) else {
      return false;
    };
    if provider_id.is_gemini() {
      return u.scheme() == "gemini" && u.host_str().is_some();
    }
    if u.scheme() != "https" {
      return false;
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let path = u.path();
    if provider_id.is_hark() {
      return (host == "app.hark.com" || host.ends_with(".hark.com"))
        && path.starts_with("/chat/")
        && path.len() > 6;
    }
    if provider_id.is_muse() {
      return (host == "muse.ai" || host.ends_with(".muse.ai"))
        && ((path.starts_with("/c/") && path.len() > 3)
          || (path.starts_with("/chat/") && path.len() > 6)
          || (path.starts_with("/hatch/") && path.len() > 7));
    }
    if provider_id.is_cue() {
      return (host == "cue.im"
        || host.ends_with(".cue.im")
        || host == "manus.im"
        || host.ends_with(".manus.im"))
        && ((path.starts_with("/app/") && path.len() > 5)
          || (path.starts_with("/task/") && path.len() > 6)
          || (path.starts_with("/chat/") && path.len() > 6));
    }
    if provider_id.is_xiaodou() {
      return (host == "doubao.com" || host.ends_with(".doubao.com"))
        && path.starts_with("/chat/")
        && path.len() > 6;
    }
    if provider_id.is_dot() {
      return (host == "chatgpt.com" || host.ends_with(".chatgpt.com"))
        && ((path.starts_with("/dots/") && path.len() > 6)
          || (path.starts_with("/c/") && path.len() > 3));
    }
    false
  }

  pub(super) fn build_muse_direct_prompt(messages: &[GroupChatMessage], latest_user_content: &str) -> Option<String> {
    let history: Vec<String> = messages
      .iter()
      .rev()
      .filter(|m| m.status == GroupReplyStatus::Done && !m.content.trim().is_empty())
      .take(6)
      .collect::<Vec<_>>()
      .into_iter()
      .rev()
      .map(|m| {
        let speaker = if m.role == "user" { "用户" } else { "助手" };
        let snippet = m.content.trim().chars().take(600).collect::<String>();
        format!("{}: {}", speaker, snippet)
      })
      .collect();
    if history.is_empty() {
      None
    } else {
      Some(format!(
        "以下是同一会话中的近期上下文，请承接语境继续回复用户最新问题：\n{}\n\n用户最新问题：{}",
        history.join("\n"),
        latest_user_content
      ))
    }
  }

  /// Derive the fresh-only prompt variant for a Muse direct chat whose
  /// server session is bound (see
  /// protocol_muse::send_direct_session_stream_reply): the same prompt
  /// the caller assembled, with the history-spliced segment swapped
  /// back to just the new message. Context injections wrap the spliced
  /// prompt verbatim, so they survive the swap untouched; if a future
  /// injection format breaks that invariant, this degrades to sending
  /// the spliced prompt into the bound session (redundant context,
  /// still correct) rather than dropping injections.
  pub(super) fn muse_fresh_prompt_from(
    ctx_prompt: &Option<String>,
    history_ctx: &Option<String>,
    base: &str,
  ) -> Option<String> {
    match (ctx_prompt, history_ctx) {
      (Some(ctx), Some(hist)) => {
        if ctx.contains(hist.as_str()) {
          Some(ctx.replacen(hist.as_str(), base, 1))
        } else {
          eprintln!(
            "[muse-direct-session] history segment not found verbatim in assembled prompt; bound session will receive the history-spliced prompt"
          );
          Some(ctx.clone())
        }
      }
      (Some(ctx), None) => Some(ctx.clone()),
      (None, _) => None,
    }
  }

  /// Write protocol-response Set-Cookie rotations back into the
  /// account profile (merge, no clearing). The protocol client has
  /// no cookie jar, so this is what lets a platform-side session
  /// rotation actually persist — same role as Gemini's persisted
  /// RotateCookies result. Deletion specs (max_age_secs=0) expire
  /// the local cookie. Failures are logged and swallowed: they must
  /// never fail the request that produced the cookies. When the
  /// session verified (`verified`), the auth timestamp advances so
  /// sync treats this as the freshest known-good session.
  pub(super) async fn apply_protocol_set_cookies(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    specs: &[platform::ImportedCookieSpec],
    verified: bool,
  ) -> bool {
    if specs.is_empty() {
      return false;
    }
    let deletions = specs
      .iter()
      .filter(|c| c.max_age_secs.is_some_and(|n| n <= 0))
      .count();
    let resolved = {
      let locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return false;
      };
      let Some(spec) = resolve_provider(&key.provider_id) else {
        return false;
      };
      let Ok(url) = Url::parse(&spec.info.entry_url) else {
        return false;
      };
      let proxy_raw = Self::resolve_account_effective_proxy(&locked.store, acc)
        .ok()
        .flatten()
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)))
        .map(|u| u.to_string())
        .unwrap_or_default();
      (
        url,
        proxy_raw,
        locked.app_data_dir.join("profiles").join(&key.uuid),
        locked.app_data_dir.clone(),
      )
    };
    let (url, proxy_raw, profile_dir, app_data_dir) = resolved;
    match self
      .write_imported_cookies_to_store(app, key, &url, &proxy_raw, &profile_dir, specs, &[])
      .await
    {
      Ok(_) => {
        // Partial write: do not let any seeded partial header stand
        // in for the full cookie set in the protocol cache.
        self.invalidate_windows_protocol_cookie_cache(key);
        if verified {
          let prev_auth_updated_at_ms = {
            let mut locked = self.inner.lock().await;
            let mut prev = 0u64;
            if let Some(target) = locked
              .store
              .accounts
              .iter_mut()
              .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            {
              prev = target.auth_updated_at_ms;
              target.auth_updated_at_ms = now_ms();
              target.synced_cookie_hash = String::new();
              let _ = locked.persist_metadata();
            }
            prev
          };
          // Rotated cookies written back here must reach the sync
          // snapshot: always mark dirty (periodic push picks it up),
          // and schedule an auth push throttled to ~15 minutes.
          self.mark_store_dirty();
          if now_ms().saturating_sub(prev_auth_updated_at_ms) >= 900_000 {
            self.schedule_auth_cloud_push(app);
          }
        }
        super::keepalive::append_auth_event_log(
          &app_data_dir,
          key.provider_id.as_str(),
          &key.uuid,
          "protocol_set_cookie_writeback",
          &format!(
            "count={} deletions={deletions} verified={}",
            specs.len(),
            u8::from(verified)
          ),
        );
        true
      }
      Err(err) => {
        super::keepalive::append_auth_event_log(
          &app_data_dir,
          key.provider_id.as_str(),
          &key.uuid,
          "protocol_set_cookie_writeback_failed",
          &format!("count={} error={err}", specs.len()),
        );
        false
      }
    }
  }

  pub async fn refresh_lightweight_account_status(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    emit_notice: bool,
  ) -> Result<ManagerSnapshot, String> {
    let (proxy_url, profile_dir, bound_thread_url, bound_identity_email, bound_auth_user) = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?
        .clone();
      let bound_thread_url = locked
        .store
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
            && c.account_uuid == key.uuid
        })
        .and_then(|c| c.thread_url.clone());
      (
        Self::resolve_account_effective_proxy(&locked.store, &acc)?,
        locked.app_data_dir.join("profiles").join(&key.uuid),
        bound_thread_url,
        acc.bound_identity_email.clone(),
        acc.bound_auth_user,
      )
    };
    let cookie_header = match self.read_protocol_cookie_header_for_key(app, &key).await {
      Ok(hdr) => hdr,
      Err(err) => {
        let mut locked = self.inner.lock().await;
        if emit_notice {
          locked.notice = Some(err);
        }
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }
    };

    if key.provider_id.is_hark() {
      match crate::protocol_hark::fetch_account_status(proxy_url.as_ref(), &cookie_header).await {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          let resolved_id = st.email.or(st.name);
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              resolved_id,
              None,
              None,
              st.quota_text,
              st.quota_percent,
              st.quota_detail,
            )
            .await;
          #[cfg(target_os = "macos")]
          self.refresh_account_cookie_expiry(app, key.clone(), emit_notice).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步 Hark 轻量协议状态与额度".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self
            .apply_logged_out_state_with_context(app, key.clone(), 0, "protocol_status", None)
            .await;
          // Unconfirmed verdict: pending confirmation, not logged
          // out. Keep the stage, schedule the separated re-probe,
          // and never surface the expired copy yet.
          let pending = {
            let locked = self.inner.lock().await;
            locked.store.accounts.iter().any(|a| {
              a.provider_id == key.provider_id
                && a.uuid == key.uuid
                && a.auth_state != AuthState::LoggedOut
            })
          };
          if pending {
            self.schedule_muse_hark_auth_reprobe(app, key.clone());
          }
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(if pending {
              "Hark 登录状态待确认，已保留当前对话，稍后自动复核".to_string()
            } else {
              msg
            });
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err) => {
          // Transient: human copy only (raw detail logged), so a
          // surfaced notice stays info, never a sticky error.
          Self::log_transient_status_failure(&key.provider_id, &err);
          // A pending verdict still needs its confirmation probe.
          self.schedule_muse_hark_auth_reprobe(app, key.clone());
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice =
              Some(Self::transient_status_notice(&key.provider_id).to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_muse() {
      let (muse_outcome, muse_set_cookies, muse_http_status) =
        crate::protocol_muse::fetch_account_status_with_set_cookies(
          proxy_url.as_ref(),
          &cookie_header,
        )
        .await;
      let muse_verified = matches!(
        muse_outcome,
        crate::protocol_client::ProtocolOutcome::Ok(_)
      );
      self
        .apply_protocol_set_cookies(app, &key, &muse_set_cookies, muse_verified)
        .await;
      match muse_outcome {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              None,
              None,
              None,
              st.quota_text,
              st.quota_percent,
              st.quota_detail,
            )
            .await;
          #[cfg(target_os = "macos")]
          self.refresh_account_cookie_expiry(app, key.clone(), emit_notice).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步 Muse 轻量协议状态与额度".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self
            .apply_logged_out_state_with_context(
              app,
              key.clone(),
              0,
              "protocol_status",
              muse_http_status,
            )
            .await;
          // Unconfirmed verdict: pending confirmation, not logged
          // out. Keep the stage, schedule the separated re-probe,
          // and never surface the expired copy yet.
          let pending = {
            let locked = self.inner.lock().await;
            locked.store.accounts.iter().any(|a| {
              a.provider_id == key.provider_id
                && a.uuid == key.uuid
                && a.auth_state != AuthState::LoggedOut
            })
          };
          if pending {
            self.schedule_muse_hark_auth_reprobe(app, key.clone());
          }
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(if pending {
              "Muse 登录状态待确认，已保留当前对话，稍后自动复核".to_string()
            } else {
              msg
            });
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err) => {
          // Transient: human copy only (raw detail logged), so a
          // surfaced notice stays info, never a sticky error.
          Self::log_transient_status_failure(&key.provider_id, &err);
          // A pending verdict still needs its confirmation probe.
          self.schedule_muse_hark_auth_reprobe(app, key.clone());
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice =
              Some(Self::transient_status_notice(&key.provider_id).to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_xiaodou() {
      match crate::protocol_xiaodou::fetch_account_status(proxy_url.as_ref(), &cookie_header).await {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          let resolved_id = st.name.or(st.mobile);
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              resolved_id,
              None,
              st.avatar_url,
              st.quota_text,
              st.quota_percent,
              st.quota_detail,
            )
            .await;
          #[cfg(target_os = "macos")]
          self.refresh_account_cookie_expiry(app, key.clone(), emit_notice).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步小豆协议状态与额度".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self.apply_logged_out_state_with_context(app, key, 0, "protocol_status", None).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(msg);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err) => {
          // Transient: human copy only (raw detail logged), so a
          // surfaced notice stays info, never a sticky error.
          Self::log_transient_status_failure(&key.provider_id, &err);
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice =
              Some(Self::transient_status_notice(&key.provider_id).to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_gemini() {
      let outcome = crate::protocol_gemini::resolve_session_info_with_identity(
        &profile_dir,
        &key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
        true,
        bound_identity_email.as_deref(),
        bound_auth_user,
      )
      .await;
      self.apply_gemini_pending_set_cookies(app, &key).await;
      match outcome {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          // Record the verified slot (Some(0) included) so opening
          // the web page and future scans go straight to the target.
          if let Some(slot) = st.auth_user {
            let mut locked = self.inner.lock().await;
            if let Some(target) = locked
              .store
              .accounts
              .iter_mut()
              .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            {
              if target.bound_auth_user != Some(slot) {
                target.bound_auth_user = Some(slot);
                let _ = locked.persist_metadata();
              }
            }
          }
          let resolved_id = st.email.or(st.display_name);
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              resolved_id,
              None,
              st.avatar_url,
              None,
              None,
              None,
            )
            .await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已验证 Gemini 登录 Cookie 并同步账号状态".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          let falls_back_to_web = {
            let mut locked = self.inner.lock().await;
            let target = locked
              .store
              .accounts
              .iter_mut()
              .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid);
            match target {
              Some(target)
                if Self::gemini_protocol_needs_auth_falls_back_to_web(
                  &target.auth_state,
                ) =>
              {
                target.auth_state = AuthState::Unknown;
                target.lightweight_chat = false;
                // No mode stamp: local repair, not a mode decision.
                let _ = locked.persist_metadata();
                true
              }
              _ => false,
            }
          };
          if falls_back_to_web {
            let mut locked = self.inner.lock().await;
            if emit_notice {
              locked.notice = Some(
                "Gemini 协议校验未通过，已回退网页模式待确认（未判定登出）；请打开账号网页确认，仍无法登录再重新导入 Cookie"
                  .to_string(),
              );
            }
            let snap = Self::snapshot_from_locked(&locked);
            drop(locked);
            self.emit_snapshot(app, &snap);
            return Ok(snap);
          }
          self.apply_logged_out_state_with_context(app, key, 0, "protocol_status", None).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(msg);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err) => {
          // Transport failure / identity mismatch is not an auth
          // failure: keep the original login state, never mark
          // logged out, never advance auth timestamp or push sync.
          let is_mismatch = crate::protocol_gemini::is_gemini_identity_mismatch_msg(&err);
          if crate::protocol_gemini::is_gemini_blocked_msg(&err) {
            // 403-blocked verification falls back to web pending
            // confirmation, same as NeedsAuth; 429/network do not.
            if self
              .apply_gemini_protocol_fallback_to_web(app, &key, "verify_blocked_403", emit_notice)
              .await
            {
              return Ok(self.get_snapshot().await);
            }
          }
          if !is_mismatch {
            Self::log_transient_status_failure(&key.provider_id, &err);
          }
          let mut locked = self.inner.lock().await;
          if is_mismatch {
            // Flag always lands; only the banner is gated, so a
            // background check never raises it unprompted.
            if let Some(target) = locked
              .store
              .accounts
              .iter_mut()
              .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            {
              target.identity_mismatch = true;
              let _ = locked.persist_metadata();
            }
            if emit_notice {
              locked.notice = Some(err);
            }
          } else if emit_notice {
            locked.notice = Some(
              "Cookie 已导入保留，Gemini 网络暂时连不上，稍后可重试校验".to_string(),
            );
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_dot() {
      match crate::protocol_dot::resolve_session_info(
        &profile_dir,
        proxy_url.as_ref(),
        &cookie_header,
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          let (dot_avatar, dot_quota) = tokio::join!(
            crate::protocol_dot::fetch_dot_avatar_data_url(
              proxy_url.as_ref(),
              &st,
              bound_thread_url.as_deref(),
            ),
            crate::protocol_dot::fetch_dot_quota(proxy_url.as_ref(), &st),
          );
          let resolved_id = st.email.or(st.display_name);
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              resolved_id,
              None,
              dot_avatar.or(st.avatar_url),
              dot_quota.summary,
              dot_quota.remaining_percent,
              dot_quota.detail,
            )
            .await;
          #[cfg(target_os = "macos")]
          self.refresh_account_cookie_expiry(app, key.clone(), emit_notice).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步 ChatGPT Dot 协议状态与额度信息".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self.apply_logged_out_state_with_context(app, key, 0, "protocol_status", None).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(msg);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err) => {
          // Transient: human copy only (raw detail logged), so a
          // surfaced notice stays info, never a sticky error.
          Self::log_transient_status_failure(&key.provider_id, &err);
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice =
              Some(Self::transient_status_notice(&key.provider_id).to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_cue() {
      // Propagate the caller's notice choice: background
      // lightweight refreshes must not raise a Cue banner.
      self
        .refresh_cue_account_status_with_notice(app, &key.uuid, emit_notice)
        .await
    } else {
      // Cookie-only / web providers (Claude, ChatGPT, generic
      // web, ...) have no lightweight status probe. Never run
      // their uuid through the Cue probe; just return the
      // current snapshot.
      Ok(self.get_snapshot().await)
    }
  }

  pub async fn set_account_lightweight_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    if !provider_id.is_hark()
      && !provider_id.is_muse()
      && !provider_id.is_xiaodou()
      && !provider_id.is_dot()
      && !provider_id.is_gemini()
    {
      return Err("仅 Hark、Muse、Gemini 与小豆账号支持切换模式".to_string());
    }
    if provider_id.is_dot() && !enabled {
      return Err("Dot 仅支持原生协议模式".to_string());
    }
    if provider_id.is_xiaodou() && !enabled && !cfg!(desktop) {
      return Err("小豆网页模式仅支持桌面端".to_string());
    }
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    if provider_id.is_gemini() && !enabled {
      // Cookie-only gate (defense in depth behind the UI): switching
      // a logged-out Gemini account to web mode would open the
      // Google sign-in page. Refuse without touching the persisted
      // mode flag; Unknown/Authenticated switch as before.
      let logged_out = {
        let locked = self.inner.lock().await;
        locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == provider_id && a.uuid == uuid)
          .is_some_and(|a| a.auth_state == AuthState::LoggedOut)
      };
      if logged_out {
        return Err(
          "Gemini 未登录时仅支持导入 Cookie 登录，请先导入 Cookie".to_string(),
        );
      }
    }
    let (is_active, is_authed, _mode_changed, snap) = {
      let mut locked = self.inner.lock().await;
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      // Every switchable provider (Hark/Muse/Gemini/Xiaodou/Dot)
      // stamps the switch monotonically: mode merges newer-wins by
      // its own mode timestamp on receivers, so true->false can
      // actually propagate instead of sticking. Never stamp
      // auth_updated_at_ms here: that clock gates cookie overwrite
      // and is refreshed by probes. Xiaodou/Dot keep their local
      // mode on merge regardless of the stamp. Even a no-op
      // re-assertion stamps (and pushes below): it is an explicit
      // user decision and the only heal for a peer stuck in the
      // opposite mode at an equal stamp.
      // Explicit user mode decision supersedes any pinned sync
      // mode/auth stash for this account.
      locked.sync_pending_session.remove(&key);
      locked.sync_reload_pending.remove(&key);
      let changed = Self::apply_lightweight_mode(
        &mut locked.store.accounts[idx],
        enabled,
        now_ms(),
      );
      let mut store_dirty = true;
      let is_active = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| s.account_key == key);
      let is_authed = locked.store.accounts[idx].auth_state == AuthState::Authenticated;
      let alias = locked.store.accounts[idx].alias.clone();
      if enabled {
        #[cfg(desktop)]
        {
          if let Some(entry) = locked.warm_pool.remove(&key) {
            if let Some(wv) = app.get_webview(&entry.webview_label) {
              if let Ok(cur_url) = wv.url() {
                if Self::is_direct_thread_url(&provider_id, cur_url.as_str()) {
                  let url_str = cur_url.to_string();
                  if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
                    c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &provider_id
                      && c.account_uuid == uuid
                  }) {
                    if chat.thread_url.as_deref() != Some(url_str.as_str()) {
                      chat.thread_url = Some(url_str);
                      store_dirty = true;
                    }
                  } else {
                    locked.store.cue_direct_chats.push(CueDirectChatRecord {
                      provider_id: Some(provider_id.clone()),
                      account_uuid: uuid.clone(),
                      thread_url: Some(url_str),
                      last_remote_event_id: None,
                      active_topic_id: None,
                      active_topic_title: None,
                      archived_topics: Vec::new(),
                      messages: Vec::new(),
                      extra: Default::default(),
                    });
                    store_dirty = true;
                  }
                }
              }
            }
            Self::close_warm_entry(app, entry);
          }
          if is_active {
            Self::apply_desktop_layout_locked(app, &locked);
          }
        }
        locked.pending_open_urls.remove(&key);
        if changed {
          locked.notice = Some(format!("已为「{}」开启原生轻量单聊，已释放网页视图", alias));
        }
      } else {
        if provider_id.is_dot() && locked.dot_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.dot_browser_waiting_uuid = None;
          locked.dot_oauth_authorize_url = None;
        }
        let thread_url = locked
          .store
          .cue_direct_chats
          .iter()
          .find(|c| {
            c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &provider_id
              && c.account_uuid == uuid
          })
          .and_then(|c| c.thread_url.clone());
        let bound_auth_user = locked.store.accounts[idx].bound_auth_user;
        if let Some(open_url) = Self::pending_open_url_for_web_mode(
          &provider_id,
          thread_url.as_deref(),
          bound_auth_user,
        ) {
          locked.pending_open_urls.insert(key.clone(), open_url);
        }
        if changed {
          locked.notice = Some(format!("已将「{}」切换回网页端模式", alias));
        }
      }
      if store_dirty {
        locked.persist_metadata()?;
      }
      let snap = Self::snapshot_from_locked(&locked);
      (is_active, is_authed, changed, snap)
    };
    if provider_id.is_dot() && !enabled {
      self.cancel_pending_dot_oauth_for_uuid(&uuid);
    }
    if enabled && provider_id.is_gemini() {
      // Switching to protocol mode closes the warm WebView; the
      // Windows protocol-cookie snapshot (300s fresh / 600s stale)
      // and the Gemini session cache may predate the latest web
      // login/rotation. Drop both so the first protocol send
      // re-reads the profile cookie instead of eating a stale
      // snapshot. The rotated-TS shadow file is intentionally
      // retained: it may hold the newest TS (protocol rotation
      // persists only there), and the stale-TS raw-cookie fallback
      // in resolve_session_info_with_identity reconciles it if the
      // WebView cookie turns out to be fresher.
      self.invalidate_windows_protocol_cookie_cache(&key);
      crate::protocol_gemini::invalidate_account_caches(&uuid);
    }
    // Always push: even a no-op re-assertion minted a newer mode
    // stamp that peers need in order to converge.
    self.mark_store_dirty();
    self.schedule_auth_cloud_push(app);
    self.emit_snapshot(app, &snap);
    if !enabled && is_active {
      return self.switch_account_internal(app, key, true).await;
    }
    if enabled && (!is_authed || provider_id.is_dot() || provider_id.is_xiaodou()) {
      let _ = self.refresh_lightweight_account_status(app, key, false).await;
      return Ok(self.get_snapshot().await);
    }
    Ok(snap)
  }

  pub async fn batch_set_lightweight_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let (changed_count, stamped_any, need_switch_key, snap) = {
      let mut locked = self.inner.lock().await;
      let target_keys: Vec<(ProviderId, String)> = locked
        .store
        .accounts
        .iter()
        .filter(|acc| acc.provider_id.is_muse() || acc.provider_id.is_hark())
        .map(|acc| (acc.provider_id.clone(), acc.uuid.clone()))
        .collect();
      // Stamp every Muse/Hark target (explicit global decision),
      // so it propagates newer-wins including back to web mode
      // and heals peers stuck at an equal stamp.
      for (provider_id, uuid) in &target_keys {
        let key = AccountKey {
          provider_id: provider_id.clone(),
          uuid: uuid.clone(),
        };
        locked.sync_pending_session.remove(&key);
        locked.sync_reload_pending.remove(&key);
      }
      let changed_count =
        Self::batch_apply_lightweight_mode(&mut locked.store.accounts, enabled, now_ms());
      if enabled {
        for (provider_id, uuid) in &target_keys {
          let key = AccountKey {
            provider_id: provider_id.clone(),
            uuid: uuid.clone(),
          };
          locked.pending_open_urls.remove(&key);
          #[cfg(desktop)]
          if let Some(entry) = locked.warm_pool.remove(&key) {
            if let Some(wv) = app.get_webview(&entry.webview_label) {
              if let Ok(cur_url) = wv.url() {
                if Self::is_direct_thread_url(provider_id, cur_url.as_str()) {
                  let url_str = cur_url.to_string();
                  if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
                    c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == provider_id
                      && c.account_uuid == *uuid
                  }) {
                    chat.thread_url = Some(url_str);
                  } else {
                    locked.store.cue_direct_chats.push(CueDirectChatRecord {
                      provider_id: Some(provider_id.clone()),
                      account_uuid: uuid.clone(),
                      thread_url: Some(url_str),
                      last_remote_event_id: None,
                      active_topic_id: None,
                      active_topic_title: None,
                      archived_topics: Vec::new(),
                      messages: Vec::new(),
                      extra: Default::default(),
                    });
                  }
                }
              }
            }
            Self::close_warm_entry(app, entry);
          }
        }
        #[cfg(desktop)]
        Self::apply_desktop_layout_locked(app, &locked);
      } else {
        for (provider_id, uuid) in &target_keys {
          let key = AccountKey {
            provider_id: provider_id.clone(),
            uuid: uuid.clone(),
          };
          let thread_url = locked
            .store
            .cue_direct_chats
            .iter()
            .find(|c| {
              c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == provider_id
                && c.account_uuid == *uuid
            })
            .and_then(|c| c.thread_url.clone());
          if let Some(open_url) =
            Self::pending_open_url_for_web_mode(provider_id, thread_url.as_deref(), None)
          {
            locked.pending_open_urls.insert(key, open_url);
          }
        }
      }
      if changed_count > 0 {
        locked.notice = Some(if enabled {
          format!("已将 {changed_count} 个账号切换为原生轻量模式")
        } else {
          format!("已将 {changed_count} 个账号切回网页端模式")
        });
      } else {
        locked.notice = Some("当前没有需要切换的账号".to_string());
      }
      if !target_keys.is_empty() {
        // Targets stamped even when none changed mode: persist and
        // push so the re-assertion reaches peers stuck at an
        // equal stamp.
        locked.persist_metadata()?;
        self.mark_store_dirty();
      }
      let need_switch_key = if !enabled {
        locked
          .active_slot
          .as_ref()
          .map(|s| s.account_key.clone())
          .filter(|k| k.provider_id.is_muse() || k.provider_id.is_hark())
      } else {
        None
      };
      (changed_count, !target_keys.is_empty(), need_switch_key, Self::snapshot_from_locked(&locked))
    };
    // Same push scheduling as the single-account switch (marking
    // dirty alone left the batch decision waiting for an unrelated
    // sync trigger); schedule whenever targets stamped, even if
    // none changed mode locally.
    if stamped_any {
      self.schedule_auth_cloud_push(app);
    }
    self.emit_snapshot(app, &snap);
    if let Some(active_key) = need_switch_key {
      if changed_count > 0 {
        return self.switch_account_internal(app, active_key, true).await;
      }
    }
    Ok(snap)
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn update_direct_reply(
    self: &Arc<Self>,
    app: &AppHandle,
    provider_id: &ProviderId,
    account_uuid: &str,
    msg_id: &str,
    status: GroupReplyStatus,
    content: Option<String>,
    error: Option<Option<String>>,
    media: Option<Vec<GroupMediaAttachment>>,
    thread_url: Option<String>,
    pending_approval: Option<Option<DirectApprovalRequest>>,
    persist: bool,
  ) {
    let (snap, notify_info) = {
      let mut locked = self.inner.lock().await;
      let display_alias = locked
        .store
        .accounts
        .iter()
        .find(|a| &a.provider_id == provider_id && a.uuid == account_uuid)
        .map(|a| a.alias.clone())
        .or_else(|| {
          locked
            .store
            .external_agents
            .iter()
            .find(|e| provider_id.is_external() && e.id == account_uuid)
            .map(|e| e.name.clone())
        })
        .unwrap_or_else(|| {
          if crate::storage::is_local_brain_channel_key(&AccountKey {
            provider_id: provider_id.clone(),
            uuid: account_uuid.to_string(),
          }) {
            local_brain_display_name().to_string()
          } else {
            account_uuid.chars().take(6).collect()
          }
        });
      let provider_label = resolve_provider(provider_id)
        .map(|s| s.info.short_name)
        .unwrap_or_else(|| {
          if provider_id.is_external() {
            "外部 Agent".to_string()
          } else {
            provider_id.as_str().to_string()
          }
        });
      let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
        c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == provider_id
          && c.account_uuid == account_uuid
      }) else {
        return;
      };
      let new_thread_url = thread_url.filter(|s| !s.trim().is_empty());
      let crate::storage::CueDirectChatRecord {
        messages: active_messages,
        archived_topics,
        thread_url: active_thread_url,
        ..
      } = chat;
      let (msg, owner_thread_url): (&mut GroupChatMessage, &mut Option<String>) =
        if active_messages.iter().any(|m| m.id == msg_id) {
          let Some(m) = active_messages.iter_mut().find(|m| m.id == msg_id) else {
            return;
          };
          (m, active_thread_url)
        } else {
          let Some(topic) = archived_topics
            .iter_mut()
            .find(|t| t.messages.iter().any(|m| m.id == msg_id))
          else {
            return;
          };
          let crate::storage::DirectChatTopic {
            messages: topic_messages,
            thread_url: topic_thread_url,
            ..
          } = topic;
          let Some(m) = topic_messages.iter_mut().find(|m| m.id == msg_id) else {
            return;
          };
          (m, topic_thread_url)
        };
      let text_only = !persist && msg.status == GroupReplyStatus::Streaming && status == msg.status
        && !msg.content.trim().is_empty() && content.as_ref().is_some_and(|text| !text.trim().is_empty())
        && error.is_none() && media.is_none() && pending_approval.is_none()
        && new_thread_url.is_none() && msg.note_actions.is_empty();
      if let Some(tu) = new_thread_url {
        *owner_thread_url = Some(tu);
      }
      let prev_status = msg.status;
      msg.status = status;
      msg.stage_label = match status {
        GroupReplyStatus::Queued => Some("排队中…".to_string()),
        GroupReplyStatus::Sending => Some("思考中…".to_string()),
        GroupReplyStatus::Streaming => Some("输入中…".to_string()),
        GroupReplyStatus::WaitingApproval => Some("等待授权…".to_string()),
        _ => None,
      };
      if let Some(txt) = content {
        msg.content = txt;
      }
      if let Some(err_opt) = error {
        msg.error = err_opt;
      }
      if let Some(items) = media {
        msg.media = items;
      }
      if let Some(ap_opt) = pending_approval {
        msg.pending_approval = ap_opt;
      }
      let has_content = !msg.content.trim().is_empty() || !msg.media.is_empty();
      let notify_info = if prev_status != GroupReplyStatus::Done
        && status == GroupReplyStatus::Done
        && msg.role == "assistant"
        && has_content
      {
        let preview = Self::format_notification_preview(
          &msg.content, !msg.media.is_empty(), self.ui_english.load(Ordering::Relaxed),
        );
        Some((format!("{provider_label} · {display_alias}"), preview))
      } else {
        None
      };
      let msg_id_copy = msg.id.clone();
      let stream_text = text_only.then(|| msg.content.clone());
      let thread_url_copy = owner_thread_url.clone();
      let section_thread_url = owner_thread_url.clone();
      let need_snapshot_for_terminal = persist
        && matches!(
          status,
          GroupReplyStatus::Done
            | GroupReplyStatus::Error
            | GroupReplyStatus::NeedsAuth
            | GroupReplyStatus::WaitingApproval
        );
      let sync_candidate = if need_snapshot_for_terminal || status == GroupReplyStatus::Streaming {
        Some(Self::sanitize_sync_message_for_event(msg))
      } else {
        None
      };
      let direct_sync_item = if need_snapshot_for_terminal {
        locked.last_direct_stream_push_ms.remove(&msg_id_copy);
        sync_candidate.map(|m| (m, thread_url_copy, true))
      } else if status == GroupReplyStatus::Streaming
        && locked.store.settings.webdav.provider == CloudSyncProvider::SelfHosted
        && locked.store.settings.webdav.auto_sync_enabled
        && locked.store.settings.webdav.sync_realtime_enabled
        && locked.store.settings.computer_use.allow_remote_control
        && crate::extensions::is_remote_control_sync_allowed(&locked.store.settings.webdav.url)
      {
        let now = now_ms();
        let last_ts = locked
          .last_direct_stream_push_ms
          .get(&msg_id_copy)
          .copied()
          .unwrap_or(0);
        if prev_status != GroupReplyStatus::Streaming || now.saturating_sub(last_ts) >= 1500 {
          if let Some(m) = sync_candidate {
            locked.last_direct_stream_push_ms.insert(msg_id_copy, now);
            Some((m, thread_url_copy, false))
          } else {
            None
          }
        } else {
          None
        }
      } else {
        None
      };
      if persist {
        if let Err(error) = locked.persist_message(msg_id) {
          let target = format!("{}:{account_uuid}", provider_id.as_str());
          if let Some(message) = Self::find_message_mut_locked(&mut locked.store, "direct", &target, msg_id) {
            message.status = GroupReplyStatus::Error;
            message.error = Some(error.clone());
          }
          locked.notice = Some(error);
          let snapshot = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snapshot);
          return;
        }
      }
      if status == GroupReplyStatus::Done {
        // Prompt was delivered and answered: record notebook/desktop
        // section hashes so later turns in this thread can omit them.
        let section_key = AccountKey {
          provider_id: provider_id.clone(),
          uuid: account_uuid.to_string(),
        };
        self.commit_direct_section_pending(&section_key, msg_id, section_thread_url.as_deref());
      }
      if let Some((sync_msg, tid, with_media)) = direct_sync_item {
        if persist {
          self.mark_store_dirty();
        }
        let media_dir = if with_media {
          Some(locked.app_data_dir.clone())
        } else {
          None
        };
        Self::spawn_self_hosted_event_push_with_media(
          app,
          &locked.store.settings.webdav,
          &self.self_hosted_rt,
          media_dir,
          "direct_message_upsert",
          format!("{}:{}:{}", provider_id.as_str(), account_uuid, sync_msg.id),
          crate::self_hosted_sync::SyncEventPayload::DirectMessageUpsert {
            provider_id: provider_id.clone(),
            account_uuid: account_uuid.to_string(),
            thread_url: tid,
            message: sync_msg,
          },
        );
      }
      if let Some(text) = stream_text {
        let key = format!("direct:{}:{account_uuid}", provider_id.as_str());
        if self.emit_stream_text(app, &key, msg_id, &text) {
          return;
        }
      }
      (Self::snapshot_from_locked(&locked), notify_info)
    };
    self.emit_snapshot(app, &snap);
    if let Some((title, body)) = notify_info {
      self
        .notify_ai_reply(
          app,
          "direct",
          title,
          body,
          Some(provider_id.as_str().to_string()),
          Some(account_uuid.to_string()),
          None,
        )
        .await;
    }
  }

  pub async fn send_cue_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_uuid: &str,
    raw_content: &str,
  ) -> Result<ManagerSnapshot, String> {
    self.send_direct_message(app, "cue", raw_uuid, raw_content, None).await
  }

  pub async fn send_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_content: &str,
    attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    if !Self::supports_native_direct_chat(&provider_id) {
      return Err("该服务暂不支持原生协议单聊".to_string());
    }
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let content = raw_content.trim().chars().take(60000).collect::<String>();
    let atts = attachments.unwrap_or_default();
    if atts.len() > 6 {
      return Err("单次最多附加 6 个文件".to_string());
    }
    for att in &atts {
      if att.data_base64.trim().is_empty() && att.local_path.as_deref().is_some_and(|p| !p.trim().is_empty()) {
        continue;
      }
      if att.data_base64.len() > 70_000_000 {
        return Err(format!("文件「{}」体积超过 50MB 限制", att.name));
      }
    }
    if content.is_empty() && atts.is_empty() {
      return Err("请输入要发送的消息内容".to_string());
    }

    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    if provider_id.is_external() {
      let pre_remote_sync = {
        let locked = self.inner.lock().await;
        locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .and_then(|ext| Self::resolve_remote_target_for_external(&locked, ext))
          .map(|_| locked.store.settings.webdav.url.clone())
      };
      if let Some(sync_url) = pre_remote_sync {
        crate::extensions::verify_remote_control_sync_access(app, &sync_url).await?;
      }
    }
    let (remote_target_device_id, proxy_url, timezone, external_agent, brain_targets, bound_thread_url, last_remote_event_id, context_prompt, muse_fresh_prompt, user_msg_id, assistant_msg_id, snap) = {
      let mut locked = self.inner.lock().await;
      let (alias, proxy_url, timezone, external_agent, brain_targets, active_cue_agent, remote_target_dev) = if provider_id.is_external() {
        let (alias, ext_opt, target_dev, brain_targets) =
          Self::prepare_direct_external_or_brain_send(&locked, &key)?;
        if let Some(ref target_id) = target_dev {
          let w = &locked.store.settings.webdav;
          if w.provider != CloudSyncProvider::SelfHosted
            || !w.auto_sync_enabled
            || w.auth_token.trim().is_empty()
            || !locked.self_hosted_sync_status.connected
          {
            return Err("请先登录并连接自建实时同步，再向远程电脑发送指令".to_string());
          }
          if !crate::extensions::is_remote_control_sync_allowed(&w.url) {
            return Err("自建同步服务不支持远程指令控制电脑，请使用官方 Pro 同步服务".to_string());
          }
          let now_check = now_ms();
          let Some(host) = locked.remote_hosts.get(target_id) else {
            return Err("目标电脑当前离线，请确认电脑端智能组织引擎已启动并连接同步".to_string());
          };
          if now_check.saturating_sub(host.last_seen_ms) > 120_000 {
            return Err("目标电脑心跳已超时，请确认电脑端智能组织引擎保持运行".to_string());
          }
          if !host.remote_control_enabled {
            return Err("目标电脑尚未在设置中开启「允许远程控制」".to_string());
          }
          if atts.iter().any(|a| {
            a.local_path
              .as_deref()
              .is_some_and(|p| !p.trim().is_empty())
          }) {
            return Err("远程控电脑任务暂不支持纯本地路径附件，请重新选择 50MB 以内的文件发送".to_string());
          }
          let total_b64: usize = atts.iter().map(|a| a.data_base64.len()).sum();
          if total_b64 > 1_200_000 {
            return Err("远程控电脑单次附件请控制在 900KB 以内".to_string());
          }
        }
        (alias, None, None, ext_opt, brain_targets, None, target_dev)
      } else {
        let spec = resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
          .clone();
        if !Self::direct_send_auth_allowed(&acc) {
          return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
        }
        let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
        let timezone = acc.timezone.clone().or_else(|| {
          acc.proxy_pool_id.as_deref().and_then(|pid| {
            locked
              .store
              .proxy_pools
              .iter()
              .find(|p| p.id == pid)
              .and_then(|p| p.timezone.clone())
          })
        });
        let cue_prof = if key.provider_id.is_cue() {
          acc.active_cue_agent_uid
            .as_deref()
            .and_then(|aid| acc.cue_agents.iter().find(|p| p.agent_uid == aid))
            .or_else(|| acc.cue_agents.first())
            .cloned()
        } else {
          None
        };
        (acc.alias, proxy_url, timezone, None, Vec::new(), cue_prof, None)
      };

      let user_media = if atts.is_empty() {
        Vec::new()
      } else {
        Self::cache_user_upload_attachments(&locked.app_data_dir, &atts)?
      };
      #[cfg(desktop)]
      let cached_attach_note = if !user_media.is_empty() {
        Self::format_cached_attachment_paths(
          &locked.app_data_dir,
          &user_media,
          locked.store.settings.computer_use.enabled,
        )
      } else {
        None
      };
      let now = now_ms();
      let user_msg_id = Uuid::new_v4().hyphenated().to_string();
      let user_msg = GroupChatMessage {
        id: user_msg_id.clone(),
        role: "user".to_string(),
        sender: None,
        sender_name: "我".to_string(),
        content: content.clone(),
        created_at_ms: now,
        status: GroupReplyStatus::Done,
        targets: vec![key.clone()],
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: user_media,
        pending_approval: None,
        remote_id: None,
        remote_ids: Vec::new(),
        note_actions: Vec::new(),
        reply_to_id: None,
        task: None,
        extra: Default::default(),
      };
      let assistant_id = Uuid::new_v4().hyphenated().to_string();
      let assistant_msg = GroupChatMessage {
        id: assistant_id.clone(),
        role: "assistant".to_string(),
        sender: Some(key.clone()),
        sender_name: alias,
        content: String::new(),
        created_at_ms: now.saturating_add(1),
        status: GroupReplyStatus::Sending,
        targets: Vec::new(),
        error: None,
        stage_label: Some(if remote_target_dev.is_some() {
          "已发送至远程电脑执行…".to_string()
        } else {
          "思考中…".to_string()
        }),
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        remote_id: None,
        remote_ids: Vec::new(),
        note_actions: Vec::new(),
        reply_to_id: None,
        task: None,
        extra: Default::default(),
      };

      let pos = locked
        .store
        .cue_direct_chats
        .iter()
        .position(|c| {
          c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
            && c.account_uuid == uuid
        })
        .unwrap_or_else(|| {
          locked.store.cue_direct_chats.push(CueDirectChatRecord {
            provider_id: if key.provider_id.is_cue() {
              None
            } else {
              Some(key.provider_id.clone())
            },
            account_uuid: uuid.clone(),
            thread_url: None,
            last_remote_event_id: None,
            active_topic_id: None,
            active_topic_title: None,
            archived_topics: Vec::new(),
            messages: Vec::new(),
            extra: Default::default(),
          });
          locked.store.cue_direct_chats.len() - 1
        });
      if key.provider_id.is_cue() {
        if let Some(ref prof) = active_cue_agent {
          let chat_ref = &mut locked.store.cue_direct_chats[pos];
          let role_topic_id = format!("cue-agent-{}", prof.agent_uid);
          let topic_mismatch = chat_ref
            .active_topic_id
            .as_deref()
            .is_some_and(|id| id.starts_with("cue-agent-") && id != role_topic_id);
          if topic_mismatch {
            Self::bind_cue_chat_to_role(chat_ref, prof);
          }
          if chat_ref.thread_url.is_none() && !prof.session_uid.is_empty() {
            chat_ref.thread_url = Some(format!("https://cue.im/chat/{}", prof.session_uid));
          }
          if chat_ref.active_topic_id.is_none() {
            chat_ref.active_topic_id = Some(format!("cue-agent-{}", prof.agent_uid));
            chat_ref.active_topic_title = Some(prof.name.clone());
          }
        }
      }
      let bound_thread = locked.store.cue_direct_chats[pos].thread_url.clone();
      let last_remote_event_id = locked.store.cue_direct_chats[pos].last_remote_event_id.clone();
      let mut muse_history_ctx: Option<String> = None;
      let mut muse_fresh_base: Option<String> = None;
      let mut ctx_prompt = if key.provider_id.is_muse() || key.provider_id.is_external() {
        let base_p = if content.is_empty() && !atts.is_empty() {
          "请查看并处理我上传的附件。"
        } else {
          content.as_str()
        };
        let built = Self::build_muse_direct_prompt(&locked.store.cue_direct_chats[pos].messages, base_p)
          .or_else(|| {
            if content.is_empty() && !atts.is_empty() {
              Some(base_p.to_string())
            } else {
              None
            }
          });
        if key.provider_id.is_muse() {
          muse_history_ctx = built.clone();
          muse_fresh_base = Some(base_p.to_string());
        }
        built
      } else if key.provider_id.is_cue() {
        active_cue_agent
          .as_ref()
          .and_then(|prof| Self::format_cue_role_prompt(prof, &content))
      } else {
        None
      };
      // Slimming: re-send notebook/desktop sections in full only on the
      // first turn of a topic, when their content changed, or when the
      // user explicitly asks about notes/desktop control. Muse direct
      // chat has no bound server thread (continuity is the replayed
      // history, which does not contain these prefixes), external/brain
      // and remote-device turns have no local thread continuity either;
      // those always get the full sections (fail open).
      let section_topic_id = locked.store.cue_direct_chats[pos]
        .active_topic_id
        .clone()
        .unwrap_or_default();
      let section_thread_url = bound_thread.clone().unwrap_or_default();
      let section_trackable = !key.provider_id.is_external()
        && !key.provider_id.is_muse()
        && remote_target_dev.is_none();
      let section_force_all = !section_trackable
        || locked.store.cue_direct_chats[pos].messages.is_empty();
      let delivered_sections = if section_force_all {
        None
      } else {
        self.direct_section_delivered(&key, &section_topic_id, &section_thread_url)
      };
      let mut pending_note_hash = None;
      let mut pending_desktop_hash = None;
      if locked.store.settings.ai_note_access_enabled {
        let note_prefix_full = note_agent::build_note_index_prompt(&locked.store.notes);
        let (note_prefix, hash) = Self::gate_prompt_section(
          Some(note_prefix_full),
          delivered_sections.and_then(|sections| sections.note_hash),
          section_force_all || Self::mentions_note_request(&content),
        );
        pending_note_hash = hash;
        if let Some(note_prefix) = note_prefix {
          let base_user = ctx_prompt.take().unwrap_or_else(|| {
            if content.is_empty() && !atts.is_empty() {
              "请查看并处理我上传的附件。".to_string()
            } else {
              content.clone()
            }
          });
          ctx_prompt = Some(format!("{note_prefix}\n\n{base_user}"));
        }
      }
      if !key.provider_id.is_external() {
        if let Some(cu_prefix_full) = Self::build_context_desktop_prompt(&locked) {
          let chat_key = format!("direct:{}:{}", key.provider_id.as_str(), uuid);
          crate::desktop_tools::reset_chat_desktop_session(&chat_key);
          let (cu_prefix, hash) = Self::gate_prompt_section(
            Some(cu_prefix_full),
            delivered_sections.and_then(|sections| sections.desktop_hash),
            section_force_all || Self::mentions_desktop_request(&content),
          );
          pending_desktop_hash = hash;
          if let Some(cu_prefix) = cu_prefix {
            let base_user = ctx_prompt.take().unwrap_or_else(|| {
              if content.is_empty() && !atts.is_empty() {
                "请查看并处理我上传的附件。".to_string()
              } else {
                content.clone()
              }
            });
            ctx_prompt = Some(format!("{cu_prefix}\n\n{base_user}"));
          }
        }
      }
      #[cfg(desktop)]
      if let Some(ref attach_note) = cached_attach_note {
        let base_user = ctx_prompt.take().unwrap_or_else(|| {
          if content.is_empty() && !atts.is_empty() {
            "请查看并处理我上传的附件。".to_string()
          } else {
            content.clone()
          }
        });
        ctx_prompt = Some(format!("{base_user}\n\n{attach_note}"));
      }
      let muse_fresh_prompt = muse_fresh_base
        .as_deref()
        .and_then(|base| Self::muse_fresh_prompt_from(&ctx_prompt, &muse_history_ctx, base));
      let sync_user_msg = Self::sanitize_sync_message_for_event(&user_msg);
      let msgs = &mut locked.store.cue_direct_chats[pos].messages;
      msgs.push(user_msg);
      msgs.push(assistant_msg);
      if let Err(error) = locked.persist_metadata() {
        let messages = &mut locked.store.cue_direct_chats[pos].messages;
        messages.truncate(messages.len() - 2);
        return Err(error);
      }
      if section_trackable {
        self.register_direct_section_pending(
          &key,
          &assistant_id,
          &section_topic_id,
          &section_thread_url,
          pending_note_hash,
          pending_desktop_hash,
        );
      }
      if let Some(ref target_dev_id) = remote_target_dev {
        let local_dev_id = locked.store.settings.webdav.sync_device_id.clone();
        Self::spawn_self_hosted_event_push(
          app,
          &locked.store.settings.webdav,
          &self.self_hosted_rt,
          "remote_task_dispatch",
          format!("{}:{}:{}", target_dev_id, key.provider_id.as_str(), assistant_id),
          crate::self_hosted_sync::SyncEventPayload::RemoteTaskDispatch {
            target_device_id: target_dev_id.clone(),
            source_device_id: local_dev_id,
            provider_id: key.provider_id.clone(),
            account_uuid: uuid.clone(),
            user_msg_id: user_msg_id.clone(),
            assistant_msg_id: assistant_id.clone(),
            content: content.clone(),
            attachments: atts.clone(),
            created_at_ms: now,
          },
        );
      } else {
        Self::spawn_self_hosted_event_push_with_media(
          app,
          &locked.store.settings.webdav,
          &self.self_hosted_rt,
          Some(locked.app_data_dir.clone()),
          "direct_message_upsert",
          format!("{}:{}:{}", key.provider_id.as_str(), uuid, sync_user_msg.id),
          crate::self_hosted_sync::SyncEventPayload::DirectMessageUpsert {
            provider_id: key.provider_id.clone(),
            account_uuid: uuid.clone(),
            thread_url: bound_thread.clone(),
            message: sync_user_msg,
          },
        );
      }
      let snap = Self::snapshot_from_locked(&locked);
      (remote_target_dev, proxy_url, timezone, external_agent, brain_targets, bound_thread, last_remote_event_id, ctx_prompt, muse_fresh_prompt, user_msg_id, assistant_id, snap)
    };
    if key.provider_id.is_cue() {
      self.cancel_group_cue_watcher_for_account(&key.uuid);
    } else if key.provider_id.is_dot() {
      self.cancel_dot_watchers_for_account(&key.uuid);
    }
    self.emit_snapshot(app, &snap);
    if remote_target_device_id.is_none() {
      self.dispatch_direct_turn_with_brain_targets(
        app,
        key,
        proxy_url,
        timezone,
        external_agent,
        brain_targets,
        content,
        atts,
        bound_thread_url,
        last_remote_event_id,
        context_prompt,
        muse_fresh_prompt,
        Some(user_msg_id),
        assistant_msg_id,
        true,
      );
    }

    Ok(snap)
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) fn dispatch_direct_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    proxy_url: Option<Url>,
    timezone: Option<String>,
    external_agent: Option<ExternalAgentRecord>,
    content: String,
    attachments: Vec<crate::protocol_client::DirectUploadAttachment>,
    bound_thread_url: Option<String>,
    last_remote_event_id: Option<String>,
    context_prompt: Option<String>,
    user_msg_id: Option<String>,
    assistant_msg_id: String,
    allow_read_followup: bool,
  ) {
    self.dispatch_direct_turn_with_brain_targets(
      app,
      key,
      proxy_url,
      timezone,
      external_agent,
      Vec::new(),
      content,
      attachments,
      bound_thread_url,
      last_remote_event_id,
      context_prompt,
      None,
      user_msg_id,
      assistant_msg_id,
      allow_read_followup,
    );
  }

  #[allow(clippy::too_many_arguments)]
  async fn execute_external_target_once(
    mgr: &Arc<Self>,
    #[cfg_attr(not(desktop), allow(unused_variables))] app_handle: &AppHandle,
    #[cfg_attr(not(desktop), allow(unused_variables))] channel_key: &AccountKey,
    #[cfg_attr(not(desktop), allow(unused_variables))] assistant_msg_id: &str,
    ext: &ExternalAgentRecord,
    prompt_to_send: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    prog_tx: tokio::sync::mpsc::UnboundedSender<String>,
  ) -> Result<String, String> {
    #[cfg_attr(not(desktop), allow(unused_variables))]
    let (cu_settings, mcp_servers) = {
      let guard = mgr.inner.lock().await;
      (
        guard.store.settings.computer_use.clone(),
        guard.store.settings.mcp_servers.clone(),
      )
    };
    match ext.kind {
      ExternalAgentKind::OpenaiApi => {
        #[cfg(desktop)]
        {
          // Slim build: desktop-control and MCP tool loops removed.
          let include_desktop_tools = false;
          let has_enabled_mcp = false;
          let _ = (ext.enable_computer_use, cu_settings.enabled, &mcp_servers);
          if include_desktop_tools || has_enabled_mcp {
            let app_prog_ev = app_handle.clone();
            let ext_name_ev = ext.name.clone();
            let prog_tx_loop = prog_tx.clone();
            let mgr_ap = Arc::clone(mgr);
            let app_ap = app_handle.clone();
            let pid_ap = channel_key.provider_id.clone();
            let uuid_ap = channel_key.uuid.clone();
            let mid_ap = assistant_msg_id.to_string();
            let loop_sys = if include_desktop_tools {
              "你是运行在多智能体管理台中的直连单聊助手，可使用桌面工具协助用户操作电脑，并用清晰结构化的中文回复结果。"
            } else {
              "你是运行在多智能体管理台中的直连单聊助手，可直接调用已接入的 MCP 扩展工具协助用户完成任务，并用清晰结构化的中文回复结果。"
            };
            let loop_res = crate::group_transport::execute_openai_computer_use_loop(
              ext,
              loop_sys,
              prompt_to_send,
              attachments,
              &cu_settings,
              &mcp_servers,
              include_desktop_tools,
              move |step, max_steps, action, partial| {
                let _ = tauri::Emitter::emit(
                  &app_prog_ev,
                  "desktop-control-progress",
                  crate::desktop_tools::DesktopControlProgress {
                    active: true,
                    step,
                    max_steps,
                    action,
                    target_name: ext_name_ev.clone(),
                  },
                );
                if !partial.trim().is_empty() {
                  let _ = prog_tx_loop.send(partial);
                }
              },
              move |req| {
                let mgr_in = Arc::clone(&mgr_ap);
                let app_in = app_ap.clone();
                let pid_in = pid_ap.clone();
                let uuid_in = uuid_ap.clone();
                let mid_in = mid_ap.clone();
                Box::pin(async move {
                  let rx = crate::desktop_tools::register_approval_waiter(
                    req.approval_id.clone(),
                  );
                  mgr_in
                    .update_direct_reply(
                      &app_in,
                      &pid_in,
                      &uuid_in,
                      &mid_in,
                      GroupReplyStatus::WaitingApproval,
                      None,
                      Some(None),
                      None,
                      None,
                      Some(Some(req)),
                      true,
                    )
                    .await;
                  Ok(rx.await.unwrap_or_else(|_| "deny".to_string()))
                })
              },
            )
            .await;
            let _ = tauri::Emitter::emit(
              app_handle,
              "desktop-control-progress",
              crate::desktop_tools::DesktopControlProgress {
                active: false,
                step: 0,
                max_steps: 0,
                action: String::new(),
                target_name: String::new(),
              },
            );
            return loop_res;
          }
        }
        #[cfg(not(desktop))]
        let _ = (&cu_settings, &mcp_servers);
        crate::group_transport::execute_openai_api_turn_with_attachments(
          ext,
          "你是运行在多智能体管理台中的直连单聊助手，请使用清晰结构化的中文或用户语言直接回复。",
          prompt_to_send,
          attachments,
          move |partial| {
            let _ = prog_tx.send(partial);
          },
        )
        .await
      }
      ExternalAgentKind::LocalCli => {
        #[cfg(desktop)]
        {
          let cli_prompt = if let Some(doc_block) =
            crate::doc_extract::format_extracted_documents_block(attachments)
          {
            if prompt_to_send.trim().is_empty() {
              doc_block
            } else {
              format!("{prompt_to_send}\n\n{doc_block}")
            }
          } else {
            prompt_to_send.to_string()
          };
          crate::group_transport::execute_local_cli_turn(ext, &cli_prompt, move |partial| {
            let _ = prog_tx.send(partial);
          })
          .await
        }
        #[cfg(not(desktop))]
        {
          let _ = &prog_tx;
          Err("移动端暂不支持执行本地 CLI 成员".to_string())
        }
      }
    }
  }

  #[allow(clippy::too_many_arguments)]
  async fn execute_protocol_target_once(
    mgr: &Arc<Self>,
    app_handle: &AppHandle,
    target_key: &AccountKey,
    proxy_url: Option<Url>,
    timezone: Option<String>,
    prompt_to_send: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    bound_thread_url: Option<&str>,
    last_remote_event_id: Option<&str>,
    use_muse_side_chat: bool,
    prog_tx: tokio::sync::mpsc::UnboundedSender<String>,
    queue_ui: Option<(&AccountKey, &str)>,
  ) -> DirectOutcomeData {
    let dot_profile_dir = {
      let locked = mgr.inner.lock().await;
      locked.app_data_dir.join("profiles").join(&target_key.uuid)
    };
    let cookie_header = match mgr
      .read_protocol_cookie_header_for_key(app_handle, target_key)
      .await
    {
      Ok(c) => c,
      Err(hint) => {
        if target_key.provider_id.is_dot()
          && crate::protocol_dot::has_oauth_credentials(&dot_profile_dir)
        {
          String::new()
        } else {
          return DirectOutcomeData::Protocol {
            target_key: target_key.clone(),
            proxy_url,
            timezone,
            cookie_header: String::new(),
            outcome: crate::protocol_client::ProtocolOutcome::NeedsAuth(hint),
          };
        }
      }
    };
    let has_dot_auth = target_key.provider_id.is_dot()
      && (crate::protocol_dot::has_oauth_credentials(&dot_profile_dir)
        || crate::protocol_dot::has_dot_auth_cookie(&cookie_header));
    if cookie_header.trim().is_empty() && !has_dot_auth {
      return DirectOutcomeData::Protocol {
        target_key: target_key.clone(),
        proxy_url,
        timezone,
        cookie_header: String::new(),
        outcome: crate::protocol_client::ProtocolOutcome::NeedsAuth(
          "未检测到该账号的有效登录状态，请先完成登录".to_string(),
        ),
      };
    }

    let doc_block_opt = crate::doc_extract::format_extracted_documents_block(attachments);
    let effective_prompt_owned: String;
    let prompt_for_proto: &str = if let Some(doc_block) = doc_block_opt {
      effective_prompt_owned = if prompt_to_send.trim().is_empty() {
        doc_block
      } else {
        format!("{prompt_to_send}\n\n{doc_block}")
      };
      &effective_prompt_owned
    } else {
      prompt_to_send
    };

    let _muse_turn = match mgr.try_lock_muse_turn(target_key).await {
      MuseTurnAcquire::Ready(guard) => guard,
      MuseTurnAcquire::Queued(lock) => {
        if let Some((channel_key, assistant_msg_id)) = queue_ui {
          mgr
            .update_direct_reply(
              app_handle,
              &channel_key.provider_id,
              &channel_key.uuid,
              assistant_msg_id,
              GroupReplyStatus::Queued,
              None,
              None,
              None,
              None,
              None,
              false,
            )
            .await;
        }
        let guard = lock.lock_owned().await;
        if let Some((channel_key, assistant_msg_id)) = queue_ui {
          mgr
            .update_direct_reply(
              app_handle,
              &channel_key.provider_id,
              &channel_key.uuid,
              assistant_msg_id,
              GroupReplyStatus::Sending,
              None,
              None,
              None,
              None,
              None,
              false,
            )
            .await;
        }
        Some(guard)
      }
    };
    let initial_outcome = if target_key.provider_id.is_hark() {
      crate::protocol_hark::send_and_poll_reply(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        prompt_for_proto,
        attachments,
        bound_thread_url,
        Some(prog_tx.clone()),
        None,
      )
      .await
    } else if target_key.provider_id.is_muse() {
      if use_muse_side_chat {
        mgr
          .send_muse_side_chat_with_tracking(
            target_key,
            crate::protocol_muse::BRAIN_SIDE_CHAT_TITLE,
            proxy_url.as_ref(),
            &cookie_header,
            prompt_for_proto,
            attachments,
            Some(prog_tx.clone()),
            None,
          )
          .await
      } else {
        mgr
          .send_muse_protocol_with_tracking(
            target_key,
            proxy_url.as_ref(),
            &cookie_header,
            prompt_for_proto,
            attachments,
            Some(prog_tx.clone()),
            None,
          )
          .await
      }
    } else if target_key.provider_id.is_xiaodou() {
      let clear_ctx = {
        let mut locked = mgr.inner.lock().await;
        locked.xiaodou_pending_clear.remove(target_key)
      };
      crate::protocol_xiaodou::send_and_stream_reply(
        proxy_url.as_ref(),
        &cookie_header,
        prompt_for_proto,
        clear_ctx,
        Some(prog_tx.clone()),
        None,
      )
      .await
    } else if target_key.provider_id.is_gemini() {
      let (bound_identity_email, bound_auth_user) =
        mgr.gemini_bound_identity(target_key).await;
      crate::protocol_gemini::send_and_stream_reply_with_identity(
        &dot_profile_dir,
        &target_key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
        prompt_for_proto,
        attachments,
        bound_thread_url.as_deref(),
        Some(prog_tx.clone()),
        bound_identity_email.as_deref(),
        bound_auth_user,
      )
      .await
    } else if target_key.provider_id.is_dot() {
      match crate::protocol_dot::send_and_stream_reply_with_meta(
        &dot_profile_dir,
        proxy_url.as_ref(),
        &cookie_header,
        prompt_for_proto,
        bound_thread_url,
        Some(prog_tx.clone()),
        None,
        false,
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(res) => {
          crate::protocol_client::ProtocolOutcome::Ok(res.reply)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(m) => {
          crate::protocol_client::ProtocolOutcome::NeedsAuth(m)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(m) => {
          crate::protocol_client::ProtocolOutcome::FallbackWebView(m)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        },
      }
    } else {
      let _cue_guard = mgr.acquire_cue_ws_turn(&target_key.uuid).await;
      match crate::protocol_cue::send_and_stream_reply_with_meta(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        prompt_for_proto,
        bound_thread_url,
        last_remote_event_id,
        Some(prog_tx.clone()),
        None,
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(res) => {
          crate::protocol_client::ProtocolOutcome::Ok(res.reply)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(m) => {
          crate::protocol_client::ProtocolOutcome::NeedsAuth(m)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(m) => {
          crate::protocol_client::ProtocolOutcome::FallbackWebView(m)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        },
      }
    };
    let outcome = auto_resolve_protocol_approvals(
      &target_key.provider_id,
      proxy_url.as_ref(),
      &cookie_header,
      bound_thread_url,
      &mgr.auto_approve,
      true,
      initial_outcome,
      Some(prog_tx),
    )
    .await;
    DirectOutcomeData::Protocol {
      target_key: target_key.clone(),
      proxy_url,
      timezone,
      cookie_header,
      outcome,
    }
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) fn dispatch_direct_turn_with_brain_targets(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    proxy_url: Option<Url>,
    timezone: Option<String>,
    external_agent: Option<ExternalAgentRecord>,
    brain_targets: Vec<ResolvedBrainTarget>,
    content: String,
    attachments: Vec<crate::protocol_client::DirectUploadAttachment>,
    bound_thread_url: Option<String>,
    last_remote_event_id: Option<String>,
    context_prompt: Option<String>,
    muse_fresh_prompt: Option<String>,
    user_msg_id: Option<String>,
    assistant_msg_id: String,
    allow_read_followup: bool,
  ) {
    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
    {
      if let Ok(mut map) = self.direct_inflight_cancels.lock() {
        map.insert((key.provider_id.clone(), key.uuid.clone(), assistant_msg_id.clone()), cancel_tx);
      }
    }

    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    let orig_content = content.clone();
    tauri::async_runtime::spawn(async move {
      let cancel_key = (key.provider_id.clone(), key.uuid.clone(), assistant_msg_id.clone());
      let resolved_targets = if !brain_targets.is_empty() {
        brain_targets
      } else if external_agent.is_none() && crate::storage::is_local_brain_channel_key(&key) {
        let locked = mgr.inner.lock().await;
        Self::resolve_local_brain_targets(&locked.store)
      } else {
        Vec::new()
      };

      if !resolved_targets.is_empty() {
        let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mgr_prog = Arc::clone(&mgr);
        let app_prog = app_handle.clone();
        let pid_prog = key.provider_id.clone();
        let uuid_prog = key.uuid.clone();
        let mid_prog = assistant_msg_id.clone();
        let fwd_handle = tauri::async_runtime::spawn(async move {
          let mut last_emit = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(std::time::Instant::now);
          let mut latest_text: Option<String> = None;
          while let Some(partial) = prog_rx.recv().await {
            latest_text = Some(partial);
            if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
              if let Some(txt) = latest_text.take() {
                last_emit = std::time::Instant::now();
                mgr_prog
                  .update_direct_reply(
                    &app_prog,
                    &pid_prog,
                    &uuid_prog,
                    &mid_prog,
                    GroupReplyStatus::Streaming,
                    Some(txt),
                    None,
                    None,
                    None,
                    None,
                    false,
                  )
                  .await;
              }
            }
          }
          if let Some(txt) = latest_text {
            mgr_prog
              .update_direct_reply(
                &app_prog,
                &pid_prog,
                &uuid_prog,
                &mid_prog,
                GroupReplyStatus::Streaming,
                Some(txt),
                None,
                None,
                None,
                None,
                false,
              )
              .await;
          }
        });

        let base_prompt = context_prompt.clone().unwrap_or_else(|| content.clone());
        let cu_prefix_for_proto = {
          let locked = mgr.inner.lock().await;
          Self::build_context_desktop_prompt(&locked)
        };
        let brain_chat_key = format!("direct:{}:{}", key.provider_id.as_str(), key.uuid);
        let mut final_data: Option<DirectOutcomeData> = None;
        let total_targets = resolved_targets.len();
        let outcome_opt = tokio::select! {
          _ = &mut cancel_rx => {
            crate::desktop_tools::trigger_emergency_stop();
            None
          }
          res = async {
            for (idx, target) in resolved_targets.into_iter().enumerate() {
              let has_next = idx + 1 < total_targets;
              let attempt_data = match target {
                ResolvedBrainTarget::External(ext) => {
                  let r = Self::execute_external_target_once(
                    &mgr,
                    &app_handle,
                    &key,
                    &assistant_msg_id,
                    &ext,
                    &base_prompt,
                    &attachments,
                    prog_tx.clone(),
                  )
                  .await;
                  DirectOutcomeData::External {
                    external_agent: ext,
                    result: r,
                  }
                }
                ResolvedBrainTarget::Protocol {
                  account,
                  proxy_url: t_proxy,
                  timezone: t_tz,
                } => {
                  let t_key = AccountKey {
                    provider_id: account.provider_id.clone(),
                    uuid: account.uuid.clone(),
                  };
                  let proto_prompt = if let Some(ref prefix) = cu_prefix_for_proto {
                    let is_desktop_followup = base_prompt.contains("[本机桌面控制执行结果]");
                    if !is_desktop_followup {
                      crate::desktop_tools::reset_chat_desktop_session(&brain_chat_key);
                    }
                    if base_prompt.contains(prefix.as_str()) {
                      base_prompt.clone()
                    } else {
                      format!("{prefix}\n\n{base_prompt}")
                    }
                  } else {
                    base_prompt.clone()
                  };
                  let use_bound = if t_key.provider_id.is_hark()
                    || t_key.provider_id.is_cue()
                    || t_key.provider_id.is_dot()
                  {
                    bound_thread_url.as_deref()
                  } else {
                    None
                  };
                  Self::execute_protocol_target_once(
                    &mgr,
                    &app_handle,
                    &t_key,
                    t_proxy,
                    t_tz,
                    &proto_prompt,
                    &attachments,
                    use_bound,
                    None,
                    true,
                    prog_tx.clone(),
                    Some((&key, assistant_msg_id.as_str())),
                  )
                  .await
                }
              };

              let retry_next = match &attempt_data {
                DirectOutcomeData::External { result: Ok(_), .. } => false,
                DirectOutcomeData::External { result: Err(_), .. } => has_next,
                DirectOutcomeData::Protocol { outcome, .. } => match outcome {
                  crate::protocol_client::ProtocolOutcome::Ok(_)
                  | crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => false,
                  crate::protocol_client::ProtocolOutcome::NeedsAuth(_)
                  | crate::protocol_client::ProtocolOutcome::FallbackWebView(_) => has_next,
                },
              };
              final_data = Some(attempt_data);
              if !retry_next {
                break;
              }
            }
            final_data
          } => res,
        };
        drop(prog_tx);
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        let Some(chosen) = outcome_opt else {
          fwd_handle.abort();
          let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &assistant_msg_id).await;
          return;
        };
        let _ = fwd_handle.await;

        match chosen {
          DirectOutcomeData::External { external_agent: ext, result } => {
            match result {
              Ok(final_text) => {
                let (clean_text, media) = mgr
                  .process_reply_text_and_media(
                    final_text,
                    Vec::new(),
                    &key.provider_id,
                    None,
                    "",
                  )
                  .await;
                let final_reply_copy = clean_text.clone();
                mgr
                  .update_direct_reply(
                    &app_handle,
                    &key.provider_id,
                    &key.uuid,
                    &assistant_msg_id,
                    GroupReplyStatus::Done,
                    Some(clean_text),
                    Some(None),
                    if media.is_empty() { None } else { Some(media) },
                    None,
                    Some(None),
                    true,
                  )
                  .await;
                mgr
                  .handle_direct_reply_note_actions(
                    &app_handle,
                    &key,
                    &None,
                    &None,
                    &Some(ext),
                    &orig_content,
                    &assistant_msg_id,
                    &final_reply_copy,
                    allow_read_followup,
                  )
                  .await;
              }
              Err(err) => {
                mgr
                  .update_direct_reply(
                    &app_handle,
                    &key.provider_id,
                    &key.uuid,
                    &assistant_msg_id,
                    GroupReplyStatus::Error,
                    None,
                    Some(Some(err)),
                    None,
                    None,
                    Some(None),
                    true,
                  )
                  .await;
              }
            }
          }
          DirectOutcomeData::Protocol {
            target_key,
            proxy_url: t_proxy,
            timezone: t_tz,
            cookie_header,
            outcome,
            ..
          } => match outcome {
            crate::protocol_client::ProtocolOutcome::Ok(mut reply) => {
              // Brain-target success also rotates TS/OSID: drain
              // the queue like NeedsAuth/Fallback do, or the
              // rotation is stranded until some other path runs.
              if target_key.provider_id.is_gemini() {
                mgr
                  .apply_gemini_pending_set_cookies(&app_handle, &target_key)
                  .await;
              }
              let (clean_text, cached_media) = mgr
                .process_reply_text_and_media(
                  std::mem::take(&mut reply.text),
                  reply.media,
                  &target_key.provider_id,
                  t_proxy.as_ref(),
                  &cookie_header,
                )
                .await;
              reply.text = clean_text;
              let media = if cached_media.is_empty() {
                None
              } else {
                Some(cached_media)
              };
              let final_reply_copy = reply.text.clone();
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &assistant_msg_id,
                  GroupReplyStatus::Done,
                  Some(reply.text),
                  Some(None),
                  media,
                  reply.thread_url,
                  Some(None),
                  true,
                )
                .await;
              let has_desktop_actions =
                !crate::desktop_tools::parse_desktop_action_blocks(&final_reply_copy).is_empty();
              mgr
                .handle_direct_reply_note_actions(
                  &app_handle,
                  &key,
                  &t_proxy,
                  &t_tz,
                  &None,
                  &orig_content,
                  &assistant_msg_id,
                  &final_reply_copy,
                  allow_read_followup && !has_desktop_actions,
                )
                .await;
              mgr
                .handle_direct_reply_desktop_actions(
                  &app_handle,
                  &key,
                  &t_proxy,
                  &t_tz,
                  &orig_content,
                  &assistant_msg_id,
                  &final_reply_copy,
                )
                .await;
            }
            crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
              mgr.invalidate_windows_protocol_cookie_cache(&base_account_key(&target_key));
              if target_key.provider_id.is_gemini() {
                mgr.apply_gemini_pending_set_cookies(&app_handle, &target_key)
                  .await;
                mgr.apply_gemini_protocol_fallback_to_web(
                  &app_handle,
                  &target_key,
                  "brain_needs_auth",
                  true,
                )
                .await;
              }
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &assistant_msg_id,
                  GroupReplyStatus::NeedsAuth,
                  None,
                  Some(Some(msg)),
                  None,
                  None,
                  Some(None),
                  true,
                )
                .await;
            }
            crate::protocol_client::ProtocolOutcome::NeedsApproval {
              partial_text,
              thread_url,
              approval,
            } => {
              let partial_opt = if partial_text.trim().is_empty() {
                None
              } else {
                Some(partial_text)
              };
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &assistant_msg_id,
                  GroupReplyStatus::WaitingApproval,
                  partial_opt,
                  Some(None),
                  None,
                  thread_url,
                  Some(Some(approval)),
                  true,
                )
                .await;
            }
            crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => {
              if target_key.provider_id.is_gemini() {
                mgr.apply_gemini_pending_set_cookies(&app_handle, &target_key)
                  .await;
                if crate::protocol_gemini::is_gemini_identity_mismatch_msg(&msg) {
                  mgr.flag_gemini_identity_mismatch(&target_key).await;
                } else if crate::protocol_gemini::is_gemini_blocked_msg(&msg) {
                  // 403 blocked: same web fallback as NeedsAuth.
                  // 429/network fallbacks carry no blocked marker
                  // and do not fall back.
                  mgr.apply_gemini_protocol_fallback_to_web(
                    &app_handle,
                    &target_key,
                    "brain_blocked_403",
                    true,
                  )
                  .await;
                }
              }
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &assistant_msg_id,
                  GroupReplyStatus::Error,
                  None,
                  Some(Some(msg)),
                  None,
                  None,
                  Some(None),
                  true,
                )
                .await;
            }
          },
        }
        return;
      }

      if let Some(ext) = external_agent {
        let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mgr_prog = Arc::clone(&mgr);
        let app_prog = app_handle.clone();
        let pid_prog = key.provider_id.clone();
        let uuid_prog = key.uuid.clone();
        let mid_prog = assistant_msg_id.clone();
        let fwd_handle = tauri::async_runtime::spawn(async move {
          while let Some(partial) = prog_rx.recv().await {
            mgr_prog
              .update_direct_reply(
                &app_prog,
                &pid_prog,
                &uuid_prog,
                &mid_prog,
                GroupReplyStatus::Streaming,
                Some(partial),
                None,
                None,
                None,
                None,
                false,
              )
              .await;
          }
        });

        let prompt_to_send = context_prompt.unwrap_or(content);
        let ext_res = tokio::select! {
          _ = &mut cancel_rx => {
            crate::desktop_tools::trigger_emergency_stop();
            None
          }
          res = Self::execute_external_target_once(
            &mgr,
            &app_handle,
            &key,
            &assistant_msg_id,
            &ext,
            &prompt_to_send,
            &attachments,
            prog_tx.clone(),
          ) => Some(res),
        };
        drop(prog_tx);
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        if ext_res.is_none() {
          fwd_handle.abort();
          let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &assistant_msg_id).await;
          return;
        }
        let _ = fwd_handle.await;
        match ext_res.unwrap() {
          Ok(final_text) => {
            let (clean_text, media) = mgr
              .process_reply_text_and_media(
                final_text,
                Vec::new(),
                &key.provider_id,
                proxy_url.as_ref(),
                "",
              )
              .await;
            let final_reply_copy = clean_text.clone();
            mgr
              .update_direct_reply(
                &app_handle,
                &key.provider_id,
                &key.uuid,
                &assistant_msg_id,
                GroupReplyStatus::Done,
                Some(clean_text),
                Some(None),
                if media.is_empty() { None } else { Some(media) },
                None,
                Some(None),
                true,
              )
              .await;
            mgr
              .handle_direct_reply_note_actions(
                &app_handle,
                &key,
                &proxy_url,
                &timezone,
                &Some(ext),
                &orig_content,
                &assistant_msg_id,
                &final_reply_copy,
                allow_read_followup,
              )
              .await;
          }
          Err(err_msg) => {
            mgr
              .update_direct_reply(
                &app_handle,
                &key.provider_id,
                &key.uuid,
                &assistant_msg_id,
                GroupReplyStatus::Error,
                None,
                Some(Some(err_msg)),
                None,
                None,
                Some(None),
                true,
              )
              .await;
          }
        }
        return;
      }

      let dot_profile_dir = {
        let locked = mgr.inner.lock().await;
        locked.app_data_dir.join("profiles").join(&key.uuid)
      };
      let cookie_header = mgr
        .read_protocol_cookie_header_for_key(&app_handle, &key)
        .await
        .unwrap_or_default();
      let has_dot_auth = key.provider_id.is_dot()
        && (crate::protocol_dot::has_oauth_credentials(&dot_profile_dir)
          || crate::protocol_dot::has_dot_auth_cookie(&cookie_header));
      let missing_auth = if key.provider_id.is_dot() {
        !has_dot_auth
      } else {
        cookie_header.trim().is_empty()
          || (key.provider_id.is_cue()
            && crate::protocol_cue::extract_cue_token(&cookie_header).is_none())
          || (key.provider_id.is_xiaodou()
            && crate::protocol_xiaodou::extract_xiaodou_session(&cookie_header).is_none())
          || (key.provider_id.is_gemini()
            && !crate::protocol_gemini::has_gemini_auth_cookie(&cookie_header))
      };
      if missing_auth {
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        let hint = if key.provider_id.is_cue() {
          "缺少 Cue 登录凭据，请重新授权".to_string()
        } else if key.provider_id.is_dot() {
          "请点击「打开系统浏览器登录」完成 OpenAI 授权".to_string()
        } else if key.provider_id.is_xiaodou() {
          "缺少小豆（豆包）登录 Cookie，请切回网页登录或导入 Cookie".to_string()
        } else if key.provider_id.is_gemini() {
          "缺少 Gemini 登录 Cookie（需包含 __Secure-1PSID），请导入 Cookie".to_string()
        } else {
          "未读取到登录 Cookie，请切回网页端刷新或重新登录".to_string()
        };
        mgr
          .update_direct_reply(
            &app_handle,
            &key.provider_id,
            &key.uuid,
            &assistant_msg_id,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some(hint)),
            None,
            None,
            Some(None),
            true,
          )
          .await;
        return;
      }

      let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let mgr_prog = Arc::clone(&mgr);
      let app_prog = app_handle.clone();
      let pid_prog = key.provider_id.clone();
      let uuid_prog = key.uuid.clone();
      let mid_prog = assistant_msg_id.clone();
      let fwd_handle = tauri::async_runtime::spawn(async move {
        let mut last_emit = std::time::Instant::now()
          .checked_sub(std::time::Duration::from_secs(1))
          .unwrap_or_else(std::time::Instant::now);
        let mut latest_text: Option<String> = None;
        while let Some(partial) = prog_rx.recv().await {
          latest_text = Some(partial);
          if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
            if let Some(txt) = latest_text.take() {
              last_emit = std::time::Instant::now();
              mgr_prog
                .update_direct_reply(
                  &app_prog,
                  &pid_prog,
                  &uuid_prog,
                  &mid_prog,
                  GroupReplyStatus::Streaming,
                  Some(txt),
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
            }
          }
        }
        if let Some(txt) = latest_text {
          mgr_prog
            .update_direct_reply(
              &app_prog,
              &pid_prog,
              &uuid_prog,
              &mid_prog,
              GroupReplyStatus::Streaming,
              Some(txt),
              None,
              None,
              None,
              None,
              false,
            )
            .await;
        }
      });

      let mut cue_meta: Option<(
        Option<String>,
        Option<String>,
        Option<String>,
        Vec<String>,
      )> = None;
      let mut dot_followup_meta: Option<crate::protocol_dot::DotFollowupMeta> = None;
      let outcome_opt = tokio::select! {
        _ = &mut cancel_rx => None,
        res = async {
          let _muse_turn = match mgr.try_lock_muse_turn(&key).await {
            MuseTurnAcquire::Ready(guard) => guard,
            MuseTurnAcquire::Queued(lock) => {
              // Same Muse account is mid-turn (single or group chat):
              // show 排队中 instead of a silent 思考中 until our turn starts.
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &assistant_msg_id,
                  GroupReplyStatus::Queued,
                  None,
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
              let guard = lock.lock_owned().await;
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &assistant_msg_id,
                  GroupReplyStatus::Sending,
                  None,
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
              Some(guard)
            }
          };
          let initial_outcome = if key.provider_id.is_hark() {
            let hark_prompt = context_prompt.as_deref().unwrap_or(&content);
            crate::protocol_hark::send_and_poll_reply(
              proxy_url.as_ref(),
              &cookie_header,
              timezone.as_deref(),
              hark_prompt,
              &attachments,
              bound_thread_url.as_deref(),
              Some(prog_tx.clone()),
              None,
            )
            .await
          } else if key.provider_id.is_muse() {
            let prompt_to_send = context_prompt.as_deref().unwrap_or(&content);
            let fresh_prompt = muse_fresh_prompt.as_deref().unwrap_or(prompt_to_send);
            mgr
              .send_muse_direct_session_with_tracking(
                &key,
                bound_thread_url.as_deref(),
                proxy_url.as_ref(),
                &cookie_header,
                fresh_prompt,
                prompt_to_send,
                &attachments,
                Some(prog_tx.clone()),
                None,
              )
              .await
          } else if key.provider_id.is_xiaodou() {
            let clear_ctx = {
              let mut locked = mgr.inner.lock().await;
              locked.xiaodou_pending_clear.remove(&key)
            };
            let xd_prompt = context_prompt.as_deref().unwrap_or(&content);
            crate::protocol_xiaodou::send_and_stream_reply(
              proxy_url.as_ref(),
              &cookie_header,
              xd_prompt,
              clear_ctx,
              Some(prog_tx.clone()),
              None,
            )
            .await
          } else if key.provider_id.is_gemini() {
            let g_prompt = context_prompt.as_deref().unwrap_or(&content);
            let (bound_identity_email, bound_auth_user) =
              mgr.gemini_bound_identity(&key).await;
            crate::protocol_gemini::send_and_stream_reply_with_identity(
              &dot_profile_dir,
              &key.uuid,
              proxy_url.as_ref(),
              &cookie_header,
              g_prompt,
              &attachments,
              bound_thread_url.as_deref(),
              Some(prog_tx.clone()),
              bound_identity_email.as_deref(),
              bound_auth_user,
            )
            .await
          } else if key.provider_id.is_dot() {
            let dot_prompt = context_prompt.as_deref().unwrap_or(&content);
            match crate::protocol_dot::send_and_stream_reply_with_meta(
              &dot_profile_dir,
              proxy_url.as_ref(),
              &cookie_header,
              dot_prompt,
              bound_thread_url.as_deref(),
              Some(prog_tx.clone()),
              None,
              false,
            )
            .await
            {
              crate::protocol_client::ProtocolOutcome::Ok(res) => {
                dot_followup_meta = res.followup_meta;
                crate::protocol_client::ProtocolOutcome::Ok(res.reply)
              }
              crate::protocol_client::ProtocolOutcome::NeedsAuth(m) => {
                crate::protocol_client::ProtocolOutcome::NeedsAuth(m)
              }
              crate::protocol_client::ProtocolOutcome::FallbackWebView(m) => {
                crate::protocol_client::ProtocolOutcome::FallbackWebView(m)
              }
              crate::protocol_client::ProtocolOutcome::NeedsApproval {
                partial_text,
                thread_url,
                approval,
              } => crate::protocol_client::ProtocolOutcome::NeedsApproval {
                partial_text,
                thread_url,
                approval,
              },
            }
          } else {
            let _cue_guard = mgr.acquire_cue_ws_turn(&key.uuid).await;
            let cue_prompt = context_prompt.as_deref().unwrap_or(&content);
            match crate::protocol_cue::send_and_stream_reply_with_meta(
              proxy_url.as_ref(),
              &cookie_header,
              timezone.as_deref(),
              cue_prompt,
              bound_thread_url.as_deref(),
              last_remote_event_id.as_deref(),
              Some(prog_tx.clone()),
              None,
            )
            .await
            {
              crate::protocol_client::ProtocolOutcome::Ok(res) => {
                cue_meta = Some((
                  res.last_event_id,
                  res.user_remote_id,
                  res.assistant_remote_id,
                  res.assistant_remote_ids,
                ));
                crate::protocol_client::ProtocolOutcome::Ok(res.reply)
              }
              crate::protocol_client::ProtocolOutcome::NeedsAuth(m) => {
                crate::protocol_client::ProtocolOutcome::NeedsAuth(m)
              }
              crate::protocol_client::ProtocolOutcome::FallbackWebView(m) => {
                crate::protocol_client::ProtocolOutcome::FallbackWebView(m)
              }
              crate::protocol_client::ProtocolOutcome::NeedsApproval {
                partial_text,
                thread_url,
                approval,
              } => crate::protocol_client::ProtocolOutcome::NeedsApproval {
                partial_text,
                thread_url,
                approval,
              },
            }
          };
          auto_resolve_protocol_approvals(
            &key.provider_id,
            proxy_url.as_ref(),
            &cookie_header,
            bound_thread_url.as_deref(),
            &mgr.auto_approve,
            true,
            initial_outcome,
            Some(prog_tx),
          )
          .await
        } => Some(res),
      };

      if outcome_opt.is_none() {
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        fwd_handle.abort();
        let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &assistant_msg_id).await;
        return;
      }
      let _ = fwd_handle.await;

      match outcome_opt.unwrap() {
        crate::protocol_client::ProtocolOutcome::Ok(mut reply) => {
          if key.provider_id.is_gemini() {
            mgr.apply_gemini_pending_set_cookies(&app_handle, &key)
              .await;
          }
          let (clean_text, cached_media) = mgr
            .process_reply_text_and_media(
              std::mem::take(&mut reply.text),
              reply.media,
              &key.provider_id,
              proxy_url.as_ref(),
              &cookie_header,
            )
            .await;
          reply.text = clean_text;
          let media = if cached_media.is_empty() {
            None
          } else {
            Some(cached_media)
          };
          if let Some((last_ev_id, user_rid, asst_rid, asst_rids)) = cue_meta {
            // Whole server-id set of this reply: merges skip every
            // segment, not just the one bound below as remote_id.
            mgr.register_cue_known_remote_ids(&key.uuid, &asst_rids);
            let mut locked = mgr.inner.lock().await;
            if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
              c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
                && c.account_uuid == key.uuid
            }) {
              let in_active_topic = chat.messages.iter().any(|m| m.id == assistant_msg_id);
              if let Some(eid) = last_ev_id {
                if in_active_topic {
                  chat.last_remote_event_id = Some(eid);
                } else if let Some(topic) = chat
                  .archived_topics
                  .iter_mut()
                  .find(|t| t.messages.iter().any(|m| m.id == assistant_msg_id))
                {
                  topic.last_remote_event_id = Some(eid);
                }
              }
              if let Some(ref urid) = user_rid {
                if let Some(uid) = user_msg_id.as_deref() {
                  if let Some(um) = chat.messages.iter_mut().find(|m| m.id == uid) {
                    um.remote_id = Some(urid.clone());
                  } else {
                    for topic in &mut chat.archived_topics {
                      if let Some(um) = topic.messages.iter_mut().find(|m| m.id == uid) {
                        um.remote_id = Some(urid.clone());
                        break;
                      }
                    }
                  }
                }
              }
              // Persist the full segment-id set on the bubble itself
              // (not just the in-memory known set above): after a
              // restart, or on another device that received this
              // message via cloud sync, history import rebuilds the
              // known set from `remote_ids` and skips every segment.
              // `remote_id` keeps binding the last segment as before.
              // This runs before update_direct_reply(Done) persists
              // and pushes the sync upsert, so both carry the set.
              {
                let target = chat
                  .messages
                  .iter_mut()
                  .find(|m| m.id == assistant_msg_id)
                  .or_else(|| {
                    chat
                      .archived_topics
                      .iter_mut()
                      .find_map(|topic| {
                        topic.messages.iter_mut().find(|m| m.id == assistant_msg_id)
                      })
                  });
                if let Some(m) = target {
                  m.absorb_remote_ids(asst_rids.iter().map(String::as_str));
                  if let Some(rid) = asst_rid {
                    m.absorb_remote_ids([rid.as_str()]);
                    m.remote_id = Some(rid);
                  }
                }
              }
            }
          }
          if let Some(ref dmeta) = dot_followup_meta {
            if dmeta.initial_remote_ids.len() == 1 {
              let mut locked = mgr.inner.lock().await;
              if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
                c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
                  && c.account_uuid == key.uuid
              }) {
                if let Some(m) = chat.messages.iter_mut().find(|m| m.id == assistant_msg_id) {
                  m.remote_id = Some(dmeta.initial_remote_ids[0].clone());
                } else {
                  for topic in &mut chat.archived_topics {
                    if let Some(m) = topic.messages.iter_mut().find(|m| m.id == assistant_msg_id) {
                      m.remote_id = Some(dmeta.initial_remote_ids[0].clone());
                      break;
                    }
                  }
                }
              }
            }
          }
          let final_reply_copy = reply.text.clone();
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::Done,
              Some(reply.text),
              Some(None),
              media,
              reply.thread_url,
              Some(None),
              true,
            )
            .await;
          // remote_id bound and reply Done: merges may run again.
          if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
            map.remove(&cancel_key);
          }
          let has_desktop_actions =
            !crate::desktop_tools::parse_desktop_action_blocks(&final_reply_copy).is_empty();
          if let Some(dmeta) = dot_followup_meta {
            if !has_desktop_actions {
              mgr.spawn_direct_dot_followup_watcher(
                &app_handle,
                key.clone(),
                assistant_msg_id.clone(),
                dot_profile_dir.clone(),
                proxy_url.clone(),
                cookie_header.clone(),
                timezone.clone(),
                orig_content.clone(),
                dmeta,
              );
            }
          }
          mgr
            .handle_direct_reply_note_actions(
              &app_handle,
              &key,
              &proxy_url,
              &timezone,
              &None,
              &orig_content,
              &assistant_msg_id,
              &final_reply_copy,
              allow_read_followup && !has_desktop_actions,
            )
            .await;
          mgr
            .handle_direct_reply_desktop_actions(
              &app_handle,
              &key,
              &proxy_url,
              &timezone,
              &orig_content,
              &assistant_msg_id,
              &final_reply_copy,
            )
            .await;
          let mgr_q = Arc::clone(&mgr);
          let app_q = app_handle.clone();
          let key_q = key.clone();
          tauri::async_runtime::spawn(async move {
            if key_q.provider_id.is_cue() {
              let _ = mgr_q
                .refresh_cue_account_status_with_notice(&app_q, &key_q.uuid, false)
                .await;
            } else {
              let _ = mgr_q.refresh_lightweight_account_status(&app_q, key_q, false).await;
            }
          });
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          mgr.invalidate_windows_protocol_cookie_cache(&base_account_key(&key));
          if key.provider_id.is_gemini() {
            mgr.apply_gemini_pending_set_cookies(&app_handle, &key)
              .await;
            mgr.apply_gemini_protocol_fallback_to_web(
              &app_handle,
              &key,
              "direct_needs_auth",
              true,
            )
            .await;
          }
          if key.provider_id.is_cue() {
            mgr.stop_cue_realtime_listener(&key.uuid);
          }
          if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
            map.remove(&cancel_key);
          }
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::NeedsAuth,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => {
          let partial_opt = if partial_text.trim().is_empty() {
            None
          } else {
            Some(partial_text)
          };
          if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
            map.remove(&cancel_key);
          }
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::WaitingApproval,
              partial_opt,
              Some(None),
              None,
              thread_url,
              Some(Some(approval)),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => {
          if key.provider_id.is_gemini() {
            mgr.apply_gemini_pending_set_cookies(&app_handle, &key)
              .await;
            if crate::protocol_gemini::is_gemini_identity_mismatch_msg(&msg) {
              mgr.flag_gemini_identity_mismatch(&key).await;
            } else if crate::protocol_gemini::is_gemini_blocked_msg(&msg) {
              mgr.apply_gemini_protocol_fallback_to_web(
                &app_handle,
                &key,
                "direct_blocked_403",
                true,
              )
              .await;
            }
          }
          // Before the Cue recovery sync below, which merges
          // through the inflight gate.
          if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
            map.remove(&cancel_key);
          }
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
          if key.provider_id.is_cue() {
            let is_custom = {
              let locked = mgr.inner.lock().await;
              locked
                .store
                .accounts
                .iter()
                .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
                .is_some_and(Self::is_active_cue_role_custom)
            };
            if !is_custom {
              mgr.sync_cue_direct_messages(&app_handle, &key.uuid).await;
              mgr.ensure_cue_realtime_listener(&app_handle, key.uuid.clone());
            }
          }
        }
      }
    });
  }

  pub(super) async fn finalize_cancelled_direct_reply(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    msg_id: &str,
  ) -> ManagerSnapshot {
    let snap = {
      let mut locked = self.inner.lock().await;
      let mut sync_cancel_msg: Option<(crate::storage::GroupChatMessage, Option<String>)> = None;
      if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
        c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
          && c.account_uuid == key.uuid
      }) {
        if let Some(msg) = chat.messages.iter_mut().find(|m| m.id == msg_id) {
          if matches!(
            msg.status,
            GroupReplyStatus::Queued
              | GroupReplyStatus::Sending
              | GroupReplyStatus::Streaming
              | GroupReplyStatus::WaitingApproval
          ) {
            msg.stage_label = None;
            msg.pending_approval = None;
            if msg.content.trim().is_empty() {
              msg.status = GroupReplyStatus::Error;
              msg.error = Some("已手动停止生成".to_string());
            } else {
              msg.status = GroupReplyStatus::Done;
              msg.error = None;
            }
            sync_cancel_msg = Some((
              Self::sanitize_sync_message_for_event(msg),
              chat.thread_url.clone(),
            ));
          }
        }
      }
      if let Some((sync_msg, tid)) = sync_cancel_msg {
        locked.last_direct_stream_push_ms.remove(&sync_msg.id);
        locked.persist_or_notify(MessageWrites::Only(msg_id));
        Self::spawn_self_hosted_event_push_with_media(
          app,
          &locked.store.settings.webdav,
          &self.self_hosted_rt,
          Some(locked.app_data_dir.clone()),
          "direct_message_upsert",
          format!("{}:{}:{}", key.provider_id.as_str(), key.uuid, sync_msg.id),
          crate::self_hosted_sync::SyncEventPayload::DirectMessageUpsert {
            provider_id: key.provider_id.clone(),
            account_uuid: key.uuid.clone(),
            thread_url: tid,
            message: sync_msg,
          },
        );
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    snap
  }

  pub async fn cancel_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    msg_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    if let Ok(mut map) = self.direct_inflight_cancels.lock() {
      if let Some(tx) = map.remove(&(provider_id.clone(), uuid.clone(), msg_id.to_string())) {
        let _ = tx.send(());
      }
    }
    if provider_id.is_external() {
      let remote_cancel = {
        let locked = self.inner.lock().await;
        locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .and_then(|e| Self::resolve_remote_target_for_external(&locked, e))
          .map(|target_device_id| (target_device_id, locked.store.settings.webdav.clone()))
      };
      if let Some((target_device_id, webdav)) = remote_cancel {
        crate::extensions::verify_remote_control_sync_access(app, &webdav.url).await?;
        Self::spawn_self_hosted_event_push(
          app,
          &webdav,
          &self.self_hosted_rt,
          "remote_task_cancel",
          format!("{}:{}:{}", target_device_id, provider_id.as_str(), msg_id),
          crate::self_hosted_sync::SyncEventPayload::RemoteTaskCancel {
            target_device_id,
            provider_id,
            account_uuid: uuid,
            msg_id: msg_id.to_string(),
          },
        );
      }
    }
    Ok(self.finalize_cancelled_direct_reply(app, &key, msg_id).await)
  }

  pub async fn retry_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    msg_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    if !Self::supports_native_direct_chat(&provider_id) {
      return Err("该服务暂不支持原生协议单聊".to_string());
    }
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    if provider_id.is_external() {
      let pre_remote_sync = {
        let locked = self.inner.lock().await;
        locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .and_then(|ext| Self::resolve_remote_target_for_external(&locked, ext))
          .map(|_| locked.store.settings.webdav.url.clone())
      };
      if let Some(sync_url) = pre_remote_sync {
        crate::extensions::verify_remote_control_sync_access(app, &sync_url).await?;
      }
    }
    let (remote_target_device_id, proxy_url, timezone, external_agent, brain_targets, content, retry_atts, bound_thread_url, last_remote_event_id, context_prompt, muse_fresh_prompt, retry_user_id, snap) = {
      let mut locked = self.inner.lock().await;
      let (proxy_url, timezone, external_agent, brain_targets, remote_target_dev) = if provider_id.is_external() {
        let (_alias, ext_opt, target_dev, brain_targets) =
          Self::prepare_direct_external_or_brain_send(&locked, &key)?;
        if let Some(ref target_id) = target_dev {
          let w = &locked.store.settings.webdav;
          if w.provider != CloudSyncProvider::SelfHosted
            || !w.auto_sync_enabled
            || w.auth_token.trim().is_empty()
            || !locked.self_hosted_sync_status.connected
          {
            return Err("请先登录并连接自建实时同步，再向远程电脑发送指令".to_string());
          }
          if !crate::extensions::is_remote_control_sync_allowed(&w.url) {
            return Err("自建同步服务不支持远程指令控制电脑，请使用官方 Pro 同步服务".to_string());
          }
          let now_check = now_ms();
          let Some(host) = locked.remote_hosts.get(target_id) else {
            return Err("目标电脑当前离线，请确认电脑端智能组织引擎已启动并连接同步".to_string());
          };
          if now_check.saturating_sub(host.last_seen_ms) > 120_000 {
            return Err("目标电脑心跳已超时，请确认电脑端智能组织引擎保持运行".to_string());
          }
          if !host.remote_control_enabled {
            return Err("目标电脑尚未在设置中开启「允许远程控制」".to_string());
          }
        }
        (None, None, ext_opt, brain_targets, target_dev)
      } else {
        let spec = resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
          .clone();
        if !Self::direct_send_auth_allowed(&acc) {
          return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
        }
        let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
        let timezone = acc.timezone.clone().or_else(|| {
          acc.proxy_pool_id.as_deref().and_then(|pid| {
            locked
              .store
              .proxy_pools
              .iter()
              .find(|p| p.id == pid)
              .and_then(|p| p.timezone.clone())
          })
        });
        (proxy_url, timezone, None, Vec::new(), None)
      };
      let cue_role_prof = if key.provider_id.is_cue() {
        locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .and_then(|acc| {
            acc
              .active_cue_agent_uid
              .as_deref()
              .and_then(|aid| acc.cue_agents.iter().find(|p| p.agent_uid == aid))
              .or_else(|| acc.cue_agents.first())
              .cloned()
          })
      } else {
        None
      };
      let pos = locked
        .store
        .cue_direct_chats
        .iter()
        .position(|c| {
          c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
            && c.account_uuid == uuid
        })
        .ok_or_else(|| "未找到对应的单聊会话记录".to_string())?;
      let msg_idx = locked.store.cue_direct_chats[pos]
        .messages
        .iter()
        .position(|m| m.id == msg_id && m.role == "assistant")
        .ok_or_else(|| "未找到可重试的回复消息".to_string())?;
      if !matches!(
        locked.store.cue_direct_chats[pos].messages[msg_idx].status,
        GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
      ) {
        return Err("仅支持对失败或待授权的消息点击重试".to_string());
      }
      let user_msg = locked.store.cue_direct_chats[pos].messages[..msg_idx]
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .ok_or_else(|| "找不到该回复对应的用户消息".to_string())?;
      let retry_user_id = user_msg.id.clone();
      let retry_user_media = user_msg.media.clone();
      let retry_atts: Vec<crate::protocol_client::DirectUploadAttachment> =
        Self::load_cached_attachments_from_media(&locked.app_data_dir, &retry_user_media)
          .into_iter()
          .map(|(att, _)| att)
          .collect();
      let prompt = user_msg.content.trim().chars().take(60000).collect::<String>();
      if prompt.is_empty() && retry_atts.is_empty() {
        return Err("纯附件消息缓存已失效，请重新选择附件发送".to_string());
      }
      #[cfg(desktop)]
      let retry_cached_attach_note = if !retry_user_media.is_empty() {
        Self::format_cached_attachment_paths(
          &locked.app_data_dir,
          &retry_user_media,
          locked.store.settings.computer_use.enabled,
        )
      } else {
        None
      };
      let mut muse_history_ctx: Option<String> = None;
      let mut muse_fresh_base: Option<String> = None;
      let mut ctx_prompt = if key.provider_id.is_muse() || key.provider_id.is_external() {
        let base_p = if prompt.is_empty() && !retry_atts.is_empty() {
          "请查看并处理我上传的附件。"
        } else {
          prompt.as_str()
        };
        let built = Self::build_muse_direct_prompt(&locked.store.cue_direct_chats[pos].messages[..msg_idx], base_p)
          .or_else(|| {
            if prompt.is_empty() && !retry_atts.is_empty() {
              Some(base_p.to_string())
            } else {
              None
            }
          });
        if key.provider_id.is_muse() {
          muse_history_ctx = built.clone();
          muse_fresh_base = Some(base_p.to_string());
        }
        built
      } else if key.provider_id.is_cue() {
        cue_role_prof
          .as_ref()
          .and_then(|prof| Self::format_cue_role_prompt(prof, &prompt))
      } else {
        None
      };
      // Same slimming gate as send_direct_message. A retry of a failed
      // first turn has no delivery record, so sections are re-sent.
      let section_topic_id = locked.store.cue_direct_chats[pos]
        .active_topic_id
        .clone()
        .unwrap_or_default();
      let section_thread_url = locked.store.cue_direct_chats[pos]
        .thread_url
        .clone()
        .unwrap_or_default();
      let section_trackable = !key.provider_id.is_external()
        && !key.provider_id.is_muse()
        && remote_target_dev.is_none();
      let section_force_all = !section_trackable
        || !locked.store.cue_direct_chats[pos].messages[..msg_idx]
          .iter()
          .any(|m| m.status == GroupReplyStatus::Done);
      let delivered_sections = if section_force_all {
        None
      } else {
        self.direct_section_delivered(&key, &section_topic_id, &section_thread_url)
      };
      let mut pending_note_hash = None;
      let mut pending_desktop_hash = None;
      if locked.store.settings.ai_note_access_enabled {
        let note_prefix_full = note_agent::build_note_index_prompt(&locked.store.notes);
        let (note_prefix, hash) = Self::gate_prompt_section(
          Some(note_prefix_full),
          delivered_sections.and_then(|sections| sections.note_hash),
          section_force_all || Self::mentions_note_request(&prompt),
        );
        pending_note_hash = hash;
        if let Some(note_prefix) = note_prefix {
          let base_user = ctx_prompt.take().unwrap_or_else(|| {
            if prompt.is_empty() && !retry_atts.is_empty() {
              "请查看并处理我上传的附件。".to_string()
            } else {
              prompt.clone()
            }
          });
          ctx_prompt = Some(format!("{note_prefix}\n\n{base_user}"));
        }
      }
      if !key.provider_id.is_external() {
        if let Some(cu_prefix_full) = Self::build_context_desktop_prompt(&locked) {
          let chat_key = format!("direct:{}:{}", key.provider_id.as_str(), uuid);
          crate::desktop_tools::reset_chat_desktop_session(&chat_key);
          let (cu_prefix, hash) = Self::gate_prompt_section(
            Some(cu_prefix_full),
            delivered_sections.and_then(|sections| sections.desktop_hash),
            section_force_all || Self::mentions_desktop_request(&prompt),
          );
          pending_desktop_hash = hash;
          if let Some(cu_prefix) = cu_prefix {
            let base_user = ctx_prompt.take().unwrap_or_else(|| {
              if prompt.is_empty() && !retry_atts.is_empty() {
                "请查看并处理我上传的附件。".to_string()
              } else {
                prompt.clone()
              }
            });
            ctx_prompt = Some(format!("{cu_prefix}\n\n{base_user}"));
          }
        }
      }
      #[cfg(desktop)]
      if let Some(ref attach_note) = retry_cached_attach_note {
        let base_user = ctx_prompt.take().unwrap_or_else(|| {
          if prompt.is_empty() && !retry_atts.is_empty() {
            "请查看并处理我上传的附件。".to_string()
          } else {
            prompt.clone()
          }
        });
        ctx_prompt = Some(format!("{base_user}\n\n{attach_note}"));
      }
      if remote_target_dev.is_some() {
        if retry_atts.iter().any(|a| a.data_base64.trim().is_empty()) {
          return Err("远程控电脑任务暂不支持纯本地路径附件，请重新选择 50MB 以内的文件发送".to_string());
        }
        let total_b64: usize = retry_atts.iter().map(|a| a.data_base64.len()).sum();
        if total_b64 > 1_200_000 {
          return Err("远程控电脑单次附件请控制在 900KB 以内".to_string());
        }
      }
      let muse_fresh_prompt = muse_fresh_base
        .as_deref()
        .and_then(|base| Self::muse_fresh_prompt_from(&ctx_prompt, &muse_history_ctx, base));
      let bound_thread = locked.store.cue_direct_chats[pos].thread_url.clone();
      let last_remote_event_id = locked.store.cue_direct_chats[pos].last_remote_event_id.clone();
      let target_msg = &mut locked.store.cue_direct_chats[pos].messages[msg_idx];
      target_msg.status = GroupReplyStatus::Sending;
      target_msg.content.clear();
      target_msg.error = None;
      target_msg.stage_label = Some("思考中…".to_string());
      target_msg.media.clear();
      target_msg.pending_approval = None;
      locked.persist()?;
      if section_trackable {
        self.register_direct_section_pending(
          &key,
          msg_id,
          &section_topic_id,
          &section_thread_url,
          pending_note_hash,
          pending_desktop_hash,
        );
      }
      if let Some(ref target_dev_id) = remote_target_dev {
        let local_dev_id = locked.store.settings.webdav.sync_device_id.clone();
        Self::spawn_self_hosted_event_push(
          app,
          &locked.store.settings.webdav,
          &self.self_hosted_rt,
          "remote_task_dispatch",
          format!("{}:{}:{}", target_dev_id, key.provider_id.as_str(), msg_id),
          crate::self_hosted_sync::SyncEventPayload::RemoteTaskDispatch {
            target_device_id: target_dev_id.clone(),
            source_device_id: local_dev_id,
            provider_id: key.provider_id.clone(),
            account_uuid: uuid.clone(),
            user_msg_id: retry_user_id.clone(),
            assistant_msg_id: msg_id.to_string(),
            content: prompt.clone(),
            attachments: retry_atts
              .iter()
              .map(|a| crate::protocol_client::DirectUploadAttachment {
                local_path: None,
                ..a.clone()
              })
              .collect(),
            created_at_ms: now_ms(),
          },
        );
      }
      let snap = Self::snapshot_from_locked(&locked);
      (remote_target_dev, proxy_url, timezone, external_agent, brain_targets, prompt, retry_atts, bound_thread, last_remote_event_id, ctx_prompt, muse_fresh_prompt, retry_user_id, snap)
    };
    if key.provider_id.is_cue() {
      self.cancel_group_cue_watcher_for_account(&key.uuid);
    } else if key.provider_id.is_dot() {
      self.cancel_dot_watchers_for_account(&key.uuid);
    }
    self.emit_snapshot(app, &snap);
    if remote_target_device_id.is_none() {
      self.dispatch_direct_turn_with_brain_targets(
        app,
        key,
        proxy_url,
        timezone,
        external_agent,
        brain_targets,
        content,
        retry_atts,
        bound_thread_url,
        last_remote_event_id,
        context_prompt,
        muse_fresh_prompt,
        Some(retry_user_id),
        msg_id.to_string(),
        true,
      );
    }
    Ok(snap)
  }

  pub async fn resolve_direct_approval(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    msg_id: &str,
    decision: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let clean_decision = decision.trim().to_string();
    if clean_decision.is_empty() {
      return Err("审批决策参数不能为空".to_string());
    }
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    let precheck_remote = if provider_id.is_external() {
      let locked = self.inner.lock().await;
      locked
        .store
        .external_agents
        .iter()
        .find(|e| e.account_key() == key)
        .and_then(|e| Self::resolve_remote_target_for_external(&locked, e))
        .map(|_| locked.store.settings.webdav.url.clone())
    } else {
      None
    };
    if let Some(sync_url) = precheck_remote {
      crate::extensions::verify_remote_control_sync_access(app, &sync_url).await?;
    }

    let (is_desktop_approval, desktop_approval_id, desktop_snap_opt, remote_target_opt) = {
      let mut locked = self.inner.lock().await;
      let remote_target = if provider_id.is_external() {
        locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .and_then(|e| Self::resolve_remote_target_for_external(&locked, e))
      } else {
        None
      };
      let mut out_res = (false, None, None, None);
      if let Some(pos) = locked.store.cue_direct_chats.iter().position(|c| {
        c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
          && c.account_uuid == uuid
      }) {
        let found_in_active = locked.store.cue_direct_chats[pos]
          .messages
          .iter()
          .position(|m| m.id == msg_id && m.role == "assistant")
          .map(|i| (None, i));
        let found_loc = found_in_active.or_else(|| {
          for (ti, t) in locked.store.cue_direct_chats[pos].archived_topics.iter().enumerate() {
            if let Some(mi) = t.messages.iter().position(|m| m.id == msg_id && m.role == "assistant") {
              return Some((Some(ti), mi));
            }
          }
          None
        });
        if let Some((topic_opt, mi)) = found_loc {
          let is_desktop = {
            let chat = &locked.store.cue_direct_chats[pos];
            let m = match topic_opt {
              Some(ti) => &chat.archived_topics[ti].messages[mi],
              None => &chat.messages[mi],
            };
            m.pending_approval.as_ref().is_some_and(|ap| ap.provider == "desktop")
          };
          if is_desktop {
            let (ap_id, prev_ap, prev_status, prev_error, prev_stage, resolved_locally) = {
              let chat = &mut locked.store.cue_direct_chats[pos];
              let msg_mut = match topic_opt {
                Some(ti) => &mut chat.archived_topics[ti].messages[mi],
                None => &mut chat.messages[mi],
              };
              let ap_id = msg_mut
                .pending_approval
                .as_ref()
                .map(|ap| ap.approval_id.clone())
                .unwrap_or_default();
              let resolved_locally = if remote_target.is_some() {
                true
              } else {
                crate::desktop_tools::resolve_pending_desktop_approval(&ap_id, &clean_decision)
              };
              let prev_ap = msg_mut.pending_approval.take();
              let prev_status = msg_mut.status;
              let prev_error = msg_mut.error.clone();
              let prev_stage = msg_mut.stage_label.clone();
              if resolved_locally {
                msg_mut.status = GroupReplyStatus::Streaming;
                msg_mut.error = None;
                msg_mut.stage_label = Some(if is_negative_approval_decision(&clean_decision) {
                  "已拒绝，继续处理…".to_string()
                } else {
                  "已授权，继续执行…".to_string()
                });
              } else {
                msg_mut.status = GroupReplyStatus::Error;
                msg_mut.error = Some("该桌面审批会话已失效，请重新发起请求".to_string());
              }
              (ap_id, prev_ap, prev_status, prev_error, prev_stage, resolved_locally)
            };
            if let Err(err) = locked.persist() {
              let chat = &mut locked.store.cue_direct_chats[pos];
              let msg_mut = match topic_opt {
                Some(ti) => &mut chat.archived_topics[ti].messages[mi],
                None => &mut chat.messages[mi],
              };
              msg_mut.pending_approval = prev_ap;
              msg_mut.status = prev_status;
              msg_mut.error = prev_error;
              msg_mut.stage_label = prev_stage;
              return Err(err);
            }
            if resolved_locally {
              if let Some(ref target_device_id) = remote_target {
                Self::spawn_self_hosted_event_push(
                  app,
                  &locked.store.settings.webdav,
                  &self.self_hosted_rt,
                  "remote_approval_decision",
                  format!("{}:{}:{}", target_device_id, ap_id, clean_decision),
                  crate::self_hosted_sync::SyncEventPayload::RemoteApprovalDecision {
                    target_device_id: target_device_id.clone(),
                    provider_id: key.provider_id.clone(),
                    account_uuid: uuid.clone(),
                    msg_id: msg_id.to_string(),
                    approval_id: ap_id.clone(),
                    decision: clean_decision.clone(),
                  },
                );
              }
            }
            let snap = Self::snapshot_from_locked(&locked);
            out_res = (true, Some(ap_id), Some(snap), remote_target);
          }
        }
      }
      out_res
    };
    if is_desktop_approval {
      if let Some(snap) = desktop_snap_opt {
        self.emit_snapshot(app, &snap);
      }
      let _ = (desktop_approval_id, remote_target_opt);
      return Ok(self.get_snapshot().await);
    }

    let (proxy_url, timezone, orig_content, bound_thread_url, approval, base_text, snap) = {
      let mut locked = self.inner.lock().await;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
        .clone();
      if !Self::direct_send_auth_allowed(&acc) {
        return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
      }
      let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
      let timezone = acc.timezone.clone();
      let pos = locked
        .store
        .cue_direct_chats
        .iter()
        .position(|c| {
          c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
            && c.account_uuid == uuid
        })
        .ok_or_else(|| "未找到对应的单聊会话记录".to_string())?;
      let bound_thread = locked.store.cue_direct_chats[pos].thread_url.clone();
      let msg_idx = locked.store.cue_direct_chats[pos]
        .messages
        .iter()
        .position(|m| m.id == msg_id && m.role == "assistant")
        .ok_or_else(|| "未找到对应的授权消息".to_string())?;
      let orig_content = locked.store.cue_direct_chats[pos]
        .messages[..msg_idx]
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.content.clone())
        .unwrap_or_default();
      let approval = locked.store.cue_direct_chats[pos].messages[msg_idx]
        .pending_approval
        .take()
        .ok_or_else(|| "当前消息没有待处理的授权请求".to_string())?;
      let base_text = locked.store.cue_direct_chats[pos].messages[msg_idx]
        .content
        .clone();
      let msg_mut = &mut locked.store.cue_direct_chats[pos].messages[msg_idx];
      msg_mut.status = GroupReplyStatus::Streaming;
      msg_mut.error = None;
      msg_mut.stage_label = Some(if clean_decision.to_ascii_lowercase().contains("deny") {
        "已拒绝，等待回复…".to_string()
      } else {
        "已授权，继续执行…".to_string()
      });
      locked.persist()?;
      let snap = Self::snapshot_from_locked(&locked);
      (proxy_url, timezone, orig_content, bound_thread, approval, base_text, snap)
    };
    self.emit_snapshot(app, &snap);

    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
    {
      if let Ok(mut map) = self.direct_inflight_cancels.lock() {
        map.insert((key.provider_id.clone(), key.uuid.clone(), msg_id.to_string()), cancel_tx);
      }
    }

    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    let mid = msg_id.to_string();
    tauri::async_runtime::spawn(async move {
      let cancel_key = (key.provider_id.clone(), key.uuid.clone(), mid.clone());
      let cookie_header = mgr
        .read_protocol_cookie_header_for_key(&app_handle, &key)
        .await
        .unwrap_or_default();
      if cookie_header.trim().is_empty() {
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        mgr
          .update_direct_reply(
            &app_handle,
            &key.provider_id,
            &key.uuid,
            &mid,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some("未读取到登录 Cookie，请切回网页端刷新或重新登录".to_string())),
            None,
            None,
            Some(None),
            true,
          )
          .await;
        return;
      }

      let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let mgr_prog = Arc::clone(&mgr);
      let app_prog = app_handle.clone();
      let pid_prog = key.provider_id.clone();
      let uuid_prog = key.uuid.clone();
      let mid_prog = mid.clone();
      let base_prog = base_text.clone();
      let fwd_handle = tauri::async_runtime::spawn(async move {
        let mut last_emit = std::time::Instant::now()
          .checked_sub(std::time::Duration::from_secs(1))
          .unwrap_or_else(std::time::Instant::now);
        let mut latest_text: Option<String> = None;
        while let Some(partial) = prog_rx.recv().await {
          let merged = merge_protocol_reply_text(&base_prog, &partial);
          latest_text = Some(merged);
          if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
            if let Some(txt) = latest_text.take() {
              last_emit = std::time::Instant::now();
              mgr_prog
                .update_direct_reply(
                  &app_prog,
                  &pid_prog,
                  &uuid_prog,
                  &mid_prog,
                  GroupReplyStatus::Streaming,
                  Some(txt),
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
            }
          }
        }
        if let Some(txt) = latest_text {
          mgr_prog
            .update_direct_reply(
              &app_prog,
              &pid_prog,
              &uuid_prog,
              &mid_prog,
              GroupReplyStatus::Streaming,
              Some(txt),
              None,
              None,
              None,
              None,
              false,
            )
            .await;
        }
      });

      let outcome_opt = tokio::select! {
        _ = &mut cancel_rx => None,
        res = async {
          let _muse_turn = match mgr.try_lock_muse_turn(&key).await {
            MuseTurnAcquire::Ready(guard) => guard,
            MuseTurnAcquire::Queued(lock) => {
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &mid,
                  GroupReplyStatus::Queued,
                  None,
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
              let guard = lock.lock_owned().await;
              mgr
                .update_direct_reply(
                  &app_handle,
                  &key.provider_id,
                  &key.uuid,
                  &mid,
                  GroupReplyStatus::Sending,
                  None,
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
              Some(guard)
            }
          };
          let initial_outcome = if key.provider_id.is_hark() {
            let cid = approval
              .conversation_id
              .as_deref()
              .filter(|s| !s.trim().is_empty())
              .map(ToString::to_string)
              .or_else(|| bound_thread_url.as_deref().and_then(crate::protocol_hark::parse_hark_cid_from_thread_url))
              .unwrap_or_default();
            let did = approval.dispatch_id.as_deref().unwrap_or("");
            crate::protocol_hark::resolve_approval_and_resume(
              proxy_url.as_ref(),
              &cookie_header,
              &cid,
              did,
              &approval.approval_id,
              &clean_decision,
              Some(prog_tx.clone()),
            )
            .await
          } else if key.provider_id.is_muse() {
            crate::protocol_muse::resolve_approval_and_resume_in_session(
              proxy_url.as_ref(),
              &cookie_header,
              approval.conversation_id.as_deref(),
              &approval.approval_id,
              &clean_decision,
              approval.message_revision,
              approval.allow_always_scope.as_deref(),
              None,
              Some(prog_tx.clone()),
            )
            .await
          } else {
            crate::protocol_client::ProtocolOutcome::FallbackWebView("该服务暂不支持原地授权确认".to_string())
          };
          auto_resolve_protocol_approvals(
            &key.provider_id,
            proxy_url.as_ref(),
            &cookie_header,
            bound_thread_url.as_deref(),
            &mgr.auto_approve,
            !is_negative_approval_decision(&clean_decision),
            initial_outcome,
            Some(prog_tx),
          )
          .await
        } => Some(res),
      };

      if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
        map.remove(&cancel_key);
      }
      if outcome_opt.is_none() {
        fwd_handle.abort();
        let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &mid).await;
        return;
      }
      let _ = fwd_handle.await;

      match outcome_opt.unwrap() {
        crate::protocol_client::ProtocolOutcome::Ok(reply) => {
          let final_text = merge_protocol_reply_text(&base_text, &reply.text);
          let media = if reply.media.is_empty() {
            None
          } else {
            Some(reply.media)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::Done,
              Some(final_text.clone()),
              Some(None),
              media,
              reply.thread_url,
              Some(None),
              true,
            )
            .await;
          let has_desktop_actions =
            !crate::desktop_tools::parse_desktop_action_blocks(&final_text).is_empty();
          mgr
            .handle_direct_reply_note_actions(
              &app_handle,
              &key,
              &proxy_url,
              &timezone,
              &None,
              &orig_content,
              &mid,
              &final_text,
              !has_desktop_actions,
            )
            .await;
          mgr
            .handle_direct_reply_desktop_actions(
              &app_handle,
              &key,
              &proxy_url,
              &timezone,
              &orig_content,
              &mid,
              &final_text,
            )
            .await;
          let mgr_q = Arc::clone(&mgr);
          let app_q = app_handle.clone();
          let key_q = key.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_q.refresh_lightweight_account_status(&app_q, key_q, false).await;
          });
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          mgr.invalidate_windows_protocol_cookie_cache(&base_account_key(&key));
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::NeedsAuth,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval: next_ap,
        } => {
          let merged = merge_protocol_reply_text(&base_text, &partial_text);
          let partial_opt = if merged.trim().is_empty() {
            None
          } else {
            Some(merged)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::WaitingApproval,
              partial_opt,
              Some(None),
              None,
              thread_url,
              Some(Some(next_ap)),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => {
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::Error,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
      }
    });

    Ok(snap)
  }

  pub async fn resolve_group_approval(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    msg_id: String,
    decision: String,
    input_text: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_decision = decision.trim().to_string();
    if clean_decision.is_empty() {
      return Err("审批决策参数不能为空".to_string());
    }

    let (
      approval,
      member_key,
      base_text,
      bound_thread_url,
      proxy_url,
      app_data_dir,
      msg_hop_depth,
      last_user_msg_id,
      last_user_content,
      snap,
    ) = {
      let mut locked = self.inner.lock().await;
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let msg_idx = locked.store.group_chats[g_idx]
        .messages
        .iter()
        .position(|m| m.id == msg_id && m.role == "assistant")
        .ok_or_else(|| "未找到对应的群聊消息".to_string())?;
      let msg_hop_depth = locked.store.group_chats[g_idx].messages[msg_idx].hop_depth;
      let group = &locked.store.group_chats[g_idx];
      let (last_user_msg_id, last_user_content) = group.messages[msg_idx].task.as_ref()
        .map(|task| (task.user_msg_id.clone(), task.prompt.clone()))
        .or_else(|| group.messages[..msg_idx].iter().rev().find(|m| m.role == "user")
          .map(|m| (m.id.clone(), m.content.clone())))
        .unwrap_or_default();
      let pending_ref = locked.store.group_chats[g_idx].messages[msg_idx]
        .pending_approval
        .as_ref()
        .ok_or_else(|| "当前消息没有待处理的交互或授权请求".to_string())?;
      let member_key = locked.store.group_chats[g_idx].messages[msg_idx]
        .sender
        .clone()
        .ok_or_else(|| "找不到该消息对应的成员".to_string())?;
      let is_webview_bridge =
        pending_ref.provider == "webview_input" || pending_ref.provider == "webview_click";
      let is_desktop_control = pending_ref.provider == "desktop";
      let proxy_url = if is_webview_bridge || is_desktop_control {
        None
      } else {
        let acc = Self::find_group_member_account_locked(&locked, &member_key)
          .ok_or_else(|| "未找到该成员对应的账号记录".to_string())?
          .clone();
        if acc.auth_state != AuthState::Authenticated {
          return Err("请先完成该账号的登录授权".to_string());
        }
        Self::resolve_account_effective_proxy(&locked.store, &acc)?
      };
      if locked.store.group_chats[g_idx].messages[msg_idx]
        .pending_approval
        .as_ref()
        .is_some_and(|ap| ap.provider == "desktop")
      {
        let (prev_ap, prev_status, prev_error) = {
          let ap_id = locked.store.group_chats[g_idx].messages[msg_idx]
            .pending_approval
            .as_ref()
            .map(|ap| ap.approval_id.clone())
            .unwrap_or_default();
          let resolved_desktop = crate::desktop_tools::resolve_pending_desktop_approval(&ap_id, &clean_decision);
          let msg_mut = &mut locked.store.group_chats[g_idx].messages[msg_idx];
          let prev_ap = msg_mut.pending_approval.take();
          let prev_status = msg_mut.status;
          let prev_error = msg_mut.error.clone();
          if resolved_desktop {
            msg_mut.status = GroupReplyStatus::Streaming;
            msg_mut.error = None;
          } else {
            msg_mut.status = GroupReplyStatus::Error;
            msg_mut.error = Some("该桌面审批会话已失效，请重新发起请求".to_string());
          }
          (prev_ap, prev_status, prev_error)
        };
        if let Err(err) = locked.persist() {
          let msg_mut = &mut locked.store.group_chats[g_idx].messages[msg_idx];
          msg_mut.pending_approval = prev_ap;
          msg_mut.status = prev_status;
          msg_mut.error = prev_error;
          return Err(err);
        }
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }

      let prev_ap = locked.store.group_chats[g_idx].messages[msg_idx].pending_approval.take();
      let approval = prev_ap
        .clone()
        .ok_or_else(|| "当前消息没有待处理的交互或授权请求".to_string())?;
      let base_text = locked.store.group_chats[g_idx].messages[msg_idx]
        .content
        .clone();
      let bound_thread = locked.store.group_chats[g_idx]
        .thread_bindings
        .iter()
        .find(|tb| tb.member == member_key)
        .map(|tb| tb.thread_url.clone());

      let (prev_status, prev_error) = {
        let msg_mut = &mut locked.store.group_chats[g_idx].messages[msg_idx];
        let prev_status = msg_mut.status;
        let prev_error = msg_mut.error.clone();
        msg_mut.status = GroupReplyStatus::Streaming;
        msg_mut.error = None;
        (prev_status, prev_error)
      };
      if let Err(err) = locked.persist() {
        let msg_mut = &mut locked.store.group_chats[g_idx].messages[msg_idx];
        msg_mut.pending_approval = prev_ap;
        msg_mut.status = prev_status;
        msg_mut.error = prev_error;
        return Err(err);
      }
      let snap = Self::snapshot_from_locked(&locked);
      (
        approval,
        member_key,
        base_text,
        bound_thread,
        proxy_url,
        locked.app_data_dir.clone(),
        msg_hop_depth,
        last_user_msg_id,
        last_user_content,
        snap,
      )
    };
    self.emit_snapshot(app, &snap);

    if approval.provider == "webview_input" || approval.provider == "webview_click" {
      let sender_opt = self
        .group_webview_interactions
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&msg_id));
      let Some(tx) = sender_opt else {
        let err_msg = "交互会话已失效，请点击重试或切回网页端处理".to_string();
        self
          .update_group_message_state(
            app,
            &group_id,
            &msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(err_msg.clone())),
            true,
          )
          .await;
        return Err(err_msg);
      };
      let _ = tx.send((clean_decision, input_text));
      return Ok(self.get_snapshot().await);
    }

    if approval.provider == "desktop" {
      crate::desktop_tools::resolve_pending_desktop_approval(
        &approval.approval_id,
        &clean_decision,
      );
      return Ok(self.get_snapshot().await);
    }

    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    let gid = group_id.clone();
    let mid = msg_id.clone();
    tauri::async_runtime::spawn(async move {
      let base_key = base_account_key(&member_key);
      let cookie_header = mgr
        .read_protocol_cookie_header_for_key(&app_handle, &base_key)
        .await
        .unwrap_or_default();
      if cookie_header.trim().is_empty() {
        mgr
          .update_group_message_state(
            &app_handle,
            &gid,
            &mid,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some("未读取到登录 Cookie，请切回网页端刷新或重新登录".to_string())),
            true,
          )
          .await;
        return;
      }

      let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let mgr_prog = Arc::clone(&mgr);
      let app_prog = app_handle.clone();
      let gid_prog = gid.clone();
      let mid_prog = mid.clone();
      let base_prog = base_text.clone();
      let fwd_handle = tauri::async_runtime::spawn(async move {
        let mut last_emit = std::time::Instant::now()
          .checked_sub(std::time::Duration::from_secs(1))
          .unwrap_or_else(std::time::Instant::now);
        let mut latest_text: Option<String> = None;
        while let Some(partial) = prog_rx.recv().await {
          latest_text = Some(merge_protocol_reply_text(&base_prog, &partial));
          if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
            if let Some(txt) = latest_text.take() {
              last_emit = std::time::Instant::now();
              let _ = mgr_prog
                .update_group_message_state(
                  &app_prog,
                  &gid_prog,
                  &mid_prog,
                  GroupReplyStatus::Streaming,
                  Some(txt),
                  None,
                  false,
                )
                .await;
            }
          }
        }
        if let Some(txt) = latest_text {
          let _ = mgr_prog
            .update_group_message_state(
              &app_prog,
              &gid_prog,
              &mid_prog,
              GroupReplyStatus::Streaming,
              Some(txt),
              None,
              false,
            )
            .await;
        }
      });

      let member_lock = {
        let mut locked = mgr.inner.lock().await;
        Arc::clone(
          locked
            .group_member_locks
            .entry(base_account_key(&member_key))
            .or_default(),
        )
      };
      let _member_guard = match Arc::clone(&member_lock).try_lock_owned() {
        Ok(guard) => guard,
        Err(_) => {
          // Member is mid-turn elsewhere: show 排队中 while waiting.
          mgr
            .update_group_message_state(
              &app_handle,
              &gid,
              &mid,
              GroupReplyStatus::Queued,
              None,
              None,
              false,
            )
            .await;
          let guard = member_lock.lock_owned().await;
          mgr
            .update_group_message_state(
              &app_handle,
              &gid,
              &mid,
              GroupReplyStatus::Streaming,
              None,
              None,
              false,
            )
            .await;
          guard
        }
      };
      let initial_outcome = if member_key.provider_id.is_hark() {
        let cid = approval
          .conversation_id
          .as_deref()
          .filter(|s| !s.trim().is_empty())
          .map(ToString::to_string)
          .or_else(|| bound_thread_url.as_deref().and_then(crate::protocol_hark::parse_hark_cid_from_thread_url))
          .unwrap_or_default();
        let did = approval.dispatch_id.as_deref().unwrap_or("");
        crate::protocol_hark::resolve_approval_and_resume(
          proxy_url.as_ref(),
          &cookie_header,
          &cid,
          did,
          &approval.approval_id,
          &clean_decision,
          Some(prog_tx.clone()),
        )
        .await
      } else if member_key.provider_id.is_muse() {
        crate::protocol_muse::resolve_approval_and_resume_in_session(
          proxy_url.as_ref(),
          &cookie_header,
          approval.conversation_id.as_deref(),
          &approval.approval_id,
          &clean_decision,
          approval.message_revision,
          approval.allow_always_scope.as_deref(),
          None,
          Some(prog_tx.clone()),
        )
        .await
      } else {
        crate::protocol_client::ProtocolOutcome::FallbackWebView("该服务暂不支持原地授权确认".to_string())
      };

      let outcome = auto_resolve_protocol_approvals(
        &member_key.provider_id,
        proxy_url.as_ref(),
        &cookie_header,
        bound_thread_url.as_deref(),
        &mgr.auto_approve,
        !is_negative_approval_decision(&clean_decision),
        initial_outcome,
        Some(prog_tx),
      )
      .await;
      drop(_member_guard);
      let _ = fwd_handle.await;

      match outcome {
        crate::protocol_client::ProtocolOutcome::Ok(reply) => {
          if let Some(new_thread) = reply.thread_url {
            mgr
              .save_group_thread_url_binding(&app_handle, &gid, &member_key, new_thread)
              .await;
          }
          if !reply.media.is_empty() {
            let cached = Self::cache_group_media_attachments(
              &app_data_dir,
              &member_key.provider_id,
              proxy_url.as_ref(),
              &cookie_header,
              reply.media,
            )
            .await;
            mgr
              .update_group_message_media(&app_handle, &gid, &mid, cached)
              .await;
          }
          let final_text = merge_protocol_reply_text(&base_text, &reply.text);
          let updated_done = mgr
            .update_group_message_state(
              &app_handle,
              &gid,
              &mid,
              GroupReplyStatus::Done,
              Some(final_text.clone()),
              Some(None),
              true,
            )
            .await;
          if !updated_done {
            return;
          }
          let mut workflow_resume_mid = mid.clone();
          if !member_key.provider_id.is_external() {
            if let Some((followup_prompt, followup_atts, aborted)) = mgr
              .process_desktop_actions_for_group(&app_handle, &gid, &member_key, &mid, &final_text)
              .await
            {
              if aborted {
                let combined = format!("{final_text}\n\n---\n{followup_prompt}");
                let _ = mgr
                  .update_group_message_state(
                    &app_handle,
                    &gid,
                    &mid,
                    GroupReplyStatus::Done,
                    Some(combined),
                    Some(None),
                    true,
                  )
                  .await;
              } else if let Some(followup_msg_id) = mgr
                .append_group_desktop_followup_message(
                  &app_handle,
                  &gid,
                  &mid,
                  &member_key,
                  msg_hop_depth,
                  "已执行桌面操作，等待继续…",
                )
                .await
              {
                crate::desktop_tools::push_group_followup_attachments(
                  followup_msg_id.clone(),
                  followup_atts,
                );
                let _ = Box::pin(mgr.run_group_member_turn_inner(
                  &app_handle,
                  &gid,
                  &member_key,
                  &followup_msg_id,
                  &last_user_msg_id,
                  &last_user_content,
                  Some(followup_prompt.as_str()),
                  None,
                  None,
                  msg_hop_depth,
                  false,
                ))
                .await;
                workflow_resume_mid = followup_msg_id;
              }
            }
          }
          mgr.resume_group_workflow_after_recovery(&app_handle, &gid, &workflow_resume_mid).await;
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          mgr.invalidate_windows_protocol_cookie_cache(&base_account_key(&member_key));
          mgr
            .update_group_message_state(
              &app_handle,
              &gid,
              &mid,
              GroupReplyStatus::NeedsAuth,
              None,
              Some(Some(msg)),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval: next_ap,
        } => {
          if let Some(new_thread) = thread_url {
            mgr
              .save_group_thread_url_binding(&app_handle, &gid, &member_key, new_thread)
              .await;
          }
          let merged = merge_protocol_reply_text(&base_text, &partial_text);
          let partial_opt = if merged.trim().is_empty() {
            None
          } else {
            Some(merged)
          };
          mgr
            .update_group_message_approval_state(
              &app_handle,
              &gid,
              &mid,
              GroupReplyStatus::WaitingApproval,
              partial_opt,
              Some(None),
              Some(Some(next_ap)),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => {
          mgr
            .update_group_message_state(
              &app_handle,
              &gid,
              &mid,
              GroupReplyStatus::Error,
              None,
              Some(Some(msg)),
              true,
            )
            .await;
        }
      }
    });

    Ok(snap)
  }

  pub async fn clear_cue_direct_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    self.clear_direct_chat(app, "cue", raw_uuid).await
  }

  pub(super) fn build_topic_title_from_messages(messages: &[crate::storage::GroupChatMessage]) -> String {
    let first_user = messages
      .iter()
      .find(|m| m.role == "user" && !m.content.trim().is_empty())
      .or_else(|| messages.iter().find(|m| !m.content.trim().is_empty()))
      .map(|m| m.content.split_whitespace().collect::<Vec<_>>().join(" "));
    match first_user {
      Some(txt) if !txt.trim().is_empty() => {
        let mut chars = txt.trim().chars();
        let head: String = chars.by_ref().take(24).collect();
        if chars.next().is_some() {
          format!("{head}…")
        } else {
          head
        }
      }
      _ => "历史话题".to_string(),
    }
  }

  pub(super) fn bind_cue_chat_to_role(chat: &mut CueDirectChatRecord, prof: &crate::storage::CueAgentProfile) {
    let target_topic_id = format!("cue-agent-{}", prof.agent_uid);
    if chat.active_topic_id.as_deref() != Some(target_topic_id.as_str()) {
      Self::archive_current_direct_topic(chat);
      if let Some(pos) = chat.archived_topics.iter().position(|t| t.id == target_topic_id) {
        let restored = chat.archived_topics.remove(pos);
        chat.active_topic_id = Some(restored.id);
        chat.active_topic_title = Some(prof.name.clone());
        chat.thread_url = restored
          .thread_url
          .or_else(|| Some(format!("https://cue.im/chat/{}", prof.session_uid)));
        chat.last_remote_event_id = restored.last_remote_event_id;
        chat.messages = restored.messages;
      } else {
        chat.active_topic_id = Some(target_topic_id);
        chat.active_topic_title = Some(prof.name.clone());
        chat.thread_url = Some(format!("https://cue.im/chat/{}", prof.session_uid));
        chat.last_remote_event_id = None;
        chat.messages.clear();
      }
    } else if chat.thread_url.is_none() {
      chat.thread_url = Some(format!("https://cue.im/chat/{}", prof.session_uid));
    }
  }

  pub(super) fn archive_current_direct_topic(chat: &mut CueDirectChatRecord) {
    if chat.messages.is_empty() {
      return;
    }
    let topic_id = chat
      .active_topic_id
      .take()
      .filter(|s| !s.trim().is_empty())
      .unwrap_or_else(|| format!("topic-{}", Uuid::new_v4().simple()));
    let title = chat
      .active_topic_title
      .take()
      .filter(|s| !s.trim().is_empty())
      .unwrap_or_else(|| Self::build_topic_title_from_messages(&chat.messages));
    let archived = DirectChatTopic {
      id: topic_id.clone(),
      title,
      thread_url: chat.thread_url.take(),
      last_remote_event_id: chat.last_remote_event_id.take(),
      updated_at_ms: now_ms(),
      messages: std::mem::take(&mut chat.messages),
      extra: Default::default(),
    };
    chat.archived_topics.retain(|t| t.id != topic_id);
    chat.archived_topics.insert(0, archived);
    if chat.archived_topics.len() > 30 {
      chat.archived_topics.truncate(30);
    }
  }

  pub async fn clear_direct_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    if provider_id.is_cue() {
      self.stop_cue_realtime_listener(&uuid);
    }
    if provider_id.is_dot() {
      self.cancel_dot_watcher(&format!("direct:{uuid}"));
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let display_label = if provider_id.is_external() {
        locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == AccountKey { provider_id: provider_id.clone(), uuid: uuid.clone() })
          .map(|e| e.name.clone())
          .unwrap_or_else(|| {
            if crate::storage::is_local_brain_channel_key(&AccountKey {
              provider_id: provider_id.clone(),
              uuid: uuid.clone(),
            }) {
              local_brain_display_name().to_string()
            } else {
              "API / CLI".to_string()
            }
          })
      } else {
        resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?
          .info
          .short_name
      };
      if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
        c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &provider_id
          && c.account_uuid == uuid
      }) {
        Self::archive_current_direct_topic(chat);
        chat.active_topic_id = Some(format!("topic-{}", Uuid::new_v4().simple()));
        chat.active_topic_title = None;
        chat.thread_url = None;
        chat.last_remote_event_id = None;
        chat.messages.clear();
      }
      if provider_id.is_xiaodou() {
        locked.xiaodou_pending_clear.insert(AccountKey {
          provider_id: provider_id.clone(),
          uuid: uuid.clone(),
        });
      }
      locked.persist_metadata()?;
      self.mark_store_dirty();
      locked.notice = Some(format!("已归档并开启新的 {} 对话", display_label));
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn switch_direct_chat_topic(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    topic_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    if provider_id.is_cue() {
      self.stop_cue_realtime_listener(&uuid);
    }
    if provider_id.is_dot() {
      self.cancel_dot_watcher(&format!("direct:{uuid}"));
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let chat = locked
        .store
        .cue_direct_chats
        .iter_mut()
        .find(|c| {
          c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &provider_id
            && c.account_uuid == uuid
        })
        .ok_or_else(|| "未找到对应的直聊记录".to_string())?;
      let pos = chat
        .archived_topics
        .iter()
        .position(|t| t.id == topic_id)
        .ok_or_else(|| "未找到目标历史话题".to_string())?;
      let target = chat.archived_topics.remove(pos);
      Self::archive_current_direct_topic(chat);
      let switched_title = target.title.clone();
      let role_agent_uid = target.id.strip_prefix("cue-agent-").map(str::to_string);
      chat.active_topic_id = Some(target.id);
      chat.active_topic_title = Some(target.title);
      chat.thread_url = target.thread_url;
      chat.last_remote_event_id = target.last_remote_event_id;
      chat.messages = target.messages;
      if provider_id.is_cue() {
        if let Some(agent_uid) = role_agent_uid {
          if let Some(acc) = locked
            .store
            .accounts
            .iter_mut()
            .find(|a| a.provider_id.is_cue() && a.uuid == uuid)
          {
            // Stamps the Cue LWW clock; persist_metadata +
            // mark_store_dirty below schedule the push.
            Self::apply_cue_topic_selection(acc, agent_uid, now_ms());
          }
        }
      }
      locked.persist_metadata()?;
      self.mark_store_dirty();
      locked.notice = Some(format!("已切换到话题：{}", switched_title));
      Self::snapshot_from_locked(&locked)
    };
    if provider_id.is_cue() {
      self.ensure_cue_realtime_listener(app, uuid);
    }
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn delete_direct_chat_topic(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    topic_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let snap = {
      let mut locked = self.inner.lock().await;
      if let Some(chat) = locked.store.cue_direct_chats.iter_mut().find(|c| {
        c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &provider_id
          && c.account_uuid == uuid
      }) {
        if topic_id == "__current__" {
          chat.messages.clear();
          chat.thread_url = None;
          chat.last_remote_event_id = None;
          chat.active_topic_id = None;
          chat.active_topic_title = None;
        } else {
          chat.archived_topics.retain(|t| t.id != topic_id);
        }
        locked.persist_metadata()?;
        self.mark_store_dirty();
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn save_prompt_template(
    &self,
    app: &AppHandle,
    id: Option<&str>,
    raw_shortcut: &str,
    raw_title: &str,
    raw_content: &str,
  ) -> Result<ManagerSnapshot, String> {
    let shortcut = raw_shortcut
      .trim()
      .trim_start_matches('/')
      .chars()
      .filter(|c| !c.is_whitespace())
      .take(24)
      .collect::<String>()
      .to_ascii_lowercase();
    let title = raw_title.trim().chars().take(40).collect::<String>();
    let content = raw_content.trim().chars().take(4000).collect::<String>();
    if shortcut.is_empty() {
      return Err("快捷命令不能为空".to_string());
    }
    if title.is_empty() {
      return Err("模板名称不能为空".to_string());
    }
    if content.is_empty() {
      return Err("模板内容不能为空".to_string());
    }
    let clean_id = id.map(str::trim).filter(|s| !s.is_empty());
    let snap = {
      let mut locked = self.inner.lock().await;
      if locked.store.prompt_templates.iter().any(|t| {
        t.shortcut.eq_ignore_ascii_case(&shortcut) && clean_id.is_none_or(|cid| t.id != cid)
      }) {
        return Err(format!("快捷指令 /{shortcut} 已存在"));
      }
      let stamp = Self::next_metadata_stamp(
        locked.store.prompt_templates_updated_at_ms,
        now_ms(),
      );
      if let Some(target_id) = clean_id {
        if let Some(existing) = locked
          .store
          .prompt_templates
          .iter_mut()
          .find(|t| t.id == target_id)
        {
          existing.shortcut = shortcut;
          existing.title = title;
          existing.content = content;
          existing.updated_at_ms = stamp;
        } else {
          locked.store.prompt_templates.push(PromptTemplate {
            id: target_id.to_string(),
            shortcut,
            title,
            content,
            updated_at_ms: stamp,
          });
        }
      } else {
        locked.store.prompt_templates.push(PromptTemplate {
          id: format!("tpl-{}", Uuid::new_v4().simple()),
          shortcut,
          title,
          content,
          updated_at_ms: stamp,
        });
      }
      locked.store.prompt_templates_updated_at_ms = stamp;
      locked.persist_metadata()?;
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn delete_prompt_template(
    &self,
    app: &AppHandle,
    id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let clean_id = id.trim();
    let snap = {
      let mut locked = self.inner.lock().await;
      let before = locked.store.prompt_templates.len();
      locked.store.prompt_templates.retain(|t| t.id != clean_id);
      if locked.store.prompt_templates.len() != before {
        locked.store.prompt_templates_updated_at_ms = Self::next_metadata_stamp(
          locked.store.prompt_templates_updated_at_ms,
          now_ms(),
        );
        locked.persist_metadata()?;
        self.mark_store_dirty();
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }
}
