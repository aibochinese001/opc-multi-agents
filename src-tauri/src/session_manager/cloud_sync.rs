use super::*;

/// Result of one dual-bundle-aware cloud push. Core success is
/// `Ok` even when the large half failed (`large_error` set):
/// accounts/login state synced, messages retry separately.
pub(super) struct CloudPushOutcome {
  pub remote_url: String,
  pub resolved_gist_id: Option<String>,
  pub size_bytes: usize,
  pub warning: Option<String>,
  pub large_error: Option<String>,
  pub core_only: bool,
}

/// Result of one dual-bundle-aware cloud download. Apply
/// `core` first, then `large`; a `large_error` never rolls
/// back the core apply.
pub(super) struct CloudPullOutcome {
  pub core: Option<crate::sync_bundle::SyncBundlePayload>,
  pub large: Option<crate::sync_bundle::SyncBundlePayload>,
  pub large_error: Option<String>,
  pub remote_revision: Option<u64>,
  pub core_exported_at_ms: u64,
  pub manifest_exported_at_ms: u64,
}

impl SessionManager {
  /// Whether an incoming synced cookie set may replace the local one.
  /// A locally authenticated session is only replaced by a strictly
  /// newer auth timestamp; an incoming timestamp of 0 (old client /
  /// never stamped) must never overwrite a live local login. When the
  /// local account is not authenticated, any incoming set is accepted
  /// as recovery. auth_updated_at_ms is refreshed on login, on
  /// successful verification and on protocol Set-Cookie writeback, so
  /// "newer" tracks the freshest known-good session, not just the
  /// last interactive login.
  pub(super) fn should_accept_synced_cookie(
    existing_auth: &AuthState,
    existing_ts: u64,
    incoming_ts: u64,
  ) -> bool {
    *existing_auth != AuthState::Authenticated || incoming_ts > existing_ts
  }

  /// Sync stamp after a Gemini Set-Cookie rotation write-back.
  /// Only an already-Authenticated, non-mismatch account
  /// advances its (existing, old-client-understood)
  /// auth_updated_at_ms, strictly past its previous stamp:
  /// write-back alone never greens an Unknown/LoggedOut account
  /// and never downgrades one, but a receiver that is green at
  /// the sender's previous (equal) stamp now sees a strictly
  /// newer stamp and accepts the rotated TS/OSID instead of
  /// rejecting it as not-newer. No new field is needed, so old
  /// receivers accept it too. Deletion-only rotations (no live
  /// auth value) do not advance the stamp.
  pub(super) fn gemini_rotation_sync_stamp(
    auth_state: &AuthState,
    identity_mismatch: bool,
    has_live_rotation: bool,
    prev_ts: u64,
    now: u64,
  ) -> Option<u64> {
    if *auth_state != AuthState::Authenticated || identity_mismatch || !has_live_rotation {
      return None;
    }
    Some(now.max(prev_ts.saturating_add(1)))
  }

  /// Monotonic mode stamp: never at or before the previous stamp,
  /// so a switch made in the same millisecond (or under clock skew)
  /// still strictly outranks the decision it replaces.
  pub(super) fn next_mode_stamp(prev_ts: u64, now: u64) -> u64 {
    now.max(prev_ts.saturating_add(1))
  }

  /// Apply an explicit lightweight-mode decision to one account,
  /// stamping `mode_updated_at_ms` monotonically. Re-asserting the
  /// current mode stamps too: stock accounts carry a creation
  /// stamp and pre-upgrade switches never stamped, so two devices
  /// can hold opposite modes at equal stamps, which newer-wins
  /// alone never converges. An explicit re-assertion (every
  /// frontend call site is a user click; there is no programmatic
  /// re-assert) mints a strictly newer stamp so the decision
  /// propagates and heals a peer stuck in the opposite mode.
  /// Returns whether the mode itself changed.
  pub(super) fn apply_lightweight_mode(
    acc: &mut AccountRecord,
    enabled: bool,
    now: u64,
  ) -> bool {
    let changed = acc.lightweight_chat != enabled;
    acc.lightweight_chat = enabled;
    acc.mode_updated_at_ms = Self::next_mode_stamp(acc.mode_updated_at_ms, now);
    changed
  }

  /// Batch mode switch (Muse/Hark only, matching
  /// `batch_set_lightweight_chat`): an explicit global decision,
  /// so every target stamps, including accounts already in the
  /// requested mode (their re-assertion is what heals peers stuck
  /// at an equal stamp). Returns the number whose mode changed.
  pub(super) fn batch_apply_lightweight_mode(
    accounts: &mut [AccountRecord],
    enabled: bool,
    now: u64,
  ) -> usize {
    let mut changed = 0;
    for acc in accounts.iter_mut() {
      if acc.provider_id.is_muse() || acc.provider_id.is_hark() {
        if Self::apply_lightweight_mode(acc, enabled, now) {
          changed += 1;
        }
      }
    }
    changed
  }

  /// Lightweight (protocol) mode merge. Gemini/Muse/Hark merge
  /// newer-wins by the dedicated mode timestamp
  /// (`mode_updated_at_ms`, never the probe-refreshed auth
  /// timestamp) in both directions, so switching back to web mode
  /// (true -> false) propagates instead of sticking a receiving
  /// device in protocol mode forever. A single stamped side wins
  /// over an unstamped (old-client) side in either direction.
  /// Muse/Hark with no stamp on either side keep the legacy
  /// sticky-true OR merge as a transition for old clients; Gemini
  /// double-zero is resolved by the caller via the auth stamps
  /// (see apply_sync_bundle) and keeps local here. Dot (protocol
  /// only) and Xiaodou (per-device independent: desktop may use
  /// web mode while mobile stays native) always keep their local
  /// mode; other providers keep the sticky-true merge.
  pub(super) fn merged_lightweight_chat(
    provider_id: &ProviderId,
    existing: bool,
    incoming: bool,
    existing_ts: u64,
    incoming_ts: u64,
  ) -> bool {
    if provider_id.is_dot() || provider_id.is_xiaodou() {
      existing
    } else if provider_id.is_gemini() || provider_id.is_muse() || provider_id.is_hark() {
      if existing_ts == 0 && incoming_ts == 0 {
        if provider_id.is_gemini() {
          existing
        } else {
          existing || incoming
        }
      } else if incoming_ts > existing_ts {
        incoming
      } else {
        existing
      }
    } else {
      existing || incoming
    }
  }

  /// Manual profile group merge (alias/auto_alias, timezone, custom
  /// avatar, keepalive pin) by `profile_updated_at_ms`,
  /// last-writer-wins as a whole group:
  /// - incoming strictly newer: apply the whole group, including
  ///   None/false, so clearing timezone/avatar or unpinning
  ///   propagates instead of being resurrected by the peer;
  /// - incoming older or equal (and not both zero): keep local, so
  ///   a stale snapshot pulled after a rename cannot restore the
  ///   old name;
  /// - both zero (pre-stamp stores / old clients): keep the legacy
  ///   behaviour exactly (non-empty incoming wins, clears never
  ///   propagate, pin OR-merges) so existing data does not change
  ///   meaning on upgrade.
  /// Invalid incoming timezone/custom-avatar values never clear a
  /// valid local one; an empty incoming alias never blanks the name.
  pub(super) fn merge_account_profile(existing: &mut AccountRecord, incoming: &AccountRecord) {
    let both_zero =
      existing.profile_updated_at_ms == 0 && incoming.profile_updated_at_ms == 0;
    if !both_zero && incoming.profile_updated_at_ms <= existing.profile_updated_at_ms {
      return;
    }
    if !incoming.alias.trim().is_empty() {
      existing.alias = incoming.alias.clone();
      existing.auto_alias = incoming.auto_alias;
    }
    if both_zero {
      if let Some(tz) = incoming
        .timezone
        .as_deref()
        .and_then(|t| platform::parse_account_timezone(t).ok().flatten())
      {
        existing.timezone = Some(tz);
      }
      if let Some(custom) = incoming
        .custom_avatar_url
        .as_deref()
        .and_then(|s| validate_custom_avatar_url(s).ok())
      {
        existing.custom_avatar_url = Some(custom);
      }
      existing.keepalive_pinned = existing.keepalive_pinned || incoming.keepalive_pinned;
      return;
    }
    match incoming.timezone.as_deref() {
      None => existing.timezone = None,
      Some(raw) => {
        if let Ok(tz) = platform::parse_account_timezone(raw) {
          existing.timezone = tz;
        }
      }
    }
    match incoming.custom_avatar_url.as_deref() {
      // Text-only sync strips custom-avatar bytes, so an
      // incoming None means "not carried", not "deleted":
      // never clear the local original.
      None => {}
      Some(raw) => {
        if let Ok(custom) = validate_custom_avatar_url(raw) {
          existing.custom_avatar_url = Some(custom);
        }
      }
    }
    existing.keepalive_pinned = incoming.keepalive_pinned;
    existing.profile_updated_at_ms = incoming.profile_updated_at_ms;
  }


  /// Cue role group LWW (`cue_agents` + active selection) by
  /// `cue_agents_updated_at_ms`. Newer whole list wins, so a
  /// custom-role deletion / rename / re-selection propagates and
  /// an older snapshot cannot resurrect it. Both unstamped =
  /// legacy peers: union by uid (existing fields win) + fill-only
  /// active, exactly the pre-clock behaviour. Equal non-zero
  /// stamps tie-break on a deterministic fingerprint.
  pub(super) fn stamp_cue_agents(acc: &mut AccountRecord, now: u64) {
    acc.cue_agents_updated_at_ms =
      Self::next_metadata_stamp(acc.cue_agents_updated_at_ms, now);
  }

  /// Topic-switch role selection (`switch_direct_chat_topic`):
  /// the active selection is part of the Cue LWW group, so
  /// writing it must stamp like `select_cue_agent` does —
  /// otherwise an older peer snapshot (higher stamp from an
  /// unrelated role edit) reverts the switch. Unknown role =
  /// no write, no stamp. Caller persists + marks dirty.
  pub(super) fn apply_cue_topic_selection(
    acc: &mut AccountRecord,
    agent_uid: String,
    now: u64,
  ) -> bool {
    if !acc.cue_agents.iter().any(|p| p.agent_uid == agent_uid) {
      return false;
    }
    acc.active_cue_agent_uid = Some(agent_uid);
    Self::stamp_cue_agents(acc, now);
    true
  }

  pub(super) fn merge_cue_agents(existing: &mut AccountRecord, incoming: &AccountRecord) {
    let local_ts = existing.cue_agents_updated_at_ms;
    let incoming_ts = incoming.cue_agents_updated_at_ms;
    if local_ts == 0 && incoming_ts == 0 {
      for inc in &incoming.cue_agents {
        if !existing.cue_agents.iter().any(|a| a.agent_uid == inc.agent_uid) {
          existing.cue_agents.push(inc.clone());
        }
      }
      if existing.active_cue_agent_uid.is_none() {
        existing.active_cue_agent_uid = incoming.active_cue_agent_uid.clone();
      }
      return;
    }
    let fingerprint = |a: &AccountRecord| {
      format!("{:?}|{:?}", a.cue_agents, a.active_cue_agent_uid)
    };
    let apply = incoming_ts > local_ts
      || (incoming_ts == local_ts && fingerprint(incoming) > fingerprint(existing));
    if apply {
      existing.cue_agents = incoming.cue_agents.clone();
      existing.active_cue_agent_uid = incoming.active_cue_agent_uid.clone();
      existing.cue_agents_updated_at_ms = incoming_ts;
    }
  }

  /// Prompt-template whole-list LWW. The list clock carries
  /// deletions (a deleted template has no record to stamp):
  /// newer list replaces whole, older/unstamped incoming never
  /// resurrects into a stamped local list. Both unstamped =
  /// legacy union, with per-template `updated_at_ms` breaking
  /// same-id edits when present. Equal non-zero list stamps
  /// tie-break deterministically. Invalid/duplicate incoming
  /// entries are dropped in every branch.
  pub(super) fn merge_prompt_templates(
    existing: &mut Vec<PromptTemplate>,
    existing_ts: &mut u64,
    incoming: Vec<PromptTemplate>,
    incoming_ts: u64,
  ) {
    let mut clean: Vec<PromptTemplate> = Vec::new();
    for tpl in incoming {
      if tpl.id.trim().is_empty()
        || tpl.shortcut.trim().is_empty()
        || tpl.title.trim().is_empty()
        || tpl.content.trim().is_empty()
        || clean.iter().any(|t: &PromptTemplate| {
          t.id == tpl.id || t.shortcut.eq_ignore_ascii_case(&tpl.shortcut)
        })
      {
        continue;
      }
      clean.push(tpl);
    }
    if *existing_ts == 0 && incoming_ts == 0 {
      for tpl in clean {
        if let Some(cur) = existing.iter_mut().find(|t| t.id == tpl.id) {
          if tpl.updated_at_ms > cur.updated_at_ms {
            *cur = tpl;
          }
        } else if !existing
          .iter()
          .any(|t| t.shortcut.eq_ignore_ascii_case(&tpl.shortcut))
        {
          existing.push(tpl);
        }
      }
      return;
    }
    let fingerprint = |list: &[PromptTemplate]| format!("{list:?}");
    let apply = incoming_ts > *existing_ts
      || (incoming_ts == *existing_ts
        && incoming_ts > 0
        && fingerprint(&clean) > fingerprint(existing));
    if apply {
      *existing = clean;
      *existing_ts = incoming_ts;
    }
  }

  /// Remove group members matching `remove` (account deletion,
  /// Cue custom-role deletion, custom-provider deletion) and
  /// stamp every group that actually changed, so the removal
  /// wins whole-metadata LWW against an older snapshot instead
  /// of the member (or commander) being resurrected by it.
  /// Commander falls back to the first surviving member.
  /// Returns how many groups changed.
  pub(super) fn remove_group_members_and_stamp(
    groups: &mut [GroupChatRecord],
    remove: impl Fn(&AccountKey) -> bool,
    now: u64,
  ) -> usize {
    let mut changed_groups = 0usize;
    for group in groups.iter_mut() {
      let before = group.clone();
      group.members.retain(|m| !remove(m));
      group.member_roles.retain(|mr| !remove(&mr.member));
      group.thread_bindings.retain(|tb| !remove(&tb.member));
      if group.commander.as_ref().is_some_and(|c| remove(c)) {
        group.commander = group.members.first().cloned();
      }
      if Self::stamp_group_metadata_if_changed(group, &before, now) {
        changed_groups += 1;
      }
    }
    changed_groups
  }

  /// True when an incoming external-agent record is a non-host
  /// display copy of a member hosted on THIS device: host points
  /// at us and the secret/command was blanked by the sender.
  /// Such a copy may merge display fields into an existing host
  /// record, but must never create one — after the host deletes
  /// the member, a peer's stale display copy would otherwise
  /// resurrect it with an empty API key / command. A full copy
  /// (key/command present) is a genuine restore and may create.
  pub(super) fn external_is_local_host_display_copy(
    ext: &ExternalAgentRecord,
    local_device_id: &str,
  ) -> bool {
    let local_id = local_device_id.trim();
    if local_id.is_empty() {
      return false;
    }
    let hosted_here = ext
      .host_device_id
      .as_deref()
      .map(str::trim)
      .is_some_and(|hid| hid == local_id);
    if !hosted_here {
      return false;
    }
    match ext.kind {
      ExternalAgentKind::OpenaiApi => ext.api_key.trim().is_empty(),
      ExternalAgentKind::LocalCli => ext.command.trim().is_empty(),
    }
  }

  pub(super) fn account_expects_synced_cookie(
    auth_state: &AuthState,
    auth_updated_at_ms: u64,
  ) -> bool {
    *auth_state != AuthState::LoggedOut
      && (*auth_state == AuthState::Authenticated || auth_updated_at_ms > 0)
  }

  /// Key session-cookie name per protocol provider. Missing key
  /// cookie = incomplete sync/read, never "login expired".
  pub(super) fn is_key_session_cookie_name(provider_id: &ProviderId, name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
      return false;
    }
    if provider_id.is_gemini() {
      name.trim() == "__Secure-1PSID"
    } else if provider_id.is_muse() {
      crate::protocol_muse::is_muse_key_cookie_name(name)
    } else if provider_id.is_hark() {
      n.contains("session_token") || n.contains("better-auth")
    } else if provider_id.is_cue() {
      n == "cue_session_id" || n == "session_id"
    } else if provider_id.is_xiaodou() {
      matches!(n.as_str(), "sessionid" | "sid_tt" | "sessionid_ss")
    } else if provider_id.is_dot() {
      n.contains("next-auth.session-token") || n.contains("authjs.session-token")
    } else {
      true
    }
  }

  pub(super) fn sync_specs_have_key_cookie(
    provider_id: &ProviderId,
    specs: &[platform::ImportedCookieSpec],
  ) -> bool {
    if provider_id.is_muse() {
      return crate::protocol_muse::muse_specs_have_key_cookie(specs);
    }
    specs.iter().any(|c| {
      Self::is_key_session_cookie_name(provider_id, &c.name) && !c.value.trim().is_empty()
    })
  }

  pub(super) fn header_has_key_cookie(provider_id: &ProviderId, header: &str) -> bool {
    if provider_id.is_muse() {
      return crate::protocol_muse::has_muse_key_cookie(header);
    }
    header.split(';').any(|seg| {
      seg.trim().split_once('=').is_some_and(|(k, v)| {
        Self::is_key_session_cookie_name(provider_id, k) && !v.trim().is_empty()
      })
    })
  }

  pub(super) fn missing_key_cookie_message(provider_id: &ProviderId) -> String {
    let label = if provider_id.is_muse() {
      "Muse"
    } else if provider_id.is_gemini() {
      "Gemini"
    } else if provider_id.is_hark() {
      "Hark"
    } else if provider_id.is_cue() {
      "Cue"
    } else if provider_id.is_xiaodou() {
      "小豆"
    } else if provider_id.is_dot() {
      "Dot"
    } else {
      "账号"
    };
    format!(
      "{label} 登录态不完整：缺少关键会话 Cookie（不是登录过期），请在已登录设备重新同步登录态，或在本机重新导入 Cookie"
    )
  }

  /// A snapshot is incomplete for an account that should have a
  /// login cookie but whose profile read failed or lacks the key
  /// cookie. Such a snapshot must never silently succeed.


  /// A protocol NeedsAuth only lands as needs_auth when a fresh-cookie
  /// auth_check recheck conclusively confirms expiry. An account
  /// verified Authenticated within 10 minutes never drops to
  /// needs_auth on a single protocol failure (stale cache / 403).
  pub(super) fn needs_auth_is_conclusive(
    auth_state: &AuthState,
    last_verified_ms: u64,
    auth_updated_ms: u64,
    now: u64,
    recheck: AuthRecheck,
  ) -> bool {
    let recent = *auth_state == AuthState::Authenticated
      && now.saturating_sub(last_verified_ms.max(auth_updated_ms)) <= 600_000
      && last_verified_ms.max(auth_updated_ms) > 0;
    if recent {
      return false;
    }
    recheck == AuthRecheck::ConclusiveExpired
  }

  /// Auto-select exclusion clears once the account logged in again
  /// after the needs_auth message.
  pub(super) fn needs_auth_exclusion_cleared(
    auth_state: &AuthState,
    auth_updated_ms: u64,
    last_verified_ms: u64,
    needs_auth_msg_ms: u64,
  ) -> bool {
    *auth_state == AuthState::Authenticated
      && auth_updated_ms.max(last_verified_ms) > needs_auth_msg_ms
  }

  pub(super) fn sync_cookie_snapshot_incomplete(
    expects_cookie: bool,
    read_failed: bool,
    has_key_cookie: bool,
  ) -> bool {
    expects_cookie && (read_failed || !has_key_cookie)
  }

  /// Auto-push may upload the rest of the bundle when some cookie
  /// reads fail, but it must not consume the dirty marker: the next
  /// push retries the missing login state.
  pub(super) fn sync_push_consumes_dirty(incomplete_count: usize) -> bool {
    incomplete_count == 0
  }

  /// A withheld Gemini cookie counts as incomplete (dirty kept,
  /// delayed retry) whenever the account is expected to have a
  /// login to sync; LoggedOut / never-logged-in accounts do not.
  /// Auto-sync metadata retain rule: a Gemini account whose cookie
  /// is gated (Unknown / mismatch) is withheld entirely so metadata
  /// never outruns the cookie; LoggedOut and exportable accounts
  /// are retained.
  pub(super) fn gemini_metadata_retained_in_auto_sync(
    auth_state: &AuthState,
    bound_identity_email: Option<&str>,
    identity_mismatch: bool,
  ) -> bool {
    *auth_state == AuthState::LoggedOut
      || Self::gemini_sync_cookie_export_allowed(
        auth_state,
        bound_identity_email,
        identity_mismatch,
      )
  }

  /// Manual sync aborts only on real cookie read failures, never
  /// solely because an unverified Gemini cookie was withheld.
  pub(super) fn manual_sync_aborts_on_incomplete(
    incomplete: &[String],
    withheld: &[String],
  ) -> bool {
    incomplete.iter().any(|k| !withheld.contains(k))
  }

  /// Delayed-retry backoff for withheld/incomplete auto-push:
  /// 60s doubling to a 30min cap, at most 8 scheduled retries
  /// (dirty marker remains; next mutation/periodic push retries).
  pub(super) fn incomplete_retry_delay_secs(attempt: u64) -> Option<u64> {
    if attempt >= 8 {
      return None;
    }
    Some((60u64 << attempt.min(5)).min(1800))
  }

  /// Deterministic auto-push failures will not heal by retrying
  /// the same snapshot seconds later: oversize envelope, server
  /// 413 / size caps, undecryptable remote, auth/config errors.
  pub(super) fn auto_push_failure_is_deterministic(err: &str) -> bool {
    // Jackson StreamReadConstraints (server / Android parseArgs):
    // a single string over the limit fails identically on every
    // retry of the same snapshot, e.g. "String length (20000001)
    // exceeds the maximum length (20000000)".
    (err.contains("String length") && err.contains("exceeds the maximum length"))
      || err.contains("超过 32 MB")
      || err.contains("413")
      || err.contains("体积超出")
      || err.contains("大小上限")
      || err.contains("过大")
      || err.contains("解密失败")
      || err.contains("口令错误")
      || err.contains("401")
      || err.contains("403")
      || err.contains("认证失败")
      || err.contains("未获授权")
      || err.contains("配置不可用")
      || err.contains("打包失败")
      || err.contains("加密失败")
  }

  /// Backoff delay after a failed auto-push. Deterministic
  /// failures wait 30min (the snapshot/config must change first);
  /// transient failures double 60s -> 30min cap.
  pub(super) fn auto_push_backoff_delay_secs(attempt: u64, deterministic: bool) -> u64 {
    if deterministic {
      1800
    } else {
      (60u64 << attempt.min(5)).min(1800)
    }
  }

  /// Gate decision for the dirty/periodic loops: cheap atomics
  /// only, checked before any download/serialize/encrypt work.
  /// Same mutation version: blocked until `until_ms`. Changed
  /// version (user deleted history, new login, ...): allowed
  /// once `changed_allow_ms` passes, so recovery is prompt but
  /// active chatting cannot re-trigger a full large-snapshot
  /// cycle every few seconds.
  pub(super) fn auto_push_backoff_blocks(
    now_ms: u64,
    until_ms: u64,
    changed_allow_ms: u64,
    fail_ver: u64,
    cur_ver: u64,
  ) -> bool {
    if until_ms == 0 || now_ms >= until_ms {
      return false;
    }
    if cur_ver == fail_ver {
      return true;
    }
    now_ms < changed_allow_ms
  }

  pub(super) fn note_auto_push_failure(&self, ver: u64, err: &str) {
    let deterministic = Self::auto_push_failure_is_deterministic(err);
    let attempt = self.auto_push_fail_attempt.fetch_add(1, Ordering::SeqCst);
    let delay_secs = Self::auto_push_backoff_delay_secs(attempt, deterministic);
    let now = now_ms();
    // Changed data may retry sooner: 5min for deterministic
    // (e.g. history cleared to shrink the snapshot), 60s else.
    let changed_delay_secs = if deterministic { 300 } else { 60 };
    self
      .auto_push_backoff_ver
      .store(ver, Ordering::SeqCst);
    self
      .auto_push_backoff_changed_allow_ms
      .store(now + changed_delay_secs * 1000, Ordering::SeqCst);
    self
      .auto_push_backoff_until_ms
      .store(now + delay_secs * 1000, Ordering::SeqCst);
    eprintln!(
      "[sync-size] auto-push failed (deterministic={deterministic} attempt={attempt}); backing off {delay_secs}s"
    );
  }

  pub(super) fn reset_auto_push_backoff(&self) {
    self.auto_push_backoff_until_ms.store(0, Ordering::SeqCst);
    self
      .auto_push_backoff_changed_allow_ms
      .store(0, Ordering::SeqCst);
    self.auto_push_fail_attempt.store(0, Ordering::SeqCst);
  }

  /// Cookie landing may force web mode only when the sender's mode
  /// decision is not older than this device's (mode clock). Legacy
  /// unstamped devices (both 0) force web: that is the sticky
  /// protocol repair, and no explicit local decision exists yet.
  pub(super) fn gemini_cookie_landing_forces_web(
    incoming_lightweight: bool,
    incoming_mode_ts: u64,
    local_mode_ts: u64,
  ) -> bool {
    !incoming_lightweight && incoming_mode_ts >= local_mode_ts
  }

  /// Same-hash skip-write decision: only a non-empty stored hash
  /// equal to the incoming content hash skips the rewrite (state
  /// repair still runs on that path).
  pub(super) fn synced_cookie_unchanged(stored_hash: &str, content_hash: &str) -> bool {
    // Stored form is "{full}:{critical}" (legacy rows are the
    // bare full hash); identity is judged on the full part, so
    // the skip-rewrite behaviour is unchanged.
    let stored_full = stored_hash.split(':').next().unwrap_or("");
    !stored_full.is_empty() && stored_full == content_hash
  }

  /// Critical-login-cookie part of a stored combined hash.
  /// Empty for legacy rows that predate the critical split.
  pub(super) fn stored_critical_cookie_hash(stored_hash: &str) -> &str {
    stored_hash.split_once(':').map(|(_, c)| c).unwrap_or("")
  }

  /// Whether a cookie name carries the login session itself, as
  /// opposed to rotating companion cookies (TS/OSID rotation,
  /// cf_clearance, analytics, csrf, device ids). Only a critical
  /// change may rebuild a live WebView; ordinary rotation is
  /// written to the profile and picked up on the next open.
  pub(super) fn is_critical_login_cookie_name(
    provider_id: &ProviderId,
    name: &str,
  ) -> bool {
    let raw = name.trim();
    let n = raw.to_ascii_lowercase();
    if n.is_empty()
      || n == "cf_clearance"
      || n.starts_with("__cf")
      || n.starts_with("_ga")
      || n.contains("csrf")
      || n.contains("xsrf")
      || n.contains("analytics")
      || n.contains("fingerprint")
    {
      return false;
    }
    if provider_id.is_gemini() {
      // __Secure-1PSIDTS / OSID rotate constantly under a stable
      // 1PSID login; only the PSID identity itself is critical.
      raw == "__Secure-1PSID" || raw == "__Secure-3PSID"
    } else if provider_id.is_claude() {
      n == "sessionkey" || n == "sessionkeylc"
    } else if provider_id.is_chatgpt() {
      n.contains("next-auth.session-token") || n.contains("authjs.session-token")
    } else if provider_id.is_muse()
      || provider_id.is_hark()
      || provider_id.is_cue()
      || provider_id.is_xiaodou()
      || provider_id.is_dot()
    {
      Self::is_key_session_cookie_name(provider_id, raw)
    } else {
      // Generic web / custom: session-like names only. A page
      // whose login cookie has an opaque name still rebuilds on
      // an auth-state transition, which is checked separately.
      n.contains("session")
        || n.contains("auth")
        || n.contains("token")
        || n.contains("login")
        || n.contains("passport")
        || n.contains("ticket")
        || n.contains("credential")
        || n == "sid"
        || n.ends_with("_sid")
        || n.ends_with("-sid")
    }
  }

  /// Hash over critical login cookies only (order-insensitive,
  /// same FNV-1a scheme as the full content hash). Empty when
  /// the set carries no critical cookie.
  pub(super) fn critical_cookie_hash(
    provider_id: &ProviderId,
    specs: &[platform::ImportedCookieSpec],
  ) -> String {
    let critical: Vec<platform::ImportedCookieSpec> = specs
      .iter()
      .filter(|c| {
        Self::is_critical_login_cookie_name(provider_id, &c.name)
          && !c.value.trim().is_empty()
      })
      .cloned()
      .collect();
    if critical.is_empty() {
      return String::new();
    }
    Self::synced_cookie_content_hash(&critical)
  }

  /// May a synced cookie write rebuild a live page? Only a
  /// critical-login-cookie change or an auth-state transition
  /// (or a Dot credential replacement) qualifies. Ordinary
  /// rotation under a stable authenticated session never does.
  /// Legacy rows without a stored critical hash: an already
  /// authenticated session receiving an authenticated set is
  /// treated as rotation (the hash is established silently);
  /// anything else is a transition and qualifies.
  pub(super) fn sync_reload_eligible(
    prev_critical_hash: &str,
    incoming_critical_hash: &str,
    prev_auth: &AuthState,
    incoming_auth: &AuthState,
    dot_credentials_written: bool,
  ) -> bool {
    if dot_credentials_written || prev_auth != incoming_auth {
      return true;
    }
    if !prev_critical_hash.is_empty() {
      return prev_critical_hash != incoming_critical_hash;
    }
    !(*prev_auth == AuthState::Authenticated
      && *incoming_auth == AuthState::Authenticated)
  }

  /// Coalesce window for sync-triggered reloads of one account:
  /// due 30s after the last sync in a burst, capped at 60s
  /// after the first so a steady sync stream cannot starve it.
  pub(super) fn sync_reload_due_ms(first_queued_ms: u64, last_queued_ms: u64) -> u64 {
    last_queued_ms
      .saturating_add(30_000)
      .min(first_queued_ms.saturating_add(60_000))
      .max(first_queued_ms.saturating_add(30_000))
  }

  /// A deferred reload must not tear down a page in use: the
  /// on-stage account while the window is focused, a visible
  /// extra webview, a generating/in-flight turn, or interaction
  /// within the last minute all block it until switch-away,
  /// unfocus, or generation end.
  pub(super) fn sync_reload_blocked(
    is_active: bool,
    window_focused: bool,
    extra_visible: bool,
    generating: bool,
    last_interaction_ms: u64,
    now: u64,
  ) -> bool {
    if generating || extra_visible {
      return true;
    }
    if is_active && window_focused {
      return true;
    }
    last_interaction_ms > 0 && now.saturating_sub(last_interaction_ms) < 60_000
  }

  /// snapshot_updated trailing debounce decision: only the
  /// latest generation fires, and never while a pull is already
  /// running (that pull absorbs the event into one follow-up).
  pub(super) fn snapshot_pull_should_fire(
    scheduled_seq: u64,
    current_seq: u64,
    pull_running: bool,
  ) -> bool {
    scheduled_seq == current_seq && !pull_running
  }

  /// Finite rebuild recovery: at most 3 reopen attempts after a
  /// sync/manual reload attach failure.
  pub(super) fn rebuild_retry_allowed(attempt: u8) -> bool {
    attempt < 3
  }

  pub(super) fn gemini_withheld_counts_incomplete(
    export_blocked: bool,
    auth_state: &AuthState,
    auth_updated_at_ms: u64,
  ) -> bool {
    export_blocked
      && *auth_state != AuthState::LoggedOut
      && Self::account_expects_synced_cookie(auth_state, auth_updated_at_ms)
  }

  /// Notice after a synced Gemini cookie was verified on this
  /// device. Fallback (Unknown) means verification was blocked, not
  /// logged out; only NeedsAuth (LoggedOut) asks for re-import.
  /// Silent (automatic) sync suppresses the Unknown notice so a
  /// background pull never flashes a banner; a conclusive
  /// LoggedOut still surfaces either way.
  pub(super) fn synced_gemini_verify_notice(
    auth_state: &AuthState,
    silent: bool,
  ) -> Option<&'static str> {
    match auth_state {
      AuthState::Authenticated => None,
      AuthState::Unknown if silent => None,
      AuthState::Unknown => Some(
        "已同步 Gemini 登录态，验证暂被 Google 拦截或无法确认（未判定登出）；请稍后重试，仍无法登录再重新导入 Cookie",
      ),
      AuthState::LoggedOut => Some(
        "已同步 Gemini 账号，但登录态确已失效，请重新导入 Cookie 登录",
      ),
    }
  }

  /// Gemini cookies may leave this device when the account is
  /// verified usable (Authenticated: web page works / protocol
  /// verified) and not in identity mismatch. A missing bound email
  /// must not withhold the cookie: the web page can be fully usable
  /// while the email is unreadable, and gating on it made green
  /// accounts silently never sync. Identity safety boundary is the
  /// mismatch flag: a conclusively wrong-account session (串号)
  /// never exports. Binding backfill still fills the email later.
  pub(super) fn gemini_sync_cookie_export_allowed(
    auth_state: &AuthState,
    bound_identity_email: Option<&str>,
    identity_mismatch: bool,
  ) -> bool {
    let _ = bound_identity_email;
    *auth_state == AuthState::Authenticated && !identity_mismatch
  }

  /// Whether a sender-verified green state travels with the sync
  /// bundle: the sender had the account Authenticated AND this
  /// bundle actually carries its cookie. Gemini/Muse (protocol
  /// providers whose web page the sender verified) and generic web
  /// providers (no local probe can re-verify them on the receiver,
  /// so resetting to Unknown left the dot grey forever) travel;
  /// protocol providers with their own status check (Hark/Cue/
  /// Xiaodou/Dot) keep the verify-first Unknown reset. A later
  /// conclusive local probe (logged_out) still overrides the
  /// travelled green through the normal path.
  pub(super) fn synced_green_travels(
    provider_id: &ProviderId,
    incoming: &AuthState,
    bundle_has_cookie: bool,
  ) -> bool {
    bundle_has_cookie
      && *incoming == AuthState::Authenticated
      && (provider_id.is_gemini() || provider_id.is_muse() || provider_id.is_generic_web())
  }

  /// Auth state after a synced cookie write lands. A sender-verified
  /// account (see synced_green_travels) stays Authenticated/green on
  /// the receiver until a local conclusive probe says otherwise;
  /// protocol verification not running / failing must not downgrade
  /// it to pending. Other providers keep the verify-first Unknown
  /// reset. Callers only invoke this for accounts whose cookie (or
  /// Dot credentials) was just written, so bundle_has_cookie holds.
  pub(super) fn synced_auth_state_after_cookie_write(
    provider_id: &ProviderId,
    incoming: &AuthState,
    local: &AuthState,
  ) -> AuthState {
    if provider_id.is_custom() {
      return AuthState::Authenticated;
    }
    if Self::synced_green_travels(provider_id, incoming, true) {
      return AuthState::Authenticated;
    }
    // Already green here and a newer cookie just landed: an
    // unverified (Unknown) sender stamp must not grey this device
    // out -- only a conclusive sender LoggedOut, or a later local
    // probe, downgrades. Protocol-verified providers still reset.
    if *local == AuthState::Authenticated
      && *incoming != AuthState::LoggedOut
      && (provider_id.is_gemini() || provider_id.is_muse() || provider_id.is_generic_web())
    {
      return AuthState::Authenticated;
    }
    AuthState::Unknown
  }

  /// Content hash of a synced cookie set (order-insensitive).
  /// FNV-1a over name/domain/path/value; used only to detect
  /// "identical to what this device already imported" so sync does
  /// not rewrite cookies and reset auth_state on every round.
  /// The hash is stored, cookie values never are.
  pub(super) fn synced_cookie_content_hash(specs: &[platform::ImportedCookieSpec]) -> String {
    let mut items: Vec<String> = specs
      .iter()
      .filter(|c| !c.name.trim().is_empty())
      .map(|c| {
        format!(
          "{}\0{}\0{}\0{}",
          c.name.trim(),
          c.domain.trim().to_ascii_lowercase(),
          c.path.trim(),
          c.value
        )
      })
      .collect();
    items.sort();
    let mut hash: u64 = 0xcbf29ce484222325;
    for item in &items {
      for byte in item.bytes().chain(std::iter::once(0xff)) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
      }
    }
    format!("{hash:016x}")
  }

  #[allow(dead_code)]
  pub(super) fn collect_provider_cookie_urls(spec: &ProviderSpec) -> Vec<Url> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(u) = Url::parse(&spec.info.entry_url) {
      if seen.insert(u.as_str().to_string()) {
        urls.push(u);
      }
    }
    for origin in &spec.info.callback_origins {
      let trimmed = origin.trim().trim_end_matches('/');
      if trimmed.is_empty() {
        continue;
      }
      if let Ok(u) = Url::parse(&format!("{trimmed}/")) {
        if seen.insert(u.as_str().to_string()) {
          urls.push(u);
        }
      }
    }
    for host in spec.cookie_hosts() {
      let clean = host.trim().trim_start_matches('.').to_ascii_lowercase();
      if clean.is_empty() {
        continue;
      }
      if let Ok(u) = Url::parse(&format!("https://{clean}/")) {
        if seen.insert(u.as_str().to_string()) {
          urls.push(u);
        }
      }
      // Mobile export is URL-scoped (CookieManager.getCookie): a
      // host-only cookie set on www.<host> is invisible at the bare
      // domain URL. Probe the www variant too -- still inside the
      // already-allowed cookie scope, and the exporter reconstructs
      // it as a www host-only cookie.
      if !clean.starts_with("www.") {
        if let Ok(u) = Url::parse(&format!("https://www.{clean}/")) {
          if seen.insert(u.as_str().to_string()) {
            urls.push(u);
          }
        }
      }
    }
    urls
  }

  pub(super) async fn build_sync_bundle_payload(
    &self,
    app: &AppHandle,
    include_proxy: bool,
    account_keys: Option<&[String]>,
    include_history: bool,
    include_full_config: bool,
  ) -> Result<
    (
      crate::sync_bundle::SyncBundlePayload,
      usize,
      Vec<String>,
      Vec<String>,
    ),
    String,
  > {
    let effective_include_proxy = include_proxy || include_full_config;
    let (
      mut accounts,
      mut group_chats,
      deleted_group_chats,
      deleted_accounts,
      external_agents,
      mut cue_direct_chats,
      custom_providers,
      prompt_templates,
      prompt_templates_updated_at_ms,
      filtered_group_members,
      notes,
      proxy_pools,
      provider_order,
      app_config,
    ) = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先处理冲突后再导出".to_string());
      }
      let all_accounts = locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          !locked
            .store
            .pending_cleanup
            .iter()
            .any(|p| p.provider_id == a.provider_id && p.uuid == a.uuid)
        })
        .cloned()
        .collect::<Vec<_>>();
      let total_count = all_accounts.len();
      let selected_set = account_keys.map(|keys| {
        keys
          .iter()
          .map(|k| k.trim().to_ascii_lowercase())
          .collect::<HashSet<String>>()
      });
      let accounts = all_accounts
        .into_iter()
        .filter(|a| {
          if let Some(ref set) = selected_set {
            let key = format!(
              "{}:{}",
              a.provider_id.as_str().to_ascii_lowercase(),
              a.uuid.to_ascii_lowercase()
            );
            set.contains(&key)
          } else {
            true
          }
        })
        .map(|mut cloned| {
          if !effective_include_proxy {
            cloned.proxy_url = None;
            cloned.proxy_via_relay = false;
            cloned.proxy_pool_id = None;
            cloned.proxy_pool_node_id = None;
            cloned.proxy_session_nonce = None;
          }
          cloned
        })
        .collect::<Vec<_>>();
      if selected_set.is_some() && total_count > 0 && accounts.is_empty() {
        return Err("请至少选择一个要同步的账号".to_string());
      }
      let proxy_pools = if !effective_include_proxy {
        Vec::new()
      } else if accounts.len() < total_count {
        let referenced_pool_ids = accounts
          .iter()
          .filter_map(|a| a.proxy_pool_id.as_deref())
          .map(str::trim)
          .filter(|id| !id.is_empty())
          .collect::<HashSet<&str>>();
        locked
          .store
          .proxy_pools
          .iter()
          .filter(|pool| referenced_pool_ids.contains(pool.id.as_str()))
          .cloned()
          .collect::<Vec<_>>()
      } else {
        locked.store.proxy_pools.clone()
      };
      // Subset export: members whose account was not selected are
      // filtered out of the exported groups. Record them explicitly
      // so the receiver can tell "filtered by subset export" from
      // "deleted by sender" — otherwise the (newer-stamped) partial
      // group whole-metadata-LWW-deletes those members and the
      // commander on the receiving device.
      let mut filtered_group_members: Vec<crate::sync_bundle::FilteredGroupMember> = Vec::new();
      let mut group_chats = if accounts.len() < total_count {
        let kept_keys = accounts
          .iter()
          .map(|a| (a.provider_id.clone(), a.uuid.to_ascii_lowercase()))
          .collect::<HashSet<(ProviderId, String)>>();
        let mut exported = Vec::new();
        for mut grp in locked.store.group_chats.iter().cloned() {
          let member_kept = |m: &AccountKey| -> bool {
            let base = base_account_key(m);
            base.provider_id.is_external()
              || kept_keys.contains(&(base.provider_id, base.uuid.to_ascii_lowercase()))
          };
          for m in &grp.members {
            if !member_kept(m) {
              filtered_group_members.push(crate::sync_bundle::FilteredGroupMember {
                group_id: grp.id.clone(),
                member: m.clone(),
              });
            }
          }
          grp.members.retain(&member_kept);
          grp.member_roles.retain(|r| member_kept(&r.member));
          grp.thread_bindings.retain(|tb| member_kept(&tb.member));
          if grp.commander.as_ref().is_some_and(|c| !grp.members.contains(c)) {
            grp.commander = grp.members.first().cloned();
          }
          if grp.members.iter().any(|m| !m.provider_id.is_external()) {
            exported.push(grp);
          }
        }
        exported
      } else {
        locked.store.group_chats.clone()
      };
      let mut cue_direct_chats = if accounts.len() < total_count {
        let kept_keys = accounts
          .iter()
          .map(|a| (a.provider_id.clone(), a.uuid.to_ascii_lowercase()))
          .collect::<HashSet<(ProviderId, String)>>();
        locked
          .store
          .cue_direct_chats
          .iter()
          .cloned()
          .filter(|c| {
            let pid = c.provider_id.clone().unwrap_or_else(ProviderId::cue);
            pid.is_external() || kept_keys.contains(&(pid, c.account_uuid.to_ascii_lowercase()))
          })
          .collect::<Vec<_>>()
      } else {
        locked.store.cue_direct_chats.clone()
      };
      if include_history {
        locked.storage.include_history(&mut group_chats, &mut cue_direct_chats)?;
      }
      // Archived rows below the clear watermark (e.g. a database
      // written before the watermark existed) must not ride out in
      // an export and resurrect the cleared history elsewhere.
      for grp in &mut group_chats {
        Self::prune_group_below_clear_watermark(grp);
      }
      let app_config = if include_full_config {
        let s = &locked.store.settings;
        Some(crate::sync_bundle::SyncAppConfigBundle {
          computer_use: Some(s.computer_use.clone()),
          mcp_servers: s.mcp_servers.clone(),
          local_mcp: Some(s.local_mcp.clone()),
          local_gateway: Some(s.local_gateway.clone()),
          im_channels: s.im_channels.clone(),
          browser_bridge: Some(s.browser_bridge.clone()),
          relay_proxy: Some(s.relay_proxy.clone()),
          preferences: Some(crate::sync_bundle::SyncAppPreferences {
            minimize_to_tray: Some(s.minimize_to_tray),
            prevent_sleep: Some(s.prevent_sleep),
            global_shortcut: Some(s.global_shortcut.clone()),
            ui_zoom_percent: Some(s.ui_zoom_percent),
            auto_approve: Some(s.auto_approve),
            isolate_same_proxy_keep_alive: Some(s.isolate_same_proxy_keep_alive),
            // Perf preferences are device-local: exporting them would let
            // one device re-raise the warm pool / polling on another.
            max_warm_desktop_views: None,
            idle_reclaim_mins: Some(s.idle_reclaim_mins),
            silent_sync_interval_mins: None,
            enable_protocol_transport: Some(s.enable_protocol_transport),
            reply_notification_enabled: None,
            reply_sound_enabled: None,
            reply_sound_preset: Some(s.reply_sound_preset.clone()),
            reply_sound_volume: Some(s.reply_sound_volume),
            notify_only_when_background: Some(s.notify_only_when_background),
            ai_note_access_enabled: Some(s.ai_note_access_enabled),
            translation_engine: Some(s.translation_engine.clone()),
            translation_target_lang: Some(s.translation_target_lang.clone()),
            translation_secondary_lang: Some(s.translation_secondary_lang.clone()),
            translation_muse_uuids: s.translation_muse_uuids.clone(),
          }),
        })
      } else {
        None
      };
      (
        accounts,
        group_chats,
        locked.store.deleted_group_chats.clone(),
        locked.store.deleted_accounts.clone(),
        locked.store.external_agents.clone(),
        cue_direct_chats,
        locked.store.custom_providers.clone(),
        locked.store.prompt_templates.clone(),
        locked.store.prompt_templates_updated_at_ms,
        filtered_group_members,
        locked.store.notes.clone(),
        proxy_pools,
        locked.store.settings.provider_order.clone(),
        app_config,
      )
    };

    let mut account_cookies: std::collections::BTreeMap<String, Vec<platform::ImportedCookieSpec>> =
      std::collections::BTreeMap::new();
    let mut dot_oauth_credentials: std::collections::BTreeMap<
      String,
      crate::protocol_dot::DotOAuthCredentials,
    > = std::collections::BTreeMap::new();
    let mut cookie_account_count = 0usize;
    let mut incomplete_cookie_accounts: Vec<String> = Vec::new();
    let mut withheld_cookie_accounts: Vec<String> = Vec::new();
    let profiles_root = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.join("profiles")
    };

    for acc in &accounts {
      let Some(spec) = resolve_provider(&acc.provider_id) else {
        continue;
      };
      if !spec.info.enabled {
        continue;
      }
      let key_str = format!("{}:{}", acc.provider_id.as_str(), acc.uuid);
      #[allow(unused_assignments)]
      let mut cookie_read: Result<Vec<platform::ImportedCookieSpec>, String> = Ok(Vec::new());
      #[allow(unused_assignments)]
      let mut cookie_read_supported = true;

      #[cfg(target_os = "macos")]
      {
        let _ = app;
        cookie_read = match Uuid::parse_str(&acc.uuid) {
          Ok(parsed_uuid) => {
            platform::read_macos_cookie_specs_for_hosts(app, parsed_uuid, spec.cookie_hosts())
              .await
          }
          Err(_) => Err("账号资料标识无效".to_string()),
        };
      }

      #[cfg(windows)]
      {
        let key = AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        };
        cookie_read = self
          .read_windows_cookie_specs_for_hosts(app, &key, spec.cookie_hosts())
          .await;
      }

      #[cfg(mobile)]
      {
        let urls = Self::collect_provider_cookie_urls(&spec)
          .into_iter()
          .map(|u| u.to_string())
          .collect::<Vec<_>>();
        cookie_read = platform::mobile::export_profile_cookies(
          app,
          &acc.uuid,
          spec.cookie_hosts(),
          urls,
        )
        .await
        .map(|list| {
          list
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
            .collect()
        });
      }

      #[cfg(not(any(target_os = "macos", windows, mobile)))]
      {
        let _ = (app, &spec);
        cookie_read_supported = false;
      }

      let read_failed = cookie_read.is_err();
      if let Err(err) = &cookie_read {
        eprintln!(
          "[sync-bundle] cookie read failed {} {}: {}",
          acc.provider_id.as_str(),
          acc.uuid,
          err
        );
      }
      let mut cookie_specs = cookie_read.unwrap_or_default();
      if acc.provider_id.is_gemini() && !cookie_specs.is_empty() {
        // Protocol rotation persists the newest __Secure-1PSIDTS only
        // in gemini_rotated_cookie.json; merge it so the snapshot
        // carries the freshest TS, not just the profile copy.
        crate::protocol_gemini::merge_persisted_rotated_ts_into_specs(
          &profiles_root.join(&acc.uuid),
          &mut cookie_specs,
        );
        // Collapse Android double-scope copies (.gemini.google.com
        // + .google.com) to one .google.com copy per auth name,
        // newest wins, before the snapshot is built.
        cookie_specs =
          crate::protocol_gemini::normalize_gemini_export_specs(cookie_specs);
      }

      if acc.provider_id.is_hark() && !cookie_specs.is_empty() {
        // Same-name scope copies collapse domain-rank/newest-wins
        // before the snapshot, on every platform (mobile export
        // order must not replay a stale session).
        cookie_specs = crate::protocol_hark::normalize_hark_cookie_specs(cookie_specs);
      }
      let has_key_cookie =
        Self::sync_specs_have_key_cookie(&acc.provider_id, &cookie_specs);
      let gemini_export_blocked = acc.provider_id.is_gemini()
        && !Self::gemini_sync_cookie_export_allowed(
          &acc.auth_state,
          acc.bound_identity_email.as_deref(),
          acc.identity_mismatch,
        );
      if gemini_export_blocked && !cookie_specs.is_empty() {
        eprintln!(
          "[sync-bundle] gemini cookie export withheld (unverified/unbound/mismatch) {}",
          acc.uuid
        );
        cookie_specs.clear();
      }
      let mut has_account_auth = false;
      if !cookie_specs.is_empty() {
        account_cookies.insert(key_str.clone(), cookie_specs);
        has_account_auth = true;
      }
      if acc.provider_id.is_dot() {
        let dot_profile_dir = profiles_root.join(&acc.uuid);
        if let Some(creds) = crate::protocol_dot::load_oauth_credentials(&dot_profile_dir) {
          dot_oauth_credentials.insert(key_str.clone(), creds);
          has_account_auth = true;
        }
      }
      if has_account_auth {
        cookie_account_count += 1;
      }
      // A withheld Gemini cookie (unverified / unbound / mismatch)
      // is incomplete too: it must keep the dirty marker and retry
      // instead of silently consuming it, or the login never syncs
      // even after binding later succeeds.
      let gemini_withheld_incomplete = Self::gemini_withheld_counts_incomplete(
        gemini_export_blocked,
        &acc.auth_state,
        acc.auth_updated_at_ms,
      );
      let incomplete = gemini_withheld_incomplete
        || (cookie_read_supported
          && !gemini_export_blocked
          && Self::sync_cookie_snapshot_incomplete(
            Self::account_expects_synced_cookie(&acc.auth_state, acc.auth_updated_at_ms),
            read_failed,
            has_key_cookie || (acc.provider_id.is_dot() && has_account_auth),
          ));
      if incomplete {
        eprintln!(
          "[sync-bundle] incomplete cookie snapshot {} {} read_failed={}",
          acc.provider_id.as_str(),
          acc.uuid,
          read_failed
        );
        if gemini_withheld_incomplete {
          withheld_cookie_accounts.push(key_str.clone());
        }
        incomplete_cookie_accounts.push(key_str);
      }
    }

    if account_keys.is_none() {
      // Metadata must not outrun the cookie: a Gemini account whose
      // cookie export is gated (Unknown / unbound / mismatch) is
      // withheld from auto-sync entirely, otherwise receivers get a
      // cookie-less account, click in, and get judged logged out
      // before the verified snapshot (with cookie) arrives. Once
      // verified+bound the next push carries metadata and cookie
      // together. LoggedOut accounts still sync (no cookie is
      // expected; receivers land on the Cookie-import card), and an
      // explicit manual export (account_keys selected) is untouched.
      accounts.retain(|a| {
        !a.provider_id.is_gemini()
          || Self::gemini_metadata_retained_in_auto_sync(
            &a.auth_state,
            a.bound_identity_email.as_deref(),
            a.identity_mismatch,
          )
      });
    }
    let mut payload = crate::sync_bundle::SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: now_ms(),
      source_platform: platform::current_platform_name().to_string(),
      accounts,
      account_cookies,
      dot_oauth_credentials,
      group_chats,
      deleted_group_chats,
      deleted_accounts,
      external_agents,
      cue_direct_chats,
      custom_providers,
      prompt_templates,
      prompt_templates_updated_at_ms,
      filtered_group_members,
      notes,
      proxy_pools,
      provider_order,
      app_config,
      bundle_kind: None,
    };
    // Text-only sync, unconditional at the single build point:
    // every payload leaving this device (cloud, export, LAN,
    // relay) strips embedded media bytes and keeps placeholder
    // metadata. Old bundles with media still read on apply.
    let (stripped_media_count, stripped_media_bytes) =
      crate::sync_bundle::strip_sync_media(&mut payload);
    Self::log_sync_payload_segments(&payload, stripped_media_count, stripped_media_bytes);
    Ok((
      payload,
      cookie_account_count,
      incomplete_cookie_accounts,
      withheld_cookie_accounts,
    ))
  }

  /// Drop the inline `data:` URL of a media attachment for
  /// text-only sync, keeping placeholder metadata (name / mime
  /// / size / content sha / local_path). Returns stripped byte
  /// count (0 = untouched, e.g. a remote http URL).
  pub(super) fn strip_blobbed_media_data_url(
    m: &mut crate::storage::GroupMediaAttachment,
  ) -> usize {
    crate::sync_bundle::strip_media_attachment_for_sync(m)
  }

  /// Cheap serialized-size estimate from segment lengths (no
  /// serialization, no copies) for the pre-encryption volume gate.
  pub(super) fn estimate_sync_payload_bytes(
    payload: &crate::sync_bundle::SyncBundlePayload,
  ) -> usize {
    let mut total = 4096usize;
    total += payload.accounts.len() * 1024;
    total += payload
      .account_cookies
      .values()
      .flatten()
      .map(|c| c.name.len() + c.value.len() + c.domain.len() + c.path.len() + 128)
      .sum::<usize>();
    let scan = |msgs: &[GroupChatMessage]| -> usize {
      msgs
        .iter()
        .map(|msg| {
          msg.content.len()
            + 512
            + msg.media.iter().map(|m| m.url.len() + 256).sum::<usize>()
            + msg.task.as_ref().map_or(0, |t| t.prompt.len() + 512)
        })
        .sum()
    };
    for grp in &payload.group_chats {
      total += grp.shared_context.len() + 1024 + scan(&grp.messages);
    }
    for dc in &payload.cue_direct_chats {
      total += scan(&dc.messages);
      for topic in &dc.archived_topics {
        total += scan(&topic.messages);
      }
    }
    total += payload
      .notes
      .iter()
      .map(|n| n.title.len() + n.content.len() + 256)
      .sum::<usize>();
    total
  }

  /// Segment sizes for snapshot bloat diagnosis. Lengths only —
  /// never message, cookie or credential content.
  fn log_sync_payload_segments(
    payload: &crate::sync_bundle::SyncBundlePayload,
    stripped_media_count: usize,
    stripped_media_bytes: usize,
  ) {
    let cookie_bytes: usize = payload
      .account_cookies
      .values()
      .flatten()
      .map(|c| c.name.len() + c.value.len() + c.domain.len() + c.path.len())
      .sum();
    let (mut content_bytes, mut media_url_bytes, mut task_prompt_bytes, mut msg_count) =
      (0usize, 0usize, 0usize, 0usize);
    let mut scan = |msgs: &[GroupChatMessage]| {
      for msg in msgs {
        msg_count += 1;
        content_bytes += msg.content.len();
        media_url_bytes += msg.media.iter().map(|m| m.url.len()).sum::<usize>();
        if let Some(task) = &msg.task {
          task_prompt_bytes += task.prompt.len();
        }
      }
    };
    for grp in &payload.group_chats {
      scan(&grp.messages);
    }
    for dc in &payload.cue_direct_chats {
      scan(&dc.messages);
      for topic in &dc.archived_topics {
        scan(&topic.messages);
      }
    }
    let note_bytes: usize = payload
      .notes
      .iter()
      .map(|n| n.title.len() + n.content.len())
      .sum();
    eprintln!(
      "[sync-size] payload segments accounts={} cookie_bytes={} groups={} messages={} content_bytes={} media_url_bytes={} task_prompt_bytes={} notes={} note_bytes={} stripped_media={} stripped_bytes={}",
      payload.accounts.len(),
      cookie_bytes,
      payload.group_chats.len(),
      msg_count,
      content_bytes,
      media_url_bytes,
      task_prompt_bytes,
      payload.notes.len(),
      note_bytes,
      stripped_media_count,
      stripped_media_bytes
    );
  }

  /// Terminal replies outrank in-flight ones when the same message id is
  /// merged from two devices: a completed reply must repair a copy that is
  /// still Streaming/Error on another device, and a stale in-flight copy
  /// must never downgrade a finished one.
  fn message_status_rank(status: GroupReplyStatus) -> u8 {
    match status {
      GroupReplyStatus::Done => 3,
      GroupReplyStatus::NeedsAuth | GroupReplyStatus::Error => 2,
      GroupReplyStatus::WaitingApproval => 1,
      GroupReplyStatus::Queued
      | GroupReplyStatus::Sending
      | GroupReplyStatus::Streaming => 0,
    }
  }


  pub(super) fn next_metadata_stamp(prev_ts: u64, now: u64) -> u64 {
    now.max(prev_ts.saturating_add(1))
  }

  fn group_metadata_fingerprint(g: &GroupChatRecord) -> String {
    format!(
      "{:?}|{:?}|{:?}|{:?}|{}|{:?}|{}|{:?}|{}|{}|{}|{:?}|{:?}|{:?}|{:020}",
      g.name, g.members, g.member_roles, g.workflow_mode, g.max_relay_hops,
      g.commander, g.shared_context, g.shared_skills, g.cross_member_context,
      g.allow_relay_return, g.max_revisits_per_member, g.automation,
      g.thread_bindings, g.relay_templates, g.messages_cleared_at_ms
    )
  }

  /// Drop every message/task card at or below the group's clear
  /// watermark. Also strips any stale watermark copy riding in the
  /// flattened `extra` (legacy snake_case key, or an old client's
  /// round-tripped unknown field) so serialization never emits the
  /// key twice with different values.
  pub(super) fn prune_group_below_clear_watermark(g: &mut GroupChatRecord) {
    g.extra.remove("messagesClearedAtMs");
    g.extra.remove("messages_cleared_at_ms");
    let watermark = g.messages_cleared_at_ms;
    if watermark == 0 {
      return;
    }
    g.messages.retain(|m| m.created_at_ms > watermark);
    g.task_cards.retain(|c| c.created_at_ms > watermark);
  }

  /// Advance the clear watermark monotonically for a local
  /// clear/new-topic: max(now, previous + 1), so a second clear in
  /// the same millisecond (or a backwards clock) still strictly
  /// raises the tombstone past everything cleared before it.
  pub(super) fn bump_group_clear_watermark(g: &mut GroupChatRecord, now: u64) -> u64 {
    let watermark = now.max(g.messages_cleared_at_ms.saturating_add(1));
    g.messages_cleared_at_ms = watermark;
    watermark
  }

  /// Realtime/local-append intercept: a message created at or
  /// below the clear watermark is cleared history replaying.
  pub(super) fn group_message_blocked_by_clear_watermark(
    g: &GroupChatRecord,
    message: &GroupChatMessage,
  ) -> bool {
    g.messages_cleared_at_ms > 0 && message.created_at_ms <= g.messages_cleared_at_ms
  }

  pub(super) fn group_metadata_equal(a: &GroupChatRecord, b: &GroupChatRecord) -> bool {
    Self::group_metadata_fingerprint(a) == Self::group_metadata_fingerprint(b)
  }

  /// Stamp a group after a local metadata write iff it really changed.
  pub(super) fn stamp_group_metadata_if_changed(
    g: &mut GroupChatRecord,
    before: &GroupChatRecord,
    now: u64,
  ) -> bool {
    if Self::group_metadata_equal(g, before) {
      return false;
    }
    g.metadata_updated_at_ms = Self::next_metadata_stamp(before.metadata_updated_at_ms, now);
    true
  }

  /// First occurrence wins, matching the bundle member reconcile
  /// and the proxy-pool node union. A repeated key inside an
  /// inbound record is a malformed/poisoned copy, and the SQLite
  /// writer hard-fails the whole save on a duplicate (owner, id)
  /// row, so duplicates must never land in the store: one poisoned
  /// record would make every later save fail. Returns true when
  /// anything was dropped.
  fn dedup_by_key<T, K: Eq + std::hash::Hash>(items: &mut Vec<T>, key: impl Fn(&T) -> K) -> bool {
    let before = items.len();
    let mut seen: HashSet<K> = HashSet::with_capacity(items.len());
    items.retain(|item| seen.insert(key(item)));
    items.len() != before
  }

  /// Collapse duplicate-key collections inside one group record.
  /// Members/roles/skills keep the first copy (bundle reconcile
  /// keeps the first member; role/skill lookups find the first);
  /// bindings/templates keep the strictly newer stamp (tie keeps
  /// first, like the not-applied template merge); task cards keep
  /// the later copy at greater-or-equal stamp, exactly like the
  /// per-card merge in `merge_group_record`. No-op on a
  /// well-formed record.
  fn dedup_group_record_collections(g: &mut GroupChatRecord) {
    Self::dedup_by_key(&mut g.members, |m| m.clone());
    Self::dedup_by_key(&mut g.member_roles, |r| r.member.clone());
    Self::dedup_by_key(&mut g.shared_skills, |skill| skill.id.clone());
    let mut bindings: Vec<GroupThreadBinding> = Vec::with_capacity(g.thread_bindings.len());
    for binding in std::mem::take(&mut g.thread_bindings) {
      if let Some(cur) = bindings.iter_mut().find(|b| b.member == binding.member) {
        if binding.updated_at_ms > cur.updated_at_ms {
          *cur = binding;
        }
      } else {
        bindings.push(binding);
      }
    }
    g.thread_bindings = bindings;
    let mut cards: Vec<GroupTaskCard> = Vec::with_capacity(g.task_cards.len());
    for card in std::mem::take(&mut g.task_cards) {
      if let Some(cur) = cards.iter_mut().find(|c| c.id == card.id) {
        if card.updated_at_ms >= cur.updated_at_ms {
          *cur = card;
        }
      } else {
        cards.push(card);
      }
    }
    g.task_cards = cards;
    let mut templates: Vec<GroupRelayTemplate> = Vec::with_capacity(g.relay_templates.len());
    for tpl in std::mem::take(&mut g.relay_templates) {
      if let Some(cur) = templates.iter_mut().find(|t| t.id == tpl.id) {
        if tpl.updated_at_ms > cur.updated_at_ms {
          *cur = tpl;
        }
      } else {
        templates.push(tpl);
      }
    }
    g.relay_templates = templates;
  }

  /// Normalize and collapse duplicates inside one inbound message
  /// list (new group / new direct chat / new topic), with the same
  /// pair-merge used when merging into an existing conversation:
  /// exact id first, then a compatible remote_id, rank/stamp/length
  /// decides content and metadata absorbs either way. Without this
  /// a repeated message id lands verbatim and every later save
  /// hard-fails in the SQLite writer.
  fn dedup_incoming_messages(messages: &mut Vec<GroupChatMessage>) {
    let incoming = std::mem::take(messages)
      .into_iter()
      .map(|mut message| {
        let rewritten_error = Self::normalize_incoming_message(&mut message);
        (message, rewritten_error)
      })
      .collect();
    let mut deduped = Vec::new();
    Self::merge_chat_messages_incoming(&mut deduped, incoming);
    *messages = deduped;
  }

  /// Prepare a brand-new inbound group (bundle or realtime
  /// GroupUpsert) for the store: clear-watermark prune, duplicate
  /// keys collapsed, messages normalized and de-duplicated.
  fn normalize_new_incoming_group(group: &mut GroupChatRecord) {
    Self::prune_group_below_clear_watermark(group);
    Self::dedup_group_record_collections(group);
    Self::dedup_incoming_messages(&mut group.messages);
  }

  /// Proxy subscription nodes keep the first copy per id, matching
  /// the bundle union rule (an existing node is never replaced by
  /// a same-id copy in the union branch).
  fn dedup_proxy_nodes(nodes: &mut Vec<SubscriptionNode>) -> bool {
    Self::dedup_by_key(nodes, |node| node.id.clone())
  }

  /// Whole-group metadata LWW shared by bundle + realtime event.
  /// Newer stamp wins whole (name/members/roles/workflow/commander/
  /// shared/skills/cross/automation/thread_bindings); an older or
  /// unstamped copy never rolls back a stamped local group. Both
  /// unstamped = legacy peers, incoming applies (old-client rename
  /// still propagates). Equal non-zero stamps tie-break on the
  /// metadata fingerprint so two devices converge deterministically.
  /// Relay templates are part of the metadata group (whole-list
  /// LWW, so template deletion propagates); messages/task-cards
  /// merge separately per item.
  /// Returns whether metadata was applied.
  pub(super) fn merge_group_record(
    existing: &mut GroupChatRecord,
    mut incoming: GroupChatRecord,
  ) -> bool {
    let local_ts = existing.metadata_updated_at_ms;
    let incoming_ts = incoming.metadata_updated_at_ms;
    // Clear tombstone merges unconditionally as max(local, incoming)
    // BEFORE any union: a stale bundle/event must not resurrect
    // cleared messages or task cards, and an incoming watermark
    // must prune old local copies even when its metadata stamp
    // loses the LWW comparison below. Messages created after the
    // watermark (post-clear traffic from either side) survive.
    let watermark = existing
      .messages_cleared_at_ms
      .max(incoming.messages_cleared_at_ms);
    existing.messages_cleared_at_ms = watermark;
    incoming.messages_cleared_at_ms = watermark;
    Self::prune_group_below_clear_watermark(existing);
    Self::prune_group_below_clear_watermark(&mut incoming);
    // Duplicate keys must never land (the SQLite writer hard-fails
    // every save on a repeated group_members row): the realtime
    // GroupUpsert path clones members whole without the bundle
    // reconcile, so collapse both sides here, before the metadata
    // fingerprint, and heal an already-poisoned local copy even
    // when the incoming metadata loses the LWW comparison.
    Self::dedup_group_record_collections(existing);
    Self::dedup_group_record_collections(&mut incoming);
    let apply = incoming_ts > local_ts
      || (incoming_ts == 0 && local_ts == 0)
      || (incoming_ts == local_ts
        && incoming_ts > 0
        && Self::group_metadata_fingerprint(&incoming)
          > Self::group_metadata_fingerprint(existing));
    let merged_report_date = match (
      existing.automation.last_daily_report_date.clone(),
      incoming.automation.last_daily_report_date.clone(),
    ) {
      (Some(a), Some(b)) => Some(if a >= b { a } else { b }),
      (Some(a), None) => Some(a),
      (None, b) => b,
    };
    if apply {
      let keep_members = incoming.members.is_empty() && !existing.members.is_empty();
      let (old_members, old_roles, old_cmd, old_bindings) = (
        existing.members.clone(),
        existing.member_roles.clone(),
        existing.commander.clone(),
        existing.thread_bindings.clone(),
      );
      existing.name = incoming.name.clone();
      existing.members = incoming.members.clone();
      existing.member_roles = incoming.member_roles.clone();
      existing.workflow_mode = incoming.workflow_mode;
      existing.max_relay_hops = incoming.max_relay_hops;
      existing.commander = incoming.commander.clone();
      existing.shared_context = incoming.shared_context.clone();
      existing.shared_skills = incoming.shared_skills.clone();
      existing.cross_member_context = incoming.cross_member_context;
      existing.allow_relay_return = incoming.allow_relay_return;
      existing.max_revisits_per_member = incoming.max_revisits_per_member;
      existing.automation = incoming.automation.clone();
      existing.thread_bindings = incoming.thread_bindings.clone();
      existing.relay_templates = incoming.relay_templates.clone();
      if keep_members {
        existing.members = old_members;
        existing.member_roles = old_roles;
        existing.commander = old_cmd;
        existing.thread_bindings = old_bindings;
      }
      existing.metadata_updated_at_ms = incoming_ts.max(local_ts);
    }
    existing.automation.last_daily_report_date = merged_report_date;
    for card in incoming.task_cards {
      if let Some(cur) = existing.task_cards.iter_mut().find(|c| c.id == card.id) {
        if card.updated_at_ms >= cur.updated_at_ms {
          *cur = card;
        }
      } else {
        existing.task_cards.push(card);
      }
    }
    if !apply {
      // Metadata lost: never add a template the stamped local
      // group no longer has (deleted locally / newer metadata),
      // or an older snapshot resurrects it. Same-id edits still
      // merge by the template's own clock; both-unstamped legacy
      // peers keep the old union behaviour.
      for tpl in incoming.relay_templates {
        if let Some(cur) = existing.relay_templates.iter_mut().find(|x| x.id == tpl.id) {
          if tpl.updated_at_ms > cur.updated_at_ms {
            *cur = tpl;
          }
        } else if local_ts == 0 && incoming_ts == 0 {
          existing.relay_templates.push(tpl);
        }
      }
    }
    // Unknown fields union: authoritative only when the metadata
    // group applied, otherwise fill-missing so a stale snapshot
    // cannot overwrite newer unknown fields.
    if apply {
      Self::merge_extra_overwrite(&mut existing.extra, &incoming.extra);
    } else {
      Self::merge_extra_fill_missing(&mut existing.extra, &incoming.extra);
    }
    existing.extra.remove("messagesClearedAtMs");
    existing.extra.remove("messages_cleared_at_ms");
    // Group snapshots normalize in-flight copies exactly like
    // direct snapshots; the rewritten-Error flag feeds the echo
    // guard so a snapshot echo cannot kill a local live stream.
    let incoming_messages = std::mem::take(&mut incoming.messages)
      .into_iter()
      .map(|mut message| {
        let rewritten_error = Self::normalize_incoming_message(&mut message);
        (message, rewritten_error)
      })
      .collect();
    Self::merge_chat_messages_incoming(&mut existing.messages, incoming_messages);
    apply
  }

  /// External-agent LWW. Pure API members merge whole (rename/model/
  /// key propagate) only when neither side is hosted on this device.
  /// A copy hosted on THIS device (existing.host == local) is owned
  /// here: a non-host device only ever holds a display copy with the
  /// key/command blanked, so its newer rename stamp syncing back must
  /// merge display fields only (name/model/computer-use) and never
  /// overwrite the host key/command/base_url/args. The same
  /// display-only rule applies to a remote-hosted incoming copy.
  /// Equal non-zero stamps tie-break on a deterministic fingerprint
  /// so two devices converge instead of flip-flopping; both unstamped
  /// = legacy, incoming applies.
  pub(super) fn merge_external_agent_record(
    existing: &mut ExternalAgentRecord,
    incoming: ExternalAgentRecord,
    local_device_id: &str,
  ) -> bool {
    if incoming.updated_at_ms < existing.updated_at_ms {
      return false;
    }
    let local_id = local_device_id.trim();
    let locally_hosted = !local_id.is_empty()
      && existing
        .host_device_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|hid| hid == local_id);
    let remote_hosted = incoming
      .host_device_id
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .is_some_and(|hid| hid != local_id);
    let display_only = locally_hosted || remote_hosted;
    if incoming.updated_at_ms == existing.updated_at_ms && incoming.updated_at_ms > 0 {
      // Deterministic tie-break. Display-only copies compare only the
      // fields they may merge (an empty incoming model keeps the
      // local one, so it compares as the local model); full copies
      // compare every mutable field.
      let fingerprint = |r: &ExternalAgentRecord, model: &str| {
        if display_only {
          format!(
            "{:?}|{:?}|{}",
            r.name, model, r.enable_computer_use
          )
        } else {
          format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}|{:?}|{:?}",
            r.kind,
            r.name,
            r.base_url,
            r.api_key,
            r.model,
            r.command,
            r.args,
            r.workdir,
            r.provider_preset,
            r.supports_vision,
            r.enable_computer_use,
            r.host_device_id,
            r.host_device_name
          )
        }
      };
      let incoming_model = if incoming.model.is_empty() {
        existing.model.as_str()
      } else {
        incoming.model.as_str()
      };
      if fingerprint(&incoming, incoming_model)
        <= fingerprint(existing, existing.model.as_str())
      {
        return false;
      }
    }
    let before = existing.clone();
    if display_only {
      existing.name = incoming.name.clone();
      if !incoming.model.is_empty() {
        existing.model = incoming.model.clone();
      }
      existing.enable_computer_use = incoming.enable_computer_use;
      if remote_hosted && !locally_hosted {
        existing.host_device_id = incoming.host_device_id.clone();
        existing.host_device_name = incoming.host_device_name.clone();
      }
      // Locally hosted: host identity, key, command, base_url, args,
      // workdir and vision stay exactly as the host saved them.
    } else {
      existing.kind = incoming.kind;
      existing.name = incoming.name.clone();
      existing.base_url = incoming.base_url.clone();
      existing.api_key = incoming.api_key.clone();
      existing.model = incoming.model.clone();
      existing.command = incoming.command.clone();
      existing.args = incoming.args.clone();
      existing.workdir = incoming.workdir.clone();
      existing.provider_preset = incoming.provider_preset.clone();
      existing.supports_vision = incoming.supports_vision;
      existing.enable_computer_use = incoming.enable_computer_use;
      if incoming.host_device_id.is_some() {
        existing.host_device_id = incoming.host_device_id.clone();
        existing.host_device_name = incoming.host_device_name.clone();
      }
    }
    existing.updated_at_ms = existing.updated_at_ms.max(incoming.updated_at_ms);
    *existing != before
  }

  /// Reconcile an incoming bundle group against local account
  /// availability before the whole-metadata LWW merge.
  ///
  /// Members the sender still has but whose account is missing on
  /// this device (filtered) are refilled from the existing local
  /// group, together with their role/thread-binding/commander, so a
  /// filtered copy cannot swallow them. Members absent from the
  /// incoming copy altogether were deleted by the sender: they are
  /// never refilled, even when some other member was filtered.
  /// Roles/bindings of members that survive are kept from the
  /// incoming copy; for refilled (missing-account) members a role or
  /// binding the incoming copy lacks (dropped by the sender-side
  /// account filter) is restored from the existing group instead of
  /// being lost. A commander pointing at a member that does not
  /// survive falls back to the existing commander when it survives,
  /// else the first surviving member.
  ///
  /// `subset_filtered` marks members the sender omitted only
  /// because a subset export did not select their account (see
  /// `FilteredGroupMember`): absent from the incoming copy, but
  /// NOT sender-deleted. Those are refilled from the existing
  /// group (role/binding/commander restored) so a newer-stamped
  /// partial export cannot whole-table-delete local members.
  pub(super) fn reconcile_bundle_group_members(
    grp: &mut GroupChatRecord,
    existing: Option<&GroupChatRecord>,
    member_valid: impl Fn(&AccountKey) -> bool,
    subset_filtered: &[AccountKey],
  ) {
    let incoming_members = grp.members.clone();
    let mut final_members: Vec<AccountKey> = Vec::new();
    let mut refilled: Vec<AccountKey> = Vec::new();
    for m in &incoming_members {
      if final_members.contains(m) {
        continue;
      }
      if member_valid(m) {
        final_members.push(m.clone());
      } else if existing.is_some_and(|e| e.members.contains(m)) {
        // Sender still has this member; only the account is missing
        // here. Keep the member (in sender order) instead of letting
        // whole-group LWW swallow it.
        final_members.push(m.clone());
        refilled.push(m.clone());
      }
    }
    // Subset-filtered members: absent incoming but explicitly
    // marked not-deleted. Refill from the existing group in its
    // original order.
    if let Some(existing) = existing {
      for m in &existing.members {
        if subset_filtered.contains(m)
          && !incoming_members.contains(m)
          && !final_members.contains(m)
        {
          final_members.push(m.clone());
          refilled.push(m.clone());
        }
      }
    }
    grp.members = final_members;
    grp.member_roles.retain(|r| grp.members.contains(&r.member));
    grp.thread_bindings
      .retain(|tb| grp.members.contains(&tb.member));
    if let Some(existing) = existing {
      for m in &refilled {
        if !grp.member_roles.iter().any(|r| &r.member == m) {
          if let Some(role) = existing.member_roles.iter().find(|r| &r.member == m) {
            grp.member_roles.push(role.clone());
          }
        }
        if !grp.thread_bindings.iter().any(|tb| &tb.member == m) {
          if let Some(tb) = existing.thread_bindings.iter().find(|tb| &tb.member == m) {
            grp.thread_bindings.push(tb.clone());
          }
        }
      }
    }
    // A subset export rewrites commander to the first kept member
    // when the real commander was filtered out; restore it.
    let existing_commander_filtered = existing
      .and_then(|e| e.commander.as_ref())
      .is_some_and(|c| subset_filtered.contains(c) && grp.members.contains(c));
    if existing_commander_filtered {
      grp.commander = existing.and_then(|e| e.commander.clone());
    } else if grp
      .commander
      .as_ref()
      .is_some_and(|c| !grp.members.contains(c))
    {
      grp.commander = existing
        .and_then(|e| e.commander.clone())
        .filter(|c| grp.members.contains(c))
        .or_else(|| grp.members.first().cloned());
    }
  }

  /// Non-empty remote binding of a message, if any. Empty/whitespace
  /// remote ids never participate in secondary de-duplication: two
  /// unbound messages that merely share content are distinct.
  fn normalized_remote_id(message: &GroupChatMessage) -> Option<&str> {
    message
      .remote_id
      .as_deref()
      .map(str::trim)
      .filter(|remote_id| !remote_id.is_empty())
  }

  /// True when two copies share any server id — the bound
  /// `remote_id` or any persisted segment id (`remote_ids`). A Cue
  /// reply shown combined on one device (remote_id = last segment,
  /// remote_ids = every segment) and imported per-segment on
  /// another (cue-{segment}) is the same reply and must unify
  /// instead of duplicating. Segment ids are unique per server
  /// message; callers still gate on role/sender compatibility.
  fn remote_id_sets_overlap(a: &GroupChatMessage, b: &GroupChatMessage) -> bool {
    a.all_remote_ids()
      .any(|id| b.all_remote_ids().any(|other| other == id))
  }

  /// Union both copies' server-id sets into `winner`. An old client
  /// that does not know `remoteIds` strips the field when pushing
  /// back; unioning (never replacing) keeps the set alive on any
  /// device that has it, so the strip cannot flush it.
  fn absorb_remote_id_set(winner: &mut GroupChatMessage, loser: &GroupChatMessage) {
    // Segment order first, then the bound remote_id (usually last segment).
    let mut loser_ids: Vec<String> = loser.remote_ids.clone();
    if let Some(rid) = &loser.remote_id { if !loser_ids.contains(rid) { loser_ids.push(rid.clone()); } }
    winner.absorb_remote_ids(loser_ids.iter().map(String::as_str));
    if let Some(own) = winner.remote_id.clone() {
      winner.absorb_remote_ids([own.as_str()]);
    }
  }

  /// Two copies may only be unified by remote_id when they describe
  /// the same speaker: same role, and senders that do not contradict
  /// each other (a missing sender on one copy is not a contradiction).
  /// Callers already scope this to a single conversation.
  fn remote_id_merge_compatible(a: &GroupChatMessage, b: &GroupChatMessage) -> bool {
    a.role == b.role && (a.sender.is_none() || b.sender.is_none() || a.sender == b.sender)
  }

  /// Unknown-field (`extra`, serde-flattened) union, fill-missing
  /// only: keys already present locally are never overwritten.
  /// Used for group/topic/direct records, where no per-record
  /// stamp orders the unknown fields.
  fn merge_extra_fill_missing(
    dst: &mut serde_json::Map<String, serde_json::Value>,
    src: &serde_json::Map<String, serde_json::Value>,
  ) {
    for (key, value) in src {
      if !dst.contains_key(key) {
        dst.insert(key.clone(), value.clone());
      }
    }
  }

  /// Unknown-field union where the source side is authoritative
  /// (group metadata apply): source keys overwrite, local-only
  /// keys are retained so a newer client never drops fields an
  /// older peer still carries.
  fn merge_extra_overwrite(
    dst: &mut serde_json::Map<String, serde_json::Value>,
    src: &serde_json::Map<String, serde_json::Value>,
  ) {
    for (key, value) in src {
      dst.insert(key.clone(), value.clone());
    }
  }

  /// Unknown-field union ordered by a stamp (task/receipt/message
  /// task stamp): the larger stamp's value wins per key; equal
  /// stamps (including both-zero legacy) tie-break on the
  /// serialized value so both merge directions converge.
  fn merge_extra_by_stamp(
    dst: &mut serde_json::Map<String, serde_json::Value>,
    dst_stamp: u64,
    src: &serde_json::Map<String, serde_json::Value>,
    src_stamp: u64,
  ) {
    for (key, value) in src {
      let take = match dst.get(key) {
        None => true,
        Some(existing) => {
          src_stamp > dst_stamp
            || (src_stamp == dst_stamp && value.to_string() > existing.to_string())
        }
      };
      if take {
        dst.insert(key.clone(), value.clone());
      }
    }
  }

  fn task_stamp(task: &Option<Box<GroupReplyTask>>) -> u64 {
    task.as_ref().map_or(0, |task| task.task_updated_at_ms)
  }

  /// String field merge: empty fills from the other side, the
  /// larger stamp wins a real conflict, equal stamps tie-break
  /// deterministically (lexicographic max) for commutativity.
  fn merged_string(local: &str, incoming: &str, local_stamp: u64, incoming_stamp: u64) -> String {
    if local.is_empty() {
      incoming.to_string()
    } else if incoming.is_empty() || local == incoming {
      local.to_string()
    } else if incoming_stamp > local_stamp {
      incoming.to_string()
    } else if local_stamp > incoming_stamp {
      local.to_string()
    } else if incoming > local {
      incoming.to_string()
    } else {
      local.to_string()
    }
  }

  fn merged_option_string(
    local: &Option<String>,
    incoming: &Option<String>,
    local_stamp: u64,
    incoming_stamp: u64,
  ) -> Option<String> {
    let local = local.as_deref().filter(|value| !value.is_empty());
    let incoming = incoming.as_deref().filter(|value| !value.is_empty());
    match (local, incoming) {
      (None, None) => None,
      (Some(value), None) => Some(value.to_string()),
      (None, Some(value)) => Some(value.to_string()),
      (Some(a), Some(b)) => Some(Self::merged_string(a, b, local_stamp, incoming_stamp)),
    }
  }

  fn merged_option<T: Clone + std::fmt::Debug>(
    local: &Option<T>,
    incoming: &Option<T>,
    local_stamp: u64,
    incoming_stamp: u64,
  ) -> Option<T> {
    match (local, incoming) {
      (None, other) => other.clone(),
      (other, None) => other.clone(),
      (Some(a), Some(b)) => {
        if incoming_stamp > local_stamp
          || (incoming_stamp == local_stamp && format!("{b:?}") > format!("{a:?}"))
        {
          incoming.clone()
        } else {
          local.clone()
        }
      }
    }
  }

  /// A receipt submitted at or before the abandon/clear tombstone
  /// is dead: it must never resurrect through a stale copy. A
  /// zero submitted stamp (legacy receipt) is also dead once a
  /// tombstone exists; with no tombstone it is kept as before.
  fn receipt_survives_tombstone(submitted_at_ms: u64, cleared_at_ms: u64) -> bool {
    cleared_at_ms == 0 || submitted_at_ms > cleared_at_ms
  }

  fn merge_muse_receipt(
    local: Option<crate::storage::MuseReceipt>,
    incoming: Option<crate::storage::MuseReceipt>,
    cleared_at_ms: u64,
  ) -> Option<crate::storage::MuseReceipt> {
    let local = local.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    let incoming =
      incoming.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, a.submitted_at_ms, &b.extra, b.submitted_at_ms);
        Some(crate::storage::MuseReceipt {
          session_id: Self::merged_string(
            &a.session_id,
            &b.session_id,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          node_id: Self::merged_string(&a.node_id, &b.node_id, a.submitted_at_ms, b.submitted_at_ms),
          submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
          extra,
        })
      }
    }
  }

  fn merge_gemini_receipt(
    local: Option<crate::storage::GeminiReceipt>,
    incoming: Option<crate::storage::GeminiReceipt>,
    cleared_at_ms: u64,
  ) -> Option<crate::storage::GeminiReceipt> {
    let survives = |r: &crate::storage::GeminiReceipt| {
      Self::receipt_survives_tombstone(r.submitted_at_ms.max(0) as u64, cleared_at_ms)
    };
    let local = local.filter(|r| survives(r));
    let incoming = incoming.filter(|r| survives(r));
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        let stamp_a = a.submitted_at_ms.max(0) as u64;
        let stamp_b = b.submitted_at_ms.max(0) as u64;
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, stamp_a, &b.extra, stamp_b);
        Some(crate::storage::GeminiReceipt {
          cid: Self::merged_option_string(&a.cid, &b.cid, stamp_a, stamp_b),
          rid: Self::merged_option_string(&a.rid, &b.rid, stamp_a, stamp_b),
          rcid: Self::merged_option_string(&a.rcid, &b.rcid, stamp_a, stamp_b),
          submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
          extra,
        })
      }
    }
  }

  fn merge_external_receipt(
    local: Option<crate::storage::ExternalReceipt>,
    incoming: Option<crate::storage::ExternalReceipt>,
    cleared_at_ms: u64,
  ) -> Option<crate::storage::ExternalReceipt> {
    let local = local.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    let incoming =
      incoming.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, a.submitted_at_ms, &b.extra, b.submitted_at_ms);
        Some(crate::storage::ExternalReceipt {
          kind: Self::merged_string(&a.kind, &b.kind, a.submitted_at_ms, b.submitted_at_ms),
          request_id: Self::merged_option_string(
            &a.request_id,
            &b.request_id,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          idempotency_key: Self::merged_option_string(
            &a.idempotency_key,
            &b.idempotency_key,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
          extra,
        })
      }
    }
  }

  fn merge_hark_receipt(
    local: Option<crate::storage::HarkReceipt>,
    incoming: Option<crate::storage::HarkReceipt>,
    cleared_at_ms: u64,
  ) -> Option<crate::storage::HarkReceipt> {
    let local = local.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    let incoming =
      incoming.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    let (a, b) = match (local, incoming) {
      (None, other) => return other,
      (other, None) => return other,
      (Some(a), Some(b)) => (a, b),
    };
    // A Hark receipt is one exact submission: cid, response id,
    // idempotency key, baseline, observed ids and prompt
    // fingerprint are only meaningful as a whole group. Merging
    // them field-by-field across two submissions (a retry, a
    // cid switch, two devices) splices a Frankenstein receipt
    // that can claim another turn's reply, so a different
    // submission stamp wins whole -- including `extra`, whose
    // unknown fields may carry future anchor data.
    if a.submitted_at_ms != b.submitted_at_ms {
      return Some(if b.submitted_at_ms > a.submitted_at_ms { b } else { a });
    }
    // Equal stamps: the same submission seen by two devices
    // (one possibly on an old build without the anchor fields)
    // merges complementarily, but only when the identity fields
    // are compatible. Conflicting cid / idempotency key /
    // fingerprint means two different submissions landed in the
    // same millisecond; pick one whole receipt deterministically
    // so the merge stays commutative.
    let compatible = |x: &str, y: &str| x.is_empty() || y.is_empty() || x == y;
    let opt_compatible = |x: &Option<String>, y: &Option<String>| {
      compatible(
        x.as_deref().unwrap_or(""),
        y.as_deref().unwrap_or(""),
      )
    };
    if !compatible(&a.cid, &b.cid)
      || !opt_compatible(&a.idempotency_key, &b.idempotency_key)
      || !opt_compatible(
        &a.submitted_prompt_fingerprint,
        &b.submitted_prompt_fingerprint,
      )
    {
      let key = |r: &crate::storage::HarkReceipt| {
        (
          r.cid.clone(),
          r.idempotency_key.clone().unwrap_or_default(),
          r.submitted_prompt_fingerprint.clone().unwrap_or_default(),
          r.response_message_id.clone().unwrap_or_default(),
          r.before_message_ids_complete,
          r.before_message_ids.join("\n"),
          r.observed_message_ids.join("\n"),
        )
      };
      return Some(if key(&b) > key(&a) { b } else { a });
    }
    let mut extra = a.extra.clone();
    Self::merge_extra_by_stamp(&mut extra, a.submitted_at_ms, &b.extra, b.submitted_at_ms);
    // Baseline: a complete baseline beats an incomplete one;
    // two complete baselines union (more exclusion can only
    // refuse an old reply, never claim one). Two incomplete
    // baselines stay incomplete and empty.
    let (before_message_ids, before_message_ids_complete) =
      match (a.before_message_ids_complete, b.before_message_ids_complete) {
        (true, true) => {
          let mut union = a.before_message_ids.clone();
          for id in &b.before_message_ids {
            if !union.contains(id) {
              union.push(id.clone());
            }
          }
          (union, true)
        }
        (true, false) => (a.before_message_ids.clone(), true),
        (false, true) => (b.before_message_ids.clone(), true),
        (false, false) => (Vec::new(), false),
      };
    // Observed ids union for the same submission, capped so a
    // pathological merge cannot grow the receipt without bound.
    let mut observed_message_ids: Vec<String> = a
      .observed_message_ids
      .iter()
      .chain(b.observed_message_ids.iter())
      .cloned()
      .collect();
    observed_message_ids.sort();
    observed_message_ids.dedup();
    observed_message_ids.truncate(256);
    Some(crate::storage::HarkReceipt {
      cid: Self::merged_string(&a.cid, &b.cid, a.submitted_at_ms, b.submitted_at_ms),
      // Response id conflict within one submission is the
      // server-adopted id replacing the client-generated one;
      // either value is unique to this submission, and the
      // fallback anchors rescue a stale pick.
      response_message_id: Self::merged_option_string(
        &a.response_message_id,
        &b.response_message_id,
        a.submitted_at_ms,
        b.submitted_at_ms,
      ),
      idempotency_key: Self::merged_option_string(
        &a.idempotency_key,
        &b.idempotency_key,
        a.submitted_at_ms,
        b.submitted_at_ms,
      ),
      submitted_at_ms: a.submitted_at_ms,
      before_message_ids,
      before_message_ids_complete,
      observed_message_ids,
      submitted_prompt_fingerprint: Self::merged_option_string(
        &a.submitted_prompt_fingerprint,
        &b.submitted_prompt_fingerprint,
        a.submitted_at_ms,
        b.submitted_at_ms,
      ),
      extra,
    })
  }

  fn merge_xiaodou_receipt(
    local: Option<crate::storage::XiaodouReceipt>,
    incoming: Option<crate::storage::XiaodouReceipt>,
    cleared_at_ms: u64,
  ) -> Option<crate::storage::XiaodouReceipt> {
    let local = local.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    let incoming =
      incoming.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, a.submitted_at_ms, &b.extra, b.submitted_at_ms);
        Some(crate::storage::XiaodouReceipt {
          local_msg_id: Self::merged_string(
            &a.local_msg_id,
            &b.local_msg_id,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          conversation_id: Self::merged_option_string(
            &a.conversation_id,
            &b.conversation_id,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          question_id: Self::merged_option_string(
            &a.question_id,
            &b.question_id,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
          extra,
        })
      }
    }
  }

  fn merge_cue_receipt(
    local: Option<crate::storage::CueReceipt>,
    incoming: Option<crate::storage::CueReceipt>,
    cleared_at_ms: u64,
  ) -> Option<crate::storage::CueReceipt> {
    let local = local.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    let incoming =
      incoming.filter(|r| Self::receipt_survives_tombstone(r.submitted_at_ms, cleared_at_ms));
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, a.submitted_at_ms, &b.extra, b.submitted_at_ms);
        Some(crate::storage::CueReceipt {
          session_uid: Self::merged_string(
            &a.session_uid,
            &b.session_uid,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          user_msg_id: Self::merged_string(
            &a.user_msg_id,
            &b.user_msg_id,
            a.submitted_at_ms,
            b.submitted_at_ms,
          ),
          submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
          extra,
        })
      }
    }
  }

  /// Drop the tombstoned parts of one Dot receipt. The room part
  /// is ordered by the meta stamp, the ASB part by its own stamp:
  /// a post-abandon ASB retry (meta unstamped on an old build)
  /// keeps the ASB receipt without resurrecting the dead room,
  /// and a post-abandon room retry drops a dead ASB part.
  fn sanitize_dot_receipt(
    mut receipt: crate::protocol_dot::DotFollowupMeta,
    cleared_at_ms: u64,
  ) -> Option<crate::protocol_dot::DotFollowupMeta> {
    if cleared_at_ms == 0 {
      return Some(receipt);
    }
    let room_alive = receipt.submitted_at_ms > cleared_at_ms;
    let asb_alive = receipt
      .asb
      .as_ref()
      .is_some_and(|asb| asb.submitted_at_ms > cleared_at_ms);
    if !room_alive && !asb_alive {
      return None;
    }
    if !room_alive {
      receipt.room_id.clear();
      receipt.sent_msg_id = None;
      receipt.sent_req_id.clear();
      receipt.dot_member_user_ids.clear();
      receipt.baseline_msg_ids.clear();
      receipt.initial_remote_ids.clear();
    }
    if !asb_alive {
      receipt.asb = None;
    }
    Some(receipt)
  }

  fn merge_dot_asb_receipt(
    local: Option<crate::protocol_dot::DotAsbReceipt>,
    incoming: Option<crate::protocol_dot::DotAsbReceipt>,
  ) -> Option<crate::protocol_dot::DotAsbReceipt> {
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, a.submitted_at_ms, &b.extra, b.submitted_at_ms);
        Some(crate::protocol_dot::DotAsbReceipt {
        thread_id: Self::merged_string(
          &a.thread_id,
          &b.thread_id,
          a.submitted_at_ms,
          b.submitted_at_ms,
        ),
        client_user_message_id: Self::merged_string(
          &a.client_user_message_id,
          &b.client_user_message_id,
          a.submitted_at_ms,
          b.submitted_at_ms,
        ),
        turn_id: Self::merged_option_string(
          &a.turn_id,
          &b.turn_id,
          a.submitted_at_ms,
          b.submitted_at_ms,
        ),
        submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
        extra,
        })
      }
    }
  }

  fn merge_dot_receipt(
    local: Option<crate::protocol_dot::DotFollowupMeta>,
    incoming: Option<crate::protocol_dot::DotFollowupMeta>,
    cleared_at_ms: u64,
  ) -> Option<crate::protocol_dot::DotFollowupMeta> {
    let local = local.and_then(|r| Self::sanitize_dot_receipt(r, cleared_at_ms));
    let incoming = incoming.and_then(|r| Self::sanitize_dot_receipt(r, cleared_at_ms));
    match (local, incoming) {
      (None, other) => other,
      (other, None) => other,
      (Some(a), Some(b)) => {
        // Room and ASB parts union instead of one side winning
        // whole: a room receipt on one device and an ASB receipt
        // on the other both survive, sets union.
        let stamp_a = a
          .submitted_at_ms
          .max(a.asb.as_ref().map_or(0, |asb| asb.submitted_at_ms));
        let stamp_b = b
          .submitted_at_ms
          .max(b.asb.as_ref().map_or(0, |asb| asb.submitted_at_ms));
        let mut extra = a.extra.clone();
        Self::merge_extra_by_stamp(&mut extra, stamp_a, &b.extra, stamp_b);
        let mut initial_remote_ids: Vec<String> = a
          .initial_remote_ids
          .iter()
          .chain(b.initial_remote_ids.iter())
          .cloned()
          .collect();
        initial_remote_ids.sort();
        initial_remote_ids.dedup();
        Some(crate::protocol_dot::DotFollowupMeta {
          room_id: Self::merged_string(&a.room_id, &b.room_id, stamp_a, stamp_b),
          sent_msg_id: Self::merged_option_string(&a.sent_msg_id, &b.sent_msg_id, stamp_a, stamp_b),
          sent_req_id: Self::merged_string(&a.sent_req_id, &b.sent_req_id, stamp_a, stamp_b),
          dot_member_user_ids: a
            .dot_member_user_ids
            .union(&b.dot_member_user_ids)
            .cloned()
            .collect(),
          baseline_msg_ids: a.baseline_msg_ids.union(&b.baseline_msg_ids).cloned().collect(),
          initial_remote_ids,
          asb: Self::merge_dot_asb_receipt(a.asb, b.asb),
          submitted_at_ms: a.submitted_at_ms.max(b.submitted_at_ms),
          extra,
        })
      }
    }
  }

  fn group_task_kind_rank(kind: GroupTaskKind) -> u8 {
    match kind {
      GroupTaskKind::Reply => 0,
      GroupTaskKind::A2aRelay => 1,
      GroupTaskKind::CommanderPlan => 2,
      GroupTaskKind::CommanderWorker => 3,
      GroupTaskKind::CommanderSummary => 4,
    }
  }

  /// Field-level merge of two copies of a reply task, decoupled
  /// from which copy wins the message content/status. This is
  /// what makes abandon （放弃同步回复） propagate: the cleared
  /// tombstone and the newer task stamp travel even when the
  /// abandoning copy loses the content merge, and a stale
  /// receipt at/before the tombstone is dropped instead of
  /// resurrecting the unconfirmed marker. A retry after abandon
  /// carries a newer stamp and a post-tombstone receipt, both of
  /// which survive. Equal stamps (including both-zero legacy)
  /// enrich by OR/union so old clients keep working. The merge
  /// is commutative and idempotent.
  fn merge_task_pair(
    local: &mut Option<Box<GroupReplyTask>>,
    incoming: Option<Box<GroupReplyTask>>,
  ) {
    let (a, b) = match (local.take(), incoming) {
      (Some(a), Some(b)) => (a, b),
      (only_a, only_b) => {
        // One side only: take it, but still apply its own
        // tombstone to any stale receipt it carries.
        let mut only = only_a.or(only_b);
        if let Some(task) = only.as_deref_mut() {
          let cleared = task.submission_cleared_at_ms;
          task.dot_receipt = Self::merge_dot_receipt(task.dot_receipt.take(), None, cleared);
          task.muse_receipt = Self::merge_muse_receipt(task.muse_receipt.take(), None, cleared);
          task.hark_receipt = Self::merge_hark_receipt(task.hark_receipt.take(), None, cleared);
          task.xiaodou_receipt =
            Self::merge_xiaodou_receipt(task.xiaodou_receipt.take(), None, cleared);
          task.cue_receipt = Self::merge_cue_receipt(task.cue_receipt.take(), None, cleared);
          task.external_receipt =
            Self::merge_external_receipt(task.external_receipt.take(), None, cleared);
          task.gemini_receipt =
            Self::merge_gemini_receipt(task.gemini_receipt.take(), None, cleared);
        }
        *local = only;
        return;
      }
    };
    let a = *a;
    let b = *b;
    let stamp_a = a.task_updated_at_ms;
    let stamp_b = b.task_updated_at_ms;
    let cleared = a.submission_cleared_at_ms.max(b.submission_cleared_at_ms);
    // Flag + submitted prompt are decided by the larger task
    // stamp whole (an abandon clears both; a retry sets both),
    // never filled from the older side. Equal stamps enrich.
    let (submission_unconfirmed, submitted_prompt) = if stamp_b > stamp_a {
      (b.submission_unconfirmed, b.submitted_prompt.clone())
    } else if stamp_a > stamp_b {
      (a.submission_unconfirmed, a.submitted_prompt.clone())
    } else {
      (
        a.submission_unconfirmed || b.submission_unconfirmed,
        Self::merged_option_string(&a.submitted_prompt, &b.submitted_prompt, 0, 0),
      )
    };
    let kind = if stamp_b > stamp_a {
      b.kind
    } else if stamp_a > stamp_b {
      a.kind
    } else if Self::group_task_kind_rank(b.kind) > Self::group_task_kind_rank(a.kind) {
      b.kind
    } else {
      a.kind
    };
    let await_dispatch = if stamp_b > stamp_a {
      b.await_dispatch
    } else if stamp_a > stamp_b {
      a.await_dispatch
    } else {
      a.await_dispatch || b.await_dispatch
    };
    let mut extra = a.extra.clone();
    Self::merge_extra_by_stamp(&mut extra, stamp_a, &b.extra, stamp_b);
    *local = Some(Box::new(GroupReplyTask {
      user_msg_id: Self::merged_string(&a.user_msg_id, &b.user_msg_id, stamp_a, stamp_b),
      prompt: Self::merged_string(&a.prompt, &b.prompt, stamp_a, stamp_b),
      kind,
      instruction: Self::merged_option_string(&a.instruction, &b.instruction, stamp_a, stamp_b),
      fallback_instruction: Self::merged_option_string(
        &a.fallback_instruction,
        &b.fallback_instruction,
        stamp_a,
        stamp_b,
      ),
      attachment: Self::merged_option(&a.attachment, &b.attachment, stamp_a, stamp_b),
      dot_receipt: Self::merge_dot_receipt(a.dot_receipt, b.dot_receipt, cleared),
      muse_receipt: Self::merge_muse_receipt(a.muse_receipt, b.muse_receipt, cleared),
      hark_receipt: Self::merge_hark_receipt(a.hark_receipt, b.hark_receipt, cleared),
      xiaodou_receipt: Self::merge_xiaodou_receipt(a.xiaodou_receipt, b.xiaodou_receipt, cleared),
      cue_receipt: Self::merge_cue_receipt(a.cue_receipt, b.cue_receipt, cleared),
      external_receipt: Self::merge_external_receipt(a.external_receipt, b.external_receipt, cleared),
      gemini_receipt: Self::merge_gemini_receipt(a.gemini_receipt, b.gemini_receipt, cleared),
      submitted_prompt,
      submission_unconfirmed,
      await_dispatch,
      commander_round_limit: Self::merged_option(
        &a.commander_round_limit,
        &b.commander_round_limit,
        stamp_a,
        stamp_b,
      ),
      has_dispatch: a.has_dispatch || b.has_dispatch,
      worker_label: Self::merged_option(&a.worker_label, &b.worker_label, stamp_a, stamp_b),
      task_card_id: Self::merged_option_string(&a.task_card_id, &b.task_card_id, stamp_a, stamp_b),
      task_updated_at_ms: stamp_a.max(stamp_b),
      submission_cleared_at_ms: cleared,
      extra,
    }));
  }

  /// A Done reply is final: no unconfirmed marker, no receipts
  /// or submitted prompt left to recover, and the cleared
  /// tombstone advances to at least the Done side's task stamp
  /// so stale receipts cannot resurrect afterwards.
  fn finalize_done_message(message: &mut GroupChatMessage, done_task_stamp: u64) {
    message.error = None;
    message.pending_approval = None;
    if let Some(task) = message.task.as_deref_mut() {
      task.submission_unconfirmed = false;
      task.submitted_prompt = None;
      task.dot_receipt = None;
      task.muse_receipt = None;
      task.hark_receipt = None;
      task.xiaodou_receipt = None;
      task.cue_receipt = None;
      task.external_receipt = None;
      task.gemini_receipt = None;
      task.submission_cleared_at_ms = task
        .submission_cleared_at_ms
        .max(done_task_stamp);
    }
  }

  /// Normalize an inbound (synced) message. An in-flight copy
  /// from another device is not live here: with content and no
  /// unconfirmed submission it is a finished reply (Done); empty
  /// or submission-unconfirmed it becomes Error retaining its
  /// content and receipt, so 同步回复 can still recover it
  /// read-only instead of a partial stream being marked Done.
  /// Returns true when the copy was rewritten to Error (the
  /// echo guard in the pair merge keys on this).
  fn normalize_incoming_message(message: &mut GroupChatMessage) -> bool {
    let mut rewritten_error = false;
    if matches!(
      message.status,
      GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
    ) {
      message.stage_label = None;
      let unconfirmed = message
        .task
        .as_ref()
        .is_some_and(|task| task.submission_unconfirmed);
      if unconfirmed || message.content.trim().is_empty() {
        message.status = GroupReplyStatus::Error;
        message
          .error
          .get_or_insert_with(|| "同步时上轮回复未完成".to_string());
        rewritten_error = true;
      } else {
        message.status = GroupReplyStatus::Done;
      }
    }
    if message.status == GroupReplyStatus::Done {
      let stamp = Self::task_stamp(&message.task);
      Self::finalize_done_message(message, stamp);
    } else {
      // Apply the task's own abandon tombstone to stale
      // receipts even when this copy has no local pair.
      Self::merge_task_pair(&mut message.task, None);
    }
    rewritten_error
  }

  /// Fold identity/attachment metadata from the losing copy into the
  /// winning one. The local id stays stable (reply references and the
  /// rendered bubble keep pointing at it) and a bound remote_id is
  /// never flushed back to None by a winning copy that lacks it.
  /// The task and unknown fields merge unconditionally, decoupled
  /// from the content/status outcome.
  fn absorb_message_metadata(winner: &mut GroupChatMessage, loser: &GroupChatMessage) {
    let winner_stamp = Self::task_stamp(&winner.task);
    let loser_stamp = Self::task_stamp(&loser.task);
    winner.id = loser.id.clone();
    if Self::normalized_remote_id(winner).is_none() {
      winner.remote_id = loser.remote_id.clone();
    }
    Self::absorb_remote_id_set(winner, loser);
    if winner.created_at_ms == 0 {
      winner.created_at_ms = loser.created_at_ms;
    }
    if winner.sender.is_none() {
      winner.sender = loser.sender.clone();
    }
    if winner.sender_name.trim().is_empty() {
      winner.sender_name = loser.sender_name.clone();
    }
    if winner.targets.is_empty() {
      winner.targets = loser.targets.clone();
    }
    if winner.reply_to_id.is_none() {
      winner.reply_to_id = loser.reply_to_id.clone();
    }
    if winner.note_actions.is_empty() {
      winner.note_actions = loser.note_actions.clone();
    }
    // Fill only where the winner's status can still use them: a
    // Done/Streaming winner must not regain an approval card or
    // an error banner from the losing copy.
    if winner.pending_approval.is_none() && winner.status == GroupReplyStatus::WaitingApproval {
      winner.pending_approval = loser.pending_approval.clone();
    }
    if winner.error.is_none()
      && matches!(
        winner.status,
        GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
      )
    {
      winner.error = loser.error.clone();
    }
    Self::merge_extra_by_stamp(&mut winner.extra, winner_stamp, &loser.extra, loser_stamp);
    Self::merge_task_pair(&mut winner.task, loser.task.clone());
    // Media blobs from both sides are preserved.
    let loser_media = GroupChatMessage {
      media: loser.media.clone(),
      ..winner.clone()
    };
    Self::merge_message_media_sync_blobs(winner, &loser_media);
    for media in &loser.media {
      // Same attachment, possibly one side stripped to a sync
      // placeholder (empty url): fill the placeholder from the
      // side that still has the bytes/local file instead of
      // duplicating the entry or losing the original.
      let matched = winner.media.iter_mut().find(|m| {
        Self::media_attachments_match(m, media)
      });
      match matched {
        Some(target) => Self::fill_media_placeholder(target, media),
        None => winner.media.push(media.clone()),
      }
    }
  }

  /// Merge two copies of the same message (matched by id or by
  /// remote_id) into `local`. Rank decides content/status first
  /// (Done is never overwritten by Error), then the task stamp,
  /// then content length. Task/extra/metadata absorption runs
  /// unconditionally either way, so an abandon tombstone or a
  /// receipt on the losing copy still lands.
  fn merge_message_pair(local: &mut GroupChatMessage, message: GroupChatMessage) {
    Self::merge_message_pair_incoming(local, message, false);
  }

  fn merge_message_pair_incoming(
    local: &mut GroupChatMessage,
    message: GroupChatMessage,
    incoming_rewritten_error: bool,
  ) {
    let local_id = local.id.clone();
    let local_stamp = Self::task_stamp(&local.task);
    let incoming_stamp = Self::task_stamp(&message.task);
    let done_stamp = [local.status, message.status]
      .iter()
      .zip([local_stamp, incoming_stamp])
      .filter(|(status, _)| **status == GroupReplyStatus::Done)
      .map(|(_, stamp)| stamp)
      .max()
      .unwrap_or(0);
    // Echo guard: a rewritten-Error copy whose content is a
    // prefix of the local live stream is an echo of this very
    // reply, not a failure. Keep the local status/content and
    // only absorb task/extra/metadata from it.
    let echo_guard = incoming_rewritten_error
      && message.status == GroupReplyStatus::Error
      && matches!(
        local.status,
        GroupReplyStatus::Queued
          | GroupReplyStatus::Sending
          | GroupReplyStatus::Streaming
          | GroupReplyStatus::WaitingApproval
      )
      && local.content.starts_with(message.content.as_str());
    if echo_guard {
      Self::absorb_message_metadata(local, &message);
      local.id = local_id;
      return;
    }
    let local_rank = Self::message_status_rank(local.status);
    let incoming_rank = Self::message_status_rank(message.status);
    let incoming_wins = if incoming_rank != local_rank {
      incoming_rank > local_rank
    } else if incoming_stamp != local_stamp {
      incoming_stamp > local_stamp
    } else if message.content.len() != local.content.len() {
      message.content.len() > local.content.len()
    } else {
      // Deterministic tie-break so both directions converge.
      message.content > local.content
    };
    if incoming_wins {
      let loser_content = local.content.clone();
      let mut winner = message;
      Self::absorb_message_metadata(&mut winner, local);
      // An empty winner (e.g. Done with no text) absorbs the
      // losing copy's text but keeps its own status.
      if winner.content.trim().is_empty() && !loser_content.trim().is_empty() {
        winner.content = loser_content;
      }
      *local = winner;
    } else {
      let loser_content = message.content.clone();
      Self::absorb_message_metadata(local, &message);
      if local.content.trim().is_empty() && !loser_content.trim().is_empty() {
        local.content = loser_content;
      }
      // Same for the persisted segment set: union, never flush.
      Self::absorb_remote_id_set(local, &message);
    }
    local.id = local_id;
    if local.status == GroupReplyStatus::Done {
      Self::finalize_done_message(local, done_stamp);
    }
  }

  /// Collapse stored duplicates sharing one message id into the
  /// first copy (pair-merge, so the complete copy wins content
  /// and metadata absorbs). A repeated id is one SQLite writer
  /// row: left in place it hard-fails every save. Returns true
  /// when anything merged.
  fn collapse_same_id_duplicates(messages: &mut Vec<GroupChatMessage>, id: &str) -> bool {
    let mut keep: Option<usize> = None;
    let mut extras: Vec<usize> = Vec::new();
    for (index, message) in messages.iter().enumerate() {
      if message.id != id {
        continue;
      }
      match keep {
        None => keep = Some(index),
        Some(_) => extras.push(index),
      }
    }
    let Some(keep_index) = keep else {
      return false;
    };
    if extras.is_empty() {
      return false;
    }
    let mut removed: Vec<GroupChatMessage> = Vec::new();
    for &index in extras.iter().rev() {
      removed.push(messages.remove(index));
    }
    removed.reverse();
    for extra in removed {
      Self::merge_message_pair(&mut messages[keep_index], extra);
    }
    true
  }

  /// Collapse pre-existing duplicates of one remote_id inside a
  /// single conversation (e.g. a UUID placeholder plus its cue-{id}
  /// import) into the first copy. Returns true when anything merged.
  fn collapse_remote_id_duplicates(
    messages: &mut Vec<GroupChatMessage>,
    remote_id: &str,
    role: &str,
  ) -> bool {
    let mut keep: Option<usize> = None;
    let mut extras: Vec<usize> = Vec::new();
    for (index, message) in messages.iter().enumerate() {
      if message.role != role
        || !message.all_remote_ids().any(|id| id == remote_id)
      {
        continue;
      }
      match keep {
        None => keep = Some(index),
        Some(keep_index) => {
          if Self::remote_id_merge_compatible(&messages[keep_index], message) {
            extras.push(index);
          }
        }
      }
    }
    let Some(keep_index) = keep else {
      return false;
    };
    if extras.is_empty() {
      return false;
    }
    let mut removed: Vec<GroupChatMessage> = Vec::new();
    for &index in extras.iter().rev() {
      removed.push(messages.remove(index));
    }
    removed.reverse();
    for extra in removed {
      Self::merge_message_pair(&mut messages[keep_index], extra);
    }
    true
  }

  /// Locate the copy a message upsert should update: exact id
  /// first, then a non-empty remote_id within the same conversation
  /// (the caller scopes `messages` to one chat) with a compatible
  /// role/sender. Unbound messages never match by remote_id.
  fn find_message_upsert_index(
    messages: &[GroupChatMessage],
    message: &GroupChatMessage,
  ) -> Option<usize> {
    if let Some(index) = messages.iter().position(|m| m.id == message.id) {
      return Some(index);
    }
    if Self::normalized_remote_id(message).is_none() && message.remote_ids.is_empty() {
      return None;
    }
    messages.iter().position(|m| {
      Self::remote_id_sets_overlap(m, message)
        && Self::remote_id_merge_compatible(m, message)
    })
  }

  #[allow(dead_code)] // kept for tests / non-normalized callers
  fn find_direct_message_upsert_index(
    messages: &[GroupChatMessage],
    message: &GroupChatMessage,
  ) -> Option<usize> {
    Self::find_message_upsert_index(messages, message)
  }

  #[allow(dead_code)] // kept for tests / non-normalized callers
  fn merge_chat_messages(local: &mut Vec<GroupChatMessage>, incoming: Vec<GroupChatMessage>) {
    Self::merge_chat_messages_incoming(
      local,
      incoming.into_iter().map(|message| (message, false)).collect(),
    );
  }

  /// Snapshot merge where each incoming copy carries whether it
  /// was rewritten to Error by normalization (echo guard).
  fn merge_chat_messages_incoming(
    local: &mut Vec<GroupChatMessage>,
    incoming: Vec<(GroupChatMessage, bool)>,
  ) {
    // Heal duplicates already stored locally (UUID placeholder with
    // remote_id=R next to its cue-{R} import) before merging, so a
    // snapshot sync collapses them instead of preserving both.
    let mut deduped: Vec<GroupChatMessage> = Vec::with_capacity(local.len());
    let mut deduped_ids: HashMap<String, usize> = HashMap::new();
    let mut deduped_remote: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut collapsed = false;
    for message in local.drain(..) {
      // Index/match by every persisted segment id, not just the
      // bound remote_id: a combined bubble and a per-segment import
      // of the same reply share a segment id and must collapse.
      // Exact id matches first, exactly like the incoming phase
      // below: two stored copies under one id are one writer row
      // and would hard-fail every save until collapsed.
      let remote_keys: Vec<(String, String)> = message
        .all_remote_ids()
        .map(|remote_id| (message.role.clone(), remote_id.to_string()))
        .collect();
      let duplicate_index = deduped_ids.get(&message.id).copied().or_else(|| {
        remote_keys.iter().find_map(|key| {
          deduped_remote.get(key).and_then(|indices| {
            indices
              .iter()
              .copied()
              .find(|&index| Self::remote_id_merge_compatible(&deduped[index], &message))
          })
        })
      });
      if let Some(index) = duplicate_index {
        Self::merge_message_pair(&mut deduped[index], message);
        collapsed = true;
        // The merge may have adopted a remote binding / segment
        // set; index every id so a later stored copy of the same
        // reply matches instead of surviving as a second bubble.
        let merged_keys: Vec<(String, String)> = deduped[index]
          .all_remote_ids()
          .map(|remote_id| (deduped[index].role.clone(), remote_id.to_string()))
          .collect();
        for key in merged_keys {
          let indices = deduped_remote.entry(key).or_default();
          if !indices.contains(&index) {
            indices.push(index);
          }
        }
      } else {
        deduped_ids.insert(message.id.clone(), deduped.len());
        for key in remote_keys {
          deduped_remote.entry(key).or_default().push(deduped.len());
        }
        deduped.push(message);
      }
    }
    *local = deduped;

    let mut positions: HashMap<_, _> = local
      .iter()
      .enumerate()
      .map(|(index, message)| (message.id.clone(), index))
      .collect();
    let mut remote_positions: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (index, message) in local.iter().enumerate() {
      for remote_id in message.all_remote_ids() {
        remote_positions
          .entry((message.role.clone(), remote_id.to_string()))
          .or_default()
          .push(index);
      }
    }
    let mut needs_sort = collapsed;
    for (message, rewritten_error) in incoming {
      // Exact id first; otherwise a non-empty remote_id identifies
      // the same remote message under a different local id (UUID
      // placeholder vs cue-{remote} import). Different role/sender
      // copies never unify, and unbound messages never match here.
      let matched_index = positions.get(&message.id).copied().or_else(|| {
        message.all_remote_ids().find_map(|remote_id| {
          remote_positions
            .get(&(message.role.clone(), remote_id.to_string()))
            .and_then(|indices| {
              indices
                .iter()
                .copied()
                .find(|&index| Self::remote_id_merge_compatible(&local[index], &message))
            })
        })
      });
      if let Some(index) = matched_index {
        Self::merge_message_pair_incoming(&mut local[index], message, rewritten_error);
        // The merge may have adopted a remote binding / segment set;
        // index every id so a later copy in this same batch matches
        // instead of pushing.
        let merged_ids: Vec<String> =
          local[index].all_remote_ids().map(str::to_string).collect();
        for remote_id in merged_ids {
          let indices = remote_positions
            .entry((local[index].role.clone(), remote_id))
            .or_default();
          if !indices.contains(&index) {
            indices.push(index);
          }
        }
      } else {
        positions.insert(message.id.clone(), local.len());
        for remote_id in message.all_remote_ids() {
          remote_positions
            .entry((message.role.clone(), remote_id.to_string()))
            .or_default()
            .push(local.len());
        }
        local.push(message);
        needs_sort = true;
      }
    }
    if needs_sort {
      local.sort_by_key(|message| message.created_at_ms);
    }
  }

  const MAX_GROUP_TOMBSTONES: usize = 500;

  pub(super) fn record_group_tombstone(
    tombstones: &mut Vec<crate::storage::GroupChatTombstone>,
    group_id: &str,
    deleted_at_ms: u64,
  ) {
    if let Some(existing) = tombstones.iter_mut().find(|t| t.id == group_id) {
      existing.deleted_at_ms = existing.deleted_at_ms.max(deleted_at_ms);
    } else {
      tombstones.push(crate::storage::GroupChatTombstone {
        id: group_id.to_string(),
        deleted_at_ms,
      });
    }
    Self::prune_group_tombstones(tombstones);
  }

  fn prune_group_tombstones(tombstones: &mut Vec<crate::storage::GroupChatTombstone>) {
    if tombstones.len() > Self::MAX_GROUP_TOMBSTONES {
      tombstones.sort_by_key(|t| t.deleted_at_ms);
      let excess = tombstones.len() - Self::MAX_GROUP_TOMBSTONES;
      tombstones.drain(..excess);
    }
  }

  fn merge_group_tombstones(
    local: &mut Vec<crate::storage::GroupChatTombstone>,
    incoming: Vec<crate::storage::GroupChatTombstone>,
  ) {
    for tombstone in incoming {
      if tombstone.id.trim().is_empty() {
        continue;
      }
      Self::record_group_tombstone(local, &tombstone.id, tombstone.deleted_at_ms);
    }
  }

  /// Returns true when a tombstone blocks this group copy (deleted at or
  /// after the copy was created). A copy created after the deletion is a
  /// recreation: the tombstone is cleared and the group is accepted.
  fn group_blocked_by_tombstone(
    tombstones: &mut Vec<crate::storage::GroupChatTombstone>,
    group_id: &str,
    group_created_at_ms: u64,
  ) -> bool {
    let Some(pos) = tombstones.iter().position(|t| t.id == group_id) else {
      return false;
    };
    if tombstones[pos].deleted_at_ms >= group_created_at_ms {
      true
    } else {
      tombstones.remove(pos);
      false
    }
  }

  const MAX_ACCOUNT_TOMBSTONES: usize = 500;

  pub(super) fn record_account_tombstone(
    tombstones: &mut Vec<crate::storage::DeletedAccountTombstone>,
    provider_id: &ProviderId,
    uuid: &str,
    deleted_at_ms: u64,
  ) {
    if let Some(existing) = tombstones
      .iter_mut()
      .find(|t| &t.provider_id == provider_id && t.uuid == uuid)
    {
      existing.deleted_at_ms = existing.deleted_at_ms.max(deleted_at_ms);
    } else {
      tombstones.push(crate::storage::DeletedAccountTombstone {
        provider_id: provider_id.clone(),
        uuid: uuid.to_string(),
        deleted_at_ms,
      });
    }
    if tombstones.len() > Self::MAX_ACCOUNT_TOMBSTONES {
      tombstones.sort_by_key(|t| t.deleted_at_ms);
      let excess = tombstones.len() - Self::MAX_ACCOUNT_TOMBSTONES;
      tombstones.drain(..excess);
    }
  }

  fn merge_account_tombstones(
    local: &mut Vec<crate::storage::DeletedAccountTombstone>,
    incoming: Vec<crate::storage::DeletedAccountTombstone>,
  ) {
    for tombstone in incoming {
      let Some(uuid) = normalize_uuid(&tombstone.uuid) else {
        continue;
      };
      Self::record_account_tombstone(
        local,
        &tombstone.provider_id,
        &uuid,
        tombstone.deleted_at_ms,
      );
    }
  }

  /// Returns true when a tombstone blocks this account copy (deleted at
  /// or after the copy was created). A copy created after the deletion
  /// is a recreation: the tombstone is cleared and the account is
  /// accepted.
  fn account_blocked_by_tombstone(
    tombstones: &mut Vec<crate::storage::DeletedAccountTombstone>,
    provider_id: &ProviderId,
    uuid: &str,
    account_created_at_ms: u64,
  ) -> bool {
    let Some(pos) = tombstones
      .iter()
      .position(|t| &t.provider_id == provider_id && t.uuid == uuid)
    else {
      return false;
    };
    if tombstones[pos].deleted_at_ms >= account_created_at_ms {
      true
    } else {
      tombstones.remove(pos);
      false
    }
  }

  /// True only for the explicit "remote has no backup yet" errors from the
  /// download paths. Anything else (network, auth, corrupt/empty body,
  /// missing Gist) must be treated as a failed download, never as empty.
  fn is_remote_sync_absent_error(err: &str) -> bool {
    err.contains("尚无备份")
      || err.contains("尚无云端快照")
      || err.contains("尚无文件")
      || err.contains("尚未绑定 GitHub Gist ID")
  }

  fn merge_chat_topic(chat: &mut CueDirectChatRecord, mut topic: DirectChatTopic) {
    let incoming_messages = std::mem::take(&mut topic.messages)
      .into_iter()
      .map(|mut message| {
        let rewritten_error = Self::normalize_incoming_message(&mut message);
        (message, rewritten_error)
      })
      .collect();
    if chat.active_topic_id.as_ref() == Some(&topic.id) {
      // The active topic has no stored topic record; its unknown
      // fields land on the chat record, fill-missing only.
      Self::merge_extra_fill_missing(&mut chat.extra, &topic.extra);
      Self::merge_chat_messages_incoming(&mut chat.messages, incoming_messages);
    } else if let Some(local) = chat.archived_topics.iter_mut().find(|item| item.id == topic.id) {
      Self::merge_extra_fill_missing(&mut local.extra, &topic.extra);
      Self::merge_chat_messages_incoming(&mut local.messages, incoming_messages);
    } else {
      // A brand-new topic must not land with repeated message ids
      // (one writer row each, hard save failure): collapse with
      // the same pair-merge as an existing topic.
      let mut deduped = Vec::new();
      Self::merge_chat_messages_incoming(&mut deduped, incoming_messages);
      topic.messages = deduped;
      chat.archived_topics.push(topic);
    }
  }

  /// Heal duplicate archived-topic ids already stored on a direct
  /// chat, including an archived copy of the active topic (both
  /// map to the same writer owner, so either duplicate hard-fails
  /// every save). Later copies merge into the first with the same
  /// rules as `merge_chat_topic` (extra fill-missing, messages
  /// pair-merge), but local messages are NOT normalized: an
  /// in-flight local copy must not be rewritten by a heal pass.
  /// Returns true when anything merged.
  fn dedup_archived_topics(chat: &mut CueDirectChatRecord) -> bool {
    let mut seen: HashSet<&str> = HashSet::with_capacity(chat.archived_topics.len());
    let needs_heal = chat.archived_topics.iter().any(|topic| {
      !seen.insert(topic.id.as_str()) || chat.active_topic_id.as_ref() == Some(&topic.id)
    });
    if !needs_heal {
      return false;
    }
    for mut topic in std::mem::take(&mut chat.archived_topics) {
      let incoming_messages = std::mem::take(&mut topic.messages)
        .into_iter()
        .map(|message| (message, false))
        .collect();
      if chat.active_topic_id.as_ref() == Some(&topic.id) {
        Self::merge_extra_fill_missing(&mut chat.extra, &topic.extra);
        Self::merge_chat_messages_incoming(&mut chat.messages, incoming_messages);
      } else if let Some(local) = chat.archived_topics.iter_mut().find(|item| item.id == topic.id)
      {
        Self::merge_extra_fill_missing(&mut local.extra, &topic.extra);
        Self::merge_chat_messages_incoming(&mut local.messages, incoming_messages);
      } else {
        let mut deduped = Vec::new();
        Self::merge_chat_messages_incoming(&mut deduped, incoming_messages);
        topic.messages = deduped;
        chat.archived_topics.push(topic);
      }
    }
    true
  }

  /// snapshot_updated (and welcome-revision) pull scheduling:
  /// 3s trailing debounce, single-flight. A burst of events
  /// collapses into one pull; events landing during a pull set
  /// one pending follow-up instead of queueing a pull each.
  pub(crate) fn schedule_debounced_snapshot_pull(
    self: &Arc<Self>,
    app: &AppHandle,
  ) {
    let seq = self.snapshot_pull_seq.fetch_add(1, Ordering::SeqCst) + 1;
    if self.snapshot_pull_running.load(Ordering::SeqCst) {
      self.snapshot_pull_pending.store(true, Ordering::SeqCst);
      return;
    }
    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
      if !Self::snapshot_pull_should_fire(
        seq,
        mgr.snapshot_pull_seq.load(Ordering::SeqCst),
        mgr.snapshot_pull_running.load(Ordering::SeqCst),
      ) {
        // Superseded by a newer event (its task fires), or a
        // pull started meanwhile (it absorbs us as pending).
        if mgr.snapshot_pull_running.load(Ordering::SeqCst) {
          mgr.snapshot_pull_pending.store(true, Ordering::SeqCst);
        }
        return;
      }
      if mgr
        .snapshot_pull_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
      {
        mgr.snapshot_pull_pending.store(true, Ordering::SeqCst);
        return;
      }
      loop {
        mgr.snapshot_pull_pending.store(false, Ordering::SeqCst);
        mgr.run_cloud_auto_pull(&app_handle, false).await;
        if !mgr.snapshot_pull_pending.load(Ordering::SeqCst) {
          break;
        }
        // Trailing edge for events absorbed during the pull.
        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
      }
      mgr.snapshot_pull_running.store(false, Ordering::SeqCst);
      // An event may have landed between the pending check and
      // clearing running; reschedule instead of losing it.
      if mgr.snapshot_pull_pending.load(Ordering::SeqCst) {
        mgr.schedule_debounced_snapshot_pull(&app_handle);
      }
    });
  }

  /// Queue sync-triggered desktop reloads through the coalescing
  /// pending queue instead of rebuilding immediately. Warm-only
  /// accounts are closed + marked stale right away (next open
  /// rebuilds); the on-stage account waits for switch-away,
  /// unfocus+idle, or generation end. Ordinary cookie rotation
  /// never reaches here (see sync_reload_eligible).
  #[cfg(desktop)]
  pub(super) async fn enqueue_sync_reloads(
    self: &Arc<Self>,
    app: &AppHandle,
    keys: &[AccountKey],
  ) {
    if keys.is_empty() {
      return;
    }
    let now = now_ms();
    let mut snap_opt = None;
    {
      let mut locked = self.inner.lock().await;
      for key in keys {
        let is_active = locked
          .active_slot
          .as_ref()
          .is_some_and(|slot| &slot.account_key == key);
        let in_flight = locked
          .in_flight_group_members
          .get(key)
          .copied()
          .unwrap_or(0)
          > 0;
        let extra_visible = locked
          .desktop_extra_webviews
          .iter()
          .any(|(k, ..)| k == key);
        if !is_active && !in_flight && !extra_visible {
          // Warm-only: close the entry and mark stale; the next
          // open builds a fresh page on the synced login state.
          // No reload is queued and nothing on stage is touched.
          if let Some(entry) = locked.warm_pool.remove(key) {
            Self::close_warm_entry(app, entry);
            locked.sync_stale_warm.insert(key.clone());
            snap_opt = Some(Self::snapshot_from_locked(&locked));
          }
          locked.sync_reload_pending.remove(key);
          continue;
        }
        locked
          .sync_reload_pending
          .entry(key.clone())
          .and_modify(|pending| pending.last_queued_ms = now)
          .or_insert(PendingSyncReload {
            first_queued_ms: now,
            last_queued_ms: now,
            attempts: 0,
          });
      }
    }
    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
    self.ensure_sync_reload_processor(app);
  }

  #[cfg(desktop)]
  fn ensure_sync_reload_processor(self: &Arc<Self>, app: &AppHandle) {
    if self
      .sync_reload_processor_running
      .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return;
    }
    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
      loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        // Collect due, unblocked entries. Blocked entries stay
        // queued (switch-away closes them stale via
        // hide_foreground_slot; unfocus/idle/generation-end let
        // them fire here).
        let due: Vec<(AccountKey, u8)> = {
          let mut locked = mgr.inner.lock().await;
          if locked.sync_reload_pending.is_empty() {
            mgr
              .sync_reload_processor_running
              .store(false, Ordering::SeqCst);
            // Recheck after clearing the flag: an enqueue that
            // raced the clear must not strand its entry.
            if locked.sync_reload_pending.is_empty() {
              return;
            }
            if mgr
              .sync_reload_processor_running
              .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
              .is_err()
            {
              return;
            }
            continue;
          }
          let now = now_ms();
          let focused = mgr.main_window_focused.load(Ordering::SeqCst);
          let mut due = Vec::new();
          let keys: Vec<AccountKey> =
            locked.sync_reload_pending.keys().cloned().collect();
          for key in keys {
            let Some(pending) = locked.sync_reload_pending.get(&key) else {
              continue;
            };
            if now < Self::sync_reload_due_ms(
              pending.first_queued_ms,
              pending.last_queued_ms,
            ) {
              continue;
            }
            let is_active = locked
              .active_slot
              .as_ref()
              .is_some_and(|slot| &slot.account_key == &key);
            if !is_active {
              // Left the stage while queued: close warm stale
              // (unless a group turn is still driving it) and
              // drop the entry; next open rebuilds.
              let in_flight = locked
                .in_flight_group_members
                .get(&key)
                .copied()
                .unwrap_or(0)
                > 0;
              if !in_flight {
                Self::apply_pending_sync_session_locked(&mut locked, &key);
                if let Some(entry) = locked.warm_pool.remove(&key) {
                  Self::close_warm_entry(&app_handle, entry);
                  locked.sync_stale_warm.insert(key.clone());
                }
                locked.sync_reload_pending.remove(&key);
              }
              continue;
            }
            let generating = locked
              .in_flight_group_members
              .get(&key)
              .copied()
              .unwrap_or(0)
              > 0
              || locked
                .in_flight_protocol_muse
                .get(&key)
                .copied()
                .unwrap_or(0)
                > 0
              || mgr
                .direct_inflight_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .any(|(pid, uuid, _)| pid == &key.provider_id && uuid == &key.uuid);
            let extra_visible = locked
              .desktop_extra_webviews
              .iter()
              .any(|(k, ..)| k == &key);
            let last_interaction = locked
              .warm_pool
              .get(&key)
              .map(|e| e.last_used_ms)
              .unwrap_or(0)
              .max(
                locked
                  .recent_muse_activity_ms
                  .get(&key)
                  .copied()
                  .unwrap_or(0),
              );
            if Self::sync_reload_blocked(
              is_active,
              focused,
              extra_visible,
              generating,
              last_interaction,
              now,
            ) {
              continue;
            }
            let attempts = pending.attempts;
            locked.sync_reload_pending.remove(&key);
            due.push((key, attempts));
          }
          due
        };
        for (key, attempts) in due {
          // Deferred mode/auth takes effect as part of the
          // rebuild, then the page is rebuilt once.
          {
            let mut locked = mgr.inner.lock().await;
            Self::apply_pending_sync_session_locked(&mut locked, &key);
          }
          let result = mgr
            .reload_account_with_notice(
              &app_handle,
              key.provider_id.as_str(),
              &key.uuid,
              false,
            )
            .await;
          if result.is_err() {
            // Finite requeue through the same coalesce window;
            // after that the stale mark forces a fresh build on
            // next open instead of looping forever.
            let now = now_ms();
            let mut locked = mgr.inner.lock().await;
            if Self::rebuild_retry_allowed(attempts) {
              locked.sync_reload_pending.insert(
                key.clone(),
                PendingSyncReload {
                  first_queued_ms: now,
                  last_queued_ms: now,
                  attempts: attempts + 1,
                },
              );
            } else {
              locked.sync_stale_warm.insert(key.clone());
            }
          }
        }
      }
    });
  }

  /// Pin the on-stage account's pre-sync mode/auth presentation:
  /// if this sync changed lightweight/auth for the active
  /// account, stash the merged values and revert the store to
  /// the pinned ones, so the live session (stage, snapshot, dot)
  /// does not flip mid-use. The stash applies on leave or when
  /// the deferred reload fires. Returns the previous stash so a
  /// persist failure can restore it exactly.
  pub(super) fn stash_active_sync_session_locked(
    locked: &mut InnerState,
    pin: &Option<(AccountKey, bool, u64, AuthState)>,
  ) -> Option<PendingSyncSessionState> {
    let (key, pinned_lightweight, pinned_mode_ts, pinned_auth) = pin.as_ref()?;
    let prev_pending = locked.sync_pending_session.get(key).cloned();
    if !locked
      .active_slot
      .as_ref()
      .is_some_and(|slot| &slot.account_key == key)
    {
      return prev_pending;
    }
    let Some(acc) = locked
      .store
      .accounts
      .iter_mut()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
    else {
      locked.sync_pending_session.remove(key);
      return prev_pending;
    };
    if acc.lightweight_chat == *pinned_lightweight && acc.auth_state == *pinned_auth {
      // Sync converged back to the pinned presentation.
      locked.sync_pending_session.remove(key);
      return prev_pending;
    }
    let pending = PendingSyncSessionState {
      lightweight_chat: acc.lightweight_chat,
      mode_updated_at_ms: acc.mode_updated_at_ms,
      auth_state: acc.auth_state.clone(),
    };
    acc.lightweight_chat = *pinned_lightweight;
    acc.mode_updated_at_ms = *pinned_mode_ts;
    acc.auth_state = pinned_auth.clone();
    locked.sync_pending_session.insert(key.clone(), pending);
    prev_pending
  }

  /// `silent=true` for automatic sync (auto-pull, auto-push
  /// pre-merge): no sync-complete banner, no Gemini-Unknown
  /// banner, and the post-sync reload probe stays silent, so a
  /// background merge never flashes or sticks a notice. Manual
  /// import / LAN pull / cloud pull pass false and keep every
  /// notice. Conclusive outcomes (Gemini LoggedOut, persist
  /// failure) surface either way.
  pub(super) async fn apply_sync_bundle(
    self: &Arc<Self>,
    app: &AppHandle,
    mut payload: crate::sync_bundle::SyncBundlePayload,
    include_proxy: bool,
    include_full_config: bool,
    silent: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    let include_proxy = include_proxy || include_full_config;
    // Dual-bundle enforcement: large never applies accounts /
    // cookies, core never applies messages, None is legacy.
    crate::sync_bundle::enforce_bundle_kind(&mut payload)?;
    let mut added_accounts = 0usize;
    let mut updated_accounts = 0usize;
    let mut merged_groups = 0usize;
    let mut merged_external_agents = 0usize;
    let mut merged_proxy_pools = 0usize;
    let mut merged_mcp_servers = 0usize;
    let mut restored_app_config = false;
    let mut proxy_changed_keys: Vec<AccountKey> = Vec::new();
    let mut gemini_binding_changed_keys: Vec<AccountKey> = Vec::new();
    let mut pending_cookie_writes: Vec<(
      AccountKey,
      ProviderSpec,
      String,
      PathBuf,
      Vec<platform::ImportedCookieSpec>,
    )> = Vec::new();
    let mut pending_dot_writes: Vec<(
      AccountKey,
      PathBuf,
      crate::protocol_dot::DotOAuthCredentials,
    )> = Vec::new();
    let mut accepted_cookie_ts: HashMap<(ProviderId, String), u64> = HashMap::new();
    // Local accounts removed because an incoming tombstone covers them;
    // their local profiles are cleaned up after the store is persisted.
    let mut tombstoned_removed_keys: Vec<AccountKey> = Vec::new();
    let mut accepted_cookie_hash: HashMap<(ProviderId, String), String> = HashMap::new();
    let mut accepted_incoming_auth: HashMap<(ProviderId, String), AuthState> = HashMap::new();
    let mut accepted_incoming_mode: HashMap<(ProviderId, String), (bool, u64)> = HashMap::new();
    let mut unchanged_cookie_keys: Vec<AccountKey> = Vec::new();
    let mut accepted_critical_hash: HashMap<(ProviderId, String), String> =
      HashMap::new();
    let mut dot_written_keys: HashSet<AccountKey> = HashSet::new();
    // Pre-sync presentation of the on-stage account (pin) and of
    // every account (auth/mode transition detection), captured
    // before any merge mutation below.
    let mut active_session_pin: Option<(AccountKey, bool, u64, AuthState)> = None;
    let mut pre_sync_state: HashMap<AccountKey, (AuthState, bool, String)> =
      HashMap::new();

    {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先处理冲突后再导入".to_string());
      }
      let previous = locked.store.clone();
      for acc in &locked.store.accounts {
        pre_sync_state.insert(
          AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          },
          (
            acc.auth_state.clone(),
            acc.lightweight_chat,
            Self::stored_critical_cookie_hash(&acc.synced_cookie_hash).to_string(),
          ),
        );
      }
      if let Some(slot) = &locked.active_slot {
        if let Some(acc) = locked.store.accounts.iter().find(|a| {
          a.provider_id == slot.account_key.provider_id
            && a.uuid == slot.account_key.uuid
        }) {
          active_session_pin = Some((
            slot.account_key.clone(),
            acc.lightweight_chat,
            acc.mode_updated_at_ms,
            acc.auth_state.clone(),
          ));
        }
      }

      // Account deletion tombstones first: they remove local copies
      // deleted on another device and block older incoming copies
      // below. A local account created after its tombstone is a
      // recreation and clears it.
      Self::merge_account_tombstones(
        &mut locked.store.deleted_accounts,
        payload.deleted_accounts,
      );
      {
        let tombstones_snapshot = locked.store.deleted_accounts.clone();
        let mut recreated_keys: Vec<AccountKey> = Vec::new();
        locked.store.accounts.retain(|a| {
          match tombstones_snapshot
            .iter()
            .find(|t| t.provider_id == a.provider_id && t.uuid == a.uuid)
          {
            Some(t) if t.deleted_at_ms >= a.created_at_ms => {
              tombstoned_removed_keys.push(AccountKey {
                provider_id: a.provider_id.clone(),
                uuid: a.uuid.clone(),
              });
              false
            }
            Some(_) => {
              recreated_keys.push(AccountKey {
                provider_id: a.provider_id.clone(),
                uuid: a.uuid.clone(),
              });
              true
            }
            None => true,
          }
        });
        for key in recreated_keys {
          locked
            .store
            .deleted_accounts
            .retain(|t| !(t.provider_id == key.provider_id && t.uuid == key.uuid));
        }
        // Purge references to tombstoned accounts, mirroring
        // remove_account, and queue their local profiles for cleanup.
        for key in &tombstoned_removed_keys {
          locked.store.cue_direct_chats.retain(|chat| {
            chat.account_uuid != key.uuid
              || chat.provider_id.as_ref().unwrap_or(&ProviderId::cue()) != &key.provider_id
          });
          Self::remove_group_members_and_stamp(
            &mut locked.store.group_chats,
            |m| base_account_key(m) == *key,
            now_ms(),
          );
          if locked.store.last_committed.as_ref() == Some(key) {
            locked.store.last_committed = None;
          }
          if !locked.store.pending_cleanup.contains(key) {
            locked.store.pending_cleanup.push(key.clone());
          }
          #[cfg(desktop)]
          locked
            .group_context_synced
            .retain(|(_, k), _| base_account_key(k) != *key);
          locked
            .group_member_context_ids
            .retain(|(_, k), _| base_account_key(k) != *key);
          if locked.last_active_per_provider.get(&key.provider_id) == Some(key) {
            locked.last_active_per_provider.remove(&key.provider_id);
          }
          locked.account_page_errors.remove(key);
          locked.sync_pending_session.remove(key);
          locked.sync_reload_pending.remove(key);
          #[cfg(desktop)]
          locked.sync_stale_warm.remove(key);
          locked.cookie_identity_hints.remove(key);
          if locked.cue_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
            locked.cue_browser_waiting_uuid = None;
          }
          if locked.hark_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
            locked.hark_browser_waiting_uuid = None;
          }
          if locked.dot_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
            locked.dot_browser_waiting_uuid = None;
            locked.dot_oauth_authorize_url = None;
          }
          if locked
            .active_slot
            .as_ref()
            .is_some_and(|s| &s.account_key == key)
          {
            let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
            self.hide_foreground_slot(app, next_seq, &mut locked).await;
          }
          #[cfg(desktop)]
          {
            locked.prewarm_failed.remove(key);
            locked.cookie_checked_at.remove(key);
            if let Some(warm_entry) = locked.warm_pool.remove(key) {
              Self::close_warm_entry(app, warm_entry);
            }
          }
        }
        #[cfg(desktop)]
        if !tombstoned_removed_keys.is_empty() {
          Self::apply_desktop_layout_locked(app, &locked);
        }
      }

      if !payload.custom_providers.is_empty() {
        for cp in payload.custom_providers {
          let Some(pid) = ProviderId::parse(&cp.id).filter(|p| p.is_custom()) else {
            continue;
          };
          let Ok(parsed) = Url::parse(cp.entry_url.trim()) else {
            continue;
          };
          if parsed.scheme() != "https" || cp.name.trim().is_empty() {
            continue;
          }
          if !locked
            .store
            .custom_providers
            .iter()
            .any(|existing| existing.id == pid.as_str())
            && locked.store.custom_providers.len() < 30
          {
            locked.store.custom_providers.push(cp);
          }
        }
        crate::providers::sync_custom_providers(&locked.store.custom_providers);
      }

      let store = &mut locked.store;
      Self::merge_prompt_templates(
        &mut store.prompt_templates,
        &mut store.prompt_templates_updated_at_ms,
        payload.prompt_templates,
        payload.prompt_templates_updated_at_ms,
      );

      for incoming_note in payload.notes {
        if incoming_note.id.trim().is_empty()
          || (incoming_note.title.trim().is_empty() && incoming_note.content.trim().is_empty())
        {
          continue;
        }
        if let Some(existing) = locked.store.notes.iter_mut().find(|n| n.id == incoming_note.id) {
          if incoming_note.updated_at_ms > existing.updated_at_ms {
            *existing = incoming_note;
          }
        } else {
          locked.store.notes.push(incoming_note);
        }
      }
      locked.store.notes.sort_by(|a, b| {
        b.pinned
          .cmp(&a.pinned)
          .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
      });
      if locked.store.notes.len() > 500 {
        locked.store.notes.truncate(500);
      }

      if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
        for mut pool in payload.proxy_pools {
          let pool_id = pool.id.trim().to_string();
          let pool_name = pool.name.trim().to_string();
          if pool_id.is_empty() || pool_name.is_empty() {
            continue;
          }
          pool.id = pool_id;
          pool.name = pool_name;

          let mut seen_proxies = HashSet::new();
          let mut clean_proxies = Vec::new();
          for raw_proxy in pool.proxies {
            if let Some(formatted) = platform::parse_account_proxy(&raw_proxy)
              .ok()
              .flatten()
              .map(|u| platform::format_account_proxy(&u))
            {
              if seen_proxies.insert(formatted.clone()) {
                clean_proxies.push(formatted);
              }
            }
          }
          pool.proxies = clean_proxies;
          pool.timezone = pool
            .timezone
            .as_deref()
            .and_then(|t| platform::parse_account_timezone(t).ok().flatten());
          pool.subscription_url = pool
            .subscription_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && crate::protocol_client::is_safe_public_url(s, false))
            .map(ToString::to_string);
          pool.node_filter = pool
            .node_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
          pool
            .subscription_nodes
            .retain(|n| !n.id.trim().is_empty());
          // Repeated node ids inside one pool are one writer row
          // (proxy_nodes owner=pool, id=node): landing them would
          // hard-fail every save. First copy wins, like the union
          // branch below. An already-poisoned local pool heals on
          // sight, even when this copy is skipped or loses LWW.
          Self::dedup_proxy_nodes(&mut pool.subscription_nodes);
          let healed_existing_nodes = locked
            .store
            .proxy_pools
            .iter_mut()
            .find(|p| p.id == pool.id)
            .is_some_and(|existing| Self::dedup_proxy_nodes(&mut existing.subscription_nodes));

          let has_active_sub = pool.subscription_nodes.iter().any(|n| n.enabled);
          if pool.proxies.is_empty() && !has_active_sub && pool.subscription_url.is_none() {
            if healed_existing_nodes {
              merged_proxy_pools += 1;
            }
            continue;
          }

          if let Some(existing) = locked.store.proxy_pools.iter_mut().find(|p| p.id == pool.id) {
            if pool.updated_at_ms > existing.updated_at_ms {
              *existing = pool;
              merged_proxy_pools += 1;
            } else if pool.updated_at_ms == 0 && existing.updated_at_ms == 0 {
              let mut changed = false;
              if existing.subscription_url.is_none() && pool.subscription_url.is_some() {
                existing.subscription_url = pool.subscription_url;
                if existing.node_filter.is_none() {
                  existing.node_filter = pool.node_filter;
                }
                changed = true;
              }
              for proxy in pool.proxies {
                if !existing.proxies.iter().any(|p| p == &proxy) {
                  existing.proxies.push(proxy);
                  changed = true;
                }
              }
              for node in pool.subscription_nodes {
                if !existing.subscription_nodes.iter().any(|n| n.id == node.id) {
                  existing.subscription_nodes.push(node);
                  changed = true;
                }
              }
              if changed || healed_existing_nodes {
                merged_proxy_pools += 1;
              }
            } else if healed_existing_nodes {
              merged_proxy_pools += 1;
            }
          } else {
            locked.store.proxy_pools.push(pool);
            merged_proxy_pools += 1;
          }
        }
      }

      let validate_pool_binding = |pools: &[ProxyPool],
                                   raw_pool_id: Option<&str>,
                                   raw_node_id: Option<&str>|
       -> (Option<String>, Option<String>) {
        let Some(pid) = raw_pool_id.map(str::trim).filter(|s| !s.is_empty()) else {
          return (None, None);
        };
        let Some(pool) = pools.iter().find(|p| p.id == pid) else {
          return (None, None);
        };
        let node_id = raw_node_id
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .filter(|nid| {
            if let Some(raw_manual) = nid.strip_prefix("manual:") {
              pool.proxies.iter().any(|p| p == raw_manual)
            } else {
              pool
                .subscription_nodes
                .iter()
                .any(|n| n.enabled && n.id == *nid)
            }
          })
          .map(ToString::to_string);
        (Some(pid.to_string()), node_id)
      };

      let mut incoming_account_order: HashMap<(ProviderId, String), usize> = HashMap::new();
      let mut incoming_provider_counts: HashMap<ProviderId, usize> = HashMap::new();
      for (idx, incoming) in payload.accounts.iter().enumerate() {
        if let Some(norm_uuid) = normalize_uuid(&incoming.uuid) {
          let key = (incoming.provider_id.clone(), norm_uuid);
          if let std::collections::hash_map::Entry::Vacant(e) = incoming_account_order.entry(key) {
            e.insert(idx);
            *incoming_provider_counts
              .entry(incoming.provider_id.clone())
              .or_insert(0) += 1;
          }
        }
      }

      // Which incoming accounts actually carry a usable key cookie
      // in this bundle. A Gemini record without one is metadata-only
      // (sender gated the cookie export, or the read failed): it
      // must not green, flip mode, or open a cookie-less web page on
      // this device.
      let incoming_cookie_keys: HashSet<(ProviderId, String)> = payload
        .account_cookies
        .iter()
        .filter(|(key_str, specs)| {
          let Some((pid_raw, uuid_raw)) = key_str.split_once(':') else {
            return false;
          };
          let Some(pid) = ProviderId::parse(pid_raw) else {
            return false;
          };
          let _ = uuid_raw;
          Self::sync_specs_have_key_cookie(&pid, specs)
        })
        .filter_map(|(key_str, _)| {
          let (pid_raw, uuid_raw) = key_str.split_once(':')?;
          Some((ProviderId::parse(pid_raw)?, normalize_uuid(uuid_raw)?))
        })
        .collect();

      for mut incoming in payload.accounts {
        let Some(norm_uuid) = normalize_uuid(&incoming.uuid) else {
          continue;
        };
        if resolve_provider(&incoming.provider_id).is_none() {
          continue;
        }
        incoming.uuid = norm_uuid.clone();
        if locked.store.accounts.iter().any(|existing| {
          existing.uuid == norm_uuid && existing.provider_id != incoming.provider_id
        }) {
          continue;
        }
        // Never resurrect an account whose local profile cleanup is
        // still pending, or one covered by a deletion tombstone. A
        // copy created after the deletion is a recreation and clears
        // the tombstone inside the check.
        let incoming_key = AccountKey {
          provider_id: incoming.provider_id.clone(),
          uuid: incoming.uuid.clone(),
        };
        if locked.store.pending_cleanup.contains(&incoming_key) {
          continue;
        }
        if Self::account_blocked_by_tombstone(
          &mut locked.store.deleted_accounts,
          &incoming.provider_id,
          &incoming.uuid,
          incoming.created_at_ms,
        ) {
          continue;
        }
        let proxy_valid = if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
          incoming
            .proxy_url
            .as_deref()
            .and_then(|p| platform::parse_account_proxy(p).ok().flatten())
            .map(|u| platform::format_account_proxy(&u))
        } else {
          None
        };
        let (pool_id_valid, pool_node_id_valid) =
          if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
            validate_pool_binding(
              &locked.store.proxy_pools,
              incoming.proxy_pool_id.as_deref(),
              incoming.proxy_pool_node_id.as_deref(),
            )
          } else {
            (None, None)
          };
        let tz_valid = incoming
          .timezone
          .as_deref()
          .and_then(|t| platform::parse_account_timezone(t).ok().flatten());

        // Metadata-only Gemini record (no key cookie in this
        // bundle, sender not logged out): the cookie was gated or
        // unreadable on the sender. It must not green this device,
        // flip its mode, or replace a working local login.
        let gemini_metadata_only = (incoming.provider_id.is_gemini()
          || incoming.provider_id.is_muse())
          && incoming.auth_state != AuthState::LoggedOut
          && !incoming_cookie_keys
            .contains(&(incoming.provider_id.clone(), incoming.uuid.clone()));
        if let Some(existing) = locked.store.accounts.iter_mut().find(|a| {
          a.provider_id == incoming.provider_id && a.uuid == incoming.uuid
        }) {
          let prev_gemini_binding = (
            crate::protocol_gemini::normalize_identity_email(
              existing.bound_identity_email.as_deref(),
            ),
            existing.bound_auth_user,
          );
          // Identity binding merge: never let a different bound
          // identity overwrite this account's login.
          let bound_conflict = match (
            crate::protocol_gemini::normalize_identity_email(
              existing.bound_identity_email.as_deref(),
            ),
            crate::protocol_gemini::normalize_identity_email(
              incoming.bound_identity_email.as_deref(),
            ),
          ) {
            (Some(local), Some(remote)) => local != remote,
            _ => false,
          };
          if bound_conflict {
            existing.identity_mismatch = true;
          } else {
            if existing.bound_identity_email.is_none() {
              existing.bound_identity_email = incoming.bound_identity_email.clone();
            }
            // Slot follows the freshest identity-consistent copy
            // (including Some(0)): fill-only merging left receivers
            // opening the wrong /u/N forever after a re-login moved
            // the account to another Google slot.
            if incoming.bound_auth_user.is_some()
              && incoming.auth_updated_at_ms >= existing.auth_updated_at_ms
            {
              existing.bound_auth_user = incoming.bound_auth_user;
            }
          }
          let accept_cookie = !bound_conflict
            && !gemini_metadata_only
            && Self::should_accept_synced_cookie(
              &existing.auth_state,
              existing.auth_updated_at_ms,
              incoming.auth_updated_at_ms,
            );
          // Green travels: a sender-verified login (not older than
          // local, cookie present in this bundle) merges as
          // Authenticated. gemini_metadata_only already encodes the
          // missing-cookie case for Gemini/Muse; generic web
          // providers check bundle cookie presence directly.
          if Self::synced_green_travels(
            &existing.provider_id,
            &incoming.auth_state,
            incoming_cookie_keys
              .contains(&(incoming.provider_id.clone(), incoming.uuid.clone())),
          ) && !bound_conflict
            && !gemini_metadata_only
            && !incoming.identity_mismatch
            && incoming.auth_updated_at_ms >= existing.auth_updated_at_ms
          {
            existing.auth_state = AuthState::Authenticated;
            existing.identity_mismatch = false;
          }
          if existing.provider_id.is_gemini() {
            let next_gemini_binding = (
              crate::protocol_gemini::normalize_identity_email(
                existing.bound_identity_email.as_deref(),
              ),
              existing.bound_auth_user,
            );
            if next_gemini_binding != prev_gemini_binding {
              // A session resolved under the old binding/slot must
              // not serve sends for the new one.
              gemini_binding_changed_keys.push(AccountKey {
                provider_id: existing.provider_id.clone(),
                uuid: existing.uuid.clone(),
              });
            }
          }
          if accept_cookie {
            accepted_cookie_ts.insert(
              (incoming.provider_id.clone(), incoming.uuid.clone()),
              incoming.auth_updated_at_ms,
            );
            accepted_incoming_auth.insert(
              (incoming.provider_id.clone(), incoming.uuid.clone()),
              incoming.auth_state.clone(),
            );
            accepted_incoming_mode.insert(
              (incoming.provider_id.clone(), incoming.uuid.clone()),
              (incoming.lightweight_chat, incoming.mode_updated_at_ms),
            );
          }
          Self::merge_account_profile(existing, &incoming);
          Self::merge_cue_agents(existing, &incoming);
          if incoming.created_at_ms > 0
            && (existing.created_at_ms == 0 || incoming.created_at_ms < existing.created_at_ms)
          {
            existing.created_at_ms = incoming.created_at_ms;
          }
          if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
            let prev_proxy_state = (
              existing.proxy_url.clone(),
              existing.proxy_via_relay,
              existing.proxy_pool_id.clone(),
              existing.proxy_pool_node_id.clone(),
            );
            if pool_id_valid.is_some() {
              existing.proxy_pool_id = pool_id_valid;
              existing.proxy_pool_node_id = pool_node_id_valid;
              existing.proxy_url = None;
              existing.proxy_via_relay = false;
            } else if proxy_valid.is_some() {
              existing.proxy_url = proxy_valid;
              existing.proxy_via_relay = incoming.proxy_via_relay;
              existing.proxy_pool_id = None;
              existing.proxy_pool_node_id = None;
            }
            if existing.proxy_session_nonce.is_none() && incoming.proxy_session_nonce.is_some() {
              existing.proxy_session_nonce = incoming.proxy_session_nonce;
            }
            let next_proxy_state = (
              existing.proxy_url.clone(),
              existing.proxy_via_relay,
              existing.proxy_pool_id.clone(),
              existing.proxy_pool_node_id.clone(),
            );
            if next_proxy_state != prev_proxy_state {
              proxy_changed_keys.push(AccountKey {
                provider_id: existing.provider_id.clone(),
                uuid: existing.uuid.clone(),
              });
            }
          }
          if existing.avatar_url.is_none() && incoming.avatar_url.is_some() {
            existing.avatar_url = incoming.avatar_url;
          }
          // Keepalive health fields: last verified takes the max (with
          // its event label), egress IP stays local-first. The pin
          // itself is part of the profile group merged above.
          if incoming.last_session_verified_at_ms > existing.last_session_verified_at_ms {
            existing.last_session_verified_at_ms = incoming.last_session_verified_at_ms;
            if !incoming.last_auth_event.is_empty() {
              existing.last_auth_event = incoming.last_auth_event.clone();
            }
          }
          if existing.last_egress_ip.is_empty() && !incoming.last_egress_ip.is_empty() {
            existing.last_egress_ip = incoming.last_egress_ip.clone();
          }
          if !gemini_metadata_only {
            // Mode clock, not auth clock. Only Gemini legacy
            // records with no mode stamp on either side fall back
            // to the auth stamps (pre-upgrade behaviour) until
            // either device makes a stamped mode decision / cookie
            // import. Muse/Hark double-zero must reach the merge
            // as (0, 0) so it keeps the sticky-true OR transition
            // instead of letting a probe-refreshed auth stamp
            // decide the mode; a single stamped side wins outright.
            let (existing_mode_ts, incoming_mode_ts) =
              if existing.provider_id.is_gemini()
                && existing.mode_updated_at_ms == 0
                && incoming.mode_updated_at_ms == 0
              {
                (existing.auth_updated_at_ms, incoming.auth_updated_at_ms)
              } else {
                (existing.mode_updated_at_ms, incoming.mode_updated_at_ms)
              };
            existing.lightweight_chat = Self::merged_lightweight_chat(
              &existing.provider_id.clone(),
              existing.lightweight_chat,
              incoming.lightweight_chat,
              existing_mode_ts,
              incoming_mode_ts,
            );
            if incoming.mode_updated_at_ms > existing.mode_updated_at_ms {
              existing.mode_updated_at_ms = incoming.mode_updated_at_ms;
            }
          }
          updated_accounts += 1;
        } else {
          let mut rec = incoming;
          accepted_cookie_ts.insert(
            (rec.provider_id.clone(), rec.uuid.clone()),
            rec.auth_updated_at_ms,
          );
          accepted_incoming_auth.insert(
            (rec.provider_id.clone(), rec.uuid.clone()),
            rec.auth_state.clone(),
          );
          accepted_incoming_mode.insert(
            (rec.provider_id.clone(), rec.uuid.clone()),
            (rec.lightweight_chat, rec.mode_updated_at_ms),
          );
          if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
            if pool_id_valid.is_some() {
              rec.proxy_pool_id = pool_id_valid;
              rec.proxy_pool_node_id = pool_node_id_valid;
              rec.proxy_url = None;
              rec.proxy_via_relay = false;
            } else {
              rec.proxy_url = proxy_valid;
              rec.proxy_via_relay = rec.proxy_via_relay && rec.proxy_url.is_some();
              rec.proxy_pool_id = None;
              rec.proxy_pool_node_id = None;
            }
          } else {
            rec.proxy_url = None;
            rec.proxy_via_relay = false;
            rec.proxy_pool_id = None;
            rec.proxy_pool_node_id = None;
            rec.proxy_session_nonce = None;
          }
          rec.timezone = tz_valid;
          rec.custom_avatar_url = rec
            .custom_avatar_url
            .as_deref()
            .and_then(|s| validate_custom_avatar_url(s).ok());
          // A sender-verified Gemini login arriving WITH its key
          // cookie lands Authenticated (green) immediately; forcing
          // Unknown left a window where the dot was grey and
          // clicking in showed the not-logged-in card until a later
          // merge repaired it. Metadata-only / unverified records
          // stay Unknown and are parked on the native Cookie card
          // (lightweight) instead of opening a cookie-less web page
          // that would judge them logged out; the mode stamp stays
          // the sender's, so the verified snapshot can still switch
          // this device back to web mode.
          rec.auth_state = if rec.provider_id.is_custom()
            || (Self::synced_green_travels(
              &rec.provider_id,
              &rec.auth_state,
              incoming_cookie_keys.contains(&(rec.provider_id.clone(), rec.uuid.clone())),
            ) && !gemini_metadata_only
              && !rec.identity_mismatch)
          {
            AuthState::Authenticated
          } else {
            AuthState::Unknown
          };
          if gemini_metadata_only {
            rec.lightweight_chat = true;
          }
          rec.cookie_expires_at_ms = None;
          rec.cookie_session_only = false;
          // Device-local bookkeeping from the sender must not make this
          // device think it already imported these cookies.
          rec.synced_cookie_hash = String::new();
          if rec.alias.trim().is_empty() {
            rec.alias = format!("账号 {}", locked.store.accounts.len() + 1);
            rec.auto_alias = true;
          }
          locked.store.accounts.push(rec);
          added_accounts += 1;
        }
      }

      for (pid, incoming_count) in incoming_provider_counts {
        if incoming_count < 2 {
          continue;
        }
        let slot_indices: Vec<usize> = locked
          .store
          .accounts
          .iter()
          .enumerate()
          .filter_map(|(idx, acc)| (acc.provider_id == pid).then_some(idx))
          .collect();
        if slot_indices.len() > 1 {
          let mut prov_accounts: Vec<_> = slot_indices
            .iter()
            .map(|&idx| locked.store.accounts[idx].clone())
            .collect();
          prov_accounts.sort_by_key(|acc| {
            incoming_account_order
              .get(&(acc.provider_id.clone(), acc.uuid.clone()))
              .copied()
              .unwrap_or(usize::MAX)
          });
          for (slot_idx, acc) in slot_indices.into_iter().zip(prov_accounts.into_iter()) {
            locked.store.accounts[slot_idx] = acc;
          }
        }
      }

      if !payload.provider_order.is_empty() {
        let valid_ids: HashSet<String> = all_provider_infos()
          .into_iter()
          .map(|p| p.id.as_str().to_string())
          .collect();
        let mut seen_order = HashSet::new();
        let mut next_order = Vec::new();
        for raw_id in payload.provider_order {
          let id = raw_id.trim().to_ascii_lowercase();
          if !id.is_empty() && valid_ids.contains(&id) && seen_order.insert(id.clone()) {
            next_order.push(id);
          }
        }
        for existing_id in &locked.store.settings.provider_order {
          let id = existing_id.trim().to_ascii_lowercase();
          if !id.is_empty() && valid_ids.contains(&id) && seen_order.insert(id.clone()) {
            next_order.push(id);
          }
        }
        if !next_order.is_empty() {
          locked.store.settings.provider_order = next_order;
        }
      }

      let local_dev_id = locked.store.settings.webdav.ensure_device_id();
      for ext in payload.external_agents {
        if ext.id.trim().is_empty() || ext.name.trim().is_empty() {
          continue;
        }
        let remote_hosted = ext
          .host_device_id
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .is_some_and(|hid| hid != local_dev_id);
        // A member hosted on THIS device: the incoming copy is a
        // non-host display copy (key/command blanked, model possibly
        // empty for CLI). It must merge display fields only, so it
        // bypasses full-config normalization (which would reject the
        // blank command/model) and never reaches the whole-record
        // merge that would clear the host key.
        // Display copy of a member hosted HERE (key/command blanked):
        // merges into the existing host record only. If we no longer
        // have it (deleted on the host), never resurrect it empty.
        let local_host_display_copy =
          Self::external_is_local_host_display_copy(&ext, &local_dev_id);
        let existing_locally_hosted = normalize_uuid(&ext.id).is_some_and(|norm_id| {
          locked.store.external_agents.iter().any(|e| {
            e.id == norm_id
              && e.host_device_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|hid| hid == local_dev_id)
          })
        });

        if ext.kind == ExternalAgentKind::LocalCli
          && !remote_hosted
          && !include_full_config
          && !existing_locally_hosted
        {
          // 默认不同步本机 CLI 命令；仅在开启「全量备份 / 恢复」总开关时恢复
          continue;
        }

        let validated = if remote_hosted || existing_locally_hosted || local_host_display_copy {
          let Some(norm_id) = normalize_uuid(&ext.id) else {
            continue;
          };
          let clean_name: String = ext.name.trim().chars().take(40).collect();
          if clean_name.is_empty() {
            continue;
          }
          ExternalAgentRecord {
            id: norm_id,
            kind: ext.kind,
            name: clean_name,
            base_url: if ext.kind == ExternalAgentKind::LocalCli {
              String::new()
            } else {
              ext.base_url.trim().to_string()
            },
            api_key: String::new(),
            model: ext.model.trim().chars().take(120).collect(),
            command: String::new(),
            args: Vec::new(),
            workdir: None,
            created_at_ms: ext.created_at_ms,
            provider_preset: ext.provider_preset.trim().chars().take(40).collect(),
            supports_vision: ext.supports_vision,
            enable_computer_use: ext.enable_computer_use,
            host_device_id: ext.host_device_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            host_device_name: ext
              .host_device_name
              .map(|s| s.trim().to_string())
              .filter(|s| !s.is_empty()),
            updated_at_ms: ext.updated_at_ms,
          }
        } else {
          let Ok(mut norm) = group_transport::normalize_external_agent_input(
            Some(ext.id.as_str()),
            ext.kind,
            &ext.name,
            &ext.base_url,
            &ext.api_key,
            &ext.model,
            &ext.command,
            ext.args,
            ext.workdir.as_deref(),
            &ext.provider_preset,
            ext.supports_vision,
            ext.enable_computer_use,
            Some(ext.created_at_ms),
          ) else {
            continue;
          };
          if ext.kind == ExternalAgentKind::OpenaiApi
            && !crate::protocol_client::is_safe_public_url(&norm.base_url, true)
          {
            continue;
          }
          norm.updated_at_ms = ext.updated_at_ms;
          if norm.requires_host_binding() {
            norm.host_device_id = ext
              .host_device_id
              .map(|s| s.trim().to_string())
              .filter(|s| !s.is_empty());
            norm.host_device_name = ext
              .host_device_name
              .map(|s| s.trim().to_string())
              .filter(|s| !s.is_empty());
          }
          norm
        };

        if let Some(existing) = locked
          .store
          .external_agents
          .iter_mut()
          .find(|e| e.id == validated.id)
        {
          // merge_external_agent_record itself enforces display-only
          // merging for a locally-hosted member, so a non-host rename
          // propagates without ever clearing the host key/command.
          if Self::merge_external_agent_record(existing, validated, &local_dev_id) {
            merged_external_agents += 1;
          }
        } else if existing_locally_hosted || local_host_display_copy {
          // Display copy of a host member we no longer have (deleted
          // on this host): never resurrect it with a blank key/command.
          continue;
        } else {
          locked.store.external_agents.push(validated);
          merged_external_agents += 1;
        }
      }

      // Deletion tombstones first: they remove local copies deleted on
      // another device and block older incoming copies below. A local
      // group created after its tombstone is a recreation and clears it.
      Self::merge_group_tombstones(
        &mut locked.store.deleted_group_chats,
        payload.deleted_group_chats,
      );
      {
        let mut recreated_ids: Vec<String> = Vec::new();
        let tombstones_snapshot = locked.store.deleted_group_chats.clone();
        locked.store.group_chats.retain(|g| {
          match tombstones_snapshot.iter().find(|t| t.id == g.id) {
            Some(t) if t.deleted_at_ms >= g.created_at_ms => false,
            Some(_) => {
              recreated_ids.push(g.id.clone());
              true
            }
            None => true,
          }
        });
        for id in recreated_ids {
          locked.store.deleted_group_chats.retain(|t| t.id != id);
        }
        if let Some(active) = locked.active_group_id.clone() {
          if !locked.store.group_chats.iter().any(|g| g.id == active) {
            locked.active_group_id = locked.store.group_chats.first().map(|g| g.id.clone());
          }
        }
      }

      let mut incoming_group_order: HashMap<String, usize> = HashMap::new();
      for (idx, grp) in payload.group_chats.iter().enumerate() {
        let gid = grp.id.trim();
        if !gid.is_empty() {
          incoming_group_order.entry(gid.to_string()).or_insert(idx);
        }
      }

      for mut grp in payload.group_chats {
        if grp.id.trim().is_empty() || grp.name.trim().is_empty() {
          continue;
        }
        if Self::group_blocked_by_tombstone(
          &mut locked.store.deleted_group_chats,
          &grp.id,
          grp.created_at_ms,
        ) {
          continue;
        }
        let accs_snapshot = locked.store.accounts.clone();
        let exts_snapshot = locked.store.external_agents.clone();
        let member_valid = |m: &AccountKey| -> bool {
          let base = base_account_key(m);
          if base.provider_id.is_external() {
            exts_snapshot.iter().any(|e| e.account_key() == base)
          } else {
            accs_snapshot
              .iter()
              .any(|a| a.provider_id == base.provider_id && a.uuid == base.uuid)
          }
        };
        // Distinguish sender-deleted members (absent incoming: stay
        // deleted) from filtered members (present incoming, account
        // missing here: refilled with role/binding/commander).
        let existing_group = locked
          .store
          .group_chats
          .iter()
          .find(|g| g.id == grp.id)
          .cloned();
        let filtered_members: Vec<AccountKey> = payload
          .filtered_group_members
          .iter()
          .filter(|fm| fm.group_id == grp.id)
          .map(|fm| fm.member.clone())
          .collect();
        Self::reconcile_bundle_group_members(
          &mut grp,
          existing_group.as_ref(),
          &member_valid,
          &filtered_members,
        );
        if let Some(existing) = locked.store.group_chats.iter_mut().find(|g| g.id == grp.id) {
          Self::merge_group_record(existing, grp);
        } else if !grp.members.is_empty() {
          // New group lands whole: collapse duplicate members /
          // roles / cards / templates and repeated message ids
          // first, or the writer hard-fails every later save.
          Self::normalize_new_incoming_group(&mut grp);
          locked.store.group_chats.push(grp);
          merged_groups += 1;
        }
      }

      if !incoming_group_order.is_empty() && locked.store.group_chats.len() > 1 {
        locked.store.group_chats.sort_by_key(|g| {
          incoming_group_order
            .get(g.id.as_str())
            .copied()
            .unwrap_or(usize::MAX)
        });
      }

      for mut dc in payload.cue_direct_chats {
        let Some(norm_uuid) = normalize_uuid(&dc.account_uuid) else {
          continue;
        };
        let target_pid = dc.provider_id.clone().unwrap_or_else(ProviderId::cue);
        let owner_exists = if target_pid.is_external() {
          locked.store.external_agents.iter().any(|e| {
            e.account_key()
              == AccountKey {
                provider_id: target_pid.clone(),
                uuid: norm_uuid.clone(),
              }
          })
        } else {
          locked
            .store
            .accounts
            .iter()
            .any(|a| a.provider_id == target_pid && a.uuid == norm_uuid)
        };
        if !owner_exists {
          continue;
        }
        dc.account_uuid = norm_uuid.clone();
        dc.provider_id = if target_pid.is_cue() {
          None
        } else {
          Some(target_pid.clone())
        };
        if let Some(existing) = locked.store.cue_direct_chats.iter_mut().find(|c| {
          c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &target_pid
            && c.account_uuid == norm_uuid
        }) {
          Self::merge_extra_fill_missing(&mut existing.extra, &dc.extra);
          if existing.messages.is_empty() && existing.active_topic_id.is_none() {
            existing.active_topic_id = dc.active_topic_id.clone().filter(|id| {
              !existing.archived_topics.iter().any(|topic| &topic.id == id)
            });
            if existing.active_topic_id.is_some() {
              existing.active_topic_title = dc.active_topic_title.clone();
            }
          }
          let separate_topic = dc.active_topic_id.as_ref().is_some_and(|id| {
            existing.archived_topics.iter().any(|topic| &topic.id == id)
              || (existing.active_topic_id.is_some() && existing.active_topic_id.as_ref() != Some(id)
                && !existing.messages.iter().any(|local| dc.messages.iter().any(|msg| msg.id == local.id)))
          });
          if separate_topic {
            Self::archive_current_direct_topic(&mut dc);
          } else {
            if existing.thread_url.is_none() {
              existing.thread_url = dc.thread_url;
            }
            let incoming_messages = std::mem::take(&mut dc.messages)
              .into_iter()
              .map(|mut message| {
                let rewritten_error = Self::normalize_incoming_message(&mut message);
                (message, rewritten_error)
              })
              .collect();
            Self::merge_chat_messages_incoming(&mut existing.messages, incoming_messages);
          }
          Self::dedup_archived_topics(existing);
          for topic in dc.archived_topics {
            Self::merge_chat_topic(existing, topic);
          }
          if existing.archived_topics.len() > 30 {
            existing.archived_topics.truncate(30);
          }
        } else {
          // New direct chat lands whole: repeated message ids,
          // duplicate topic ids, and an archived copy of the
          // active topic are all single writer rows/owners and
          // would hard-fail every save. Route topics through the
          // same merge an existing chat uses (duplicate topics
          // pair-merge, active-id topic folds into the active
          // messages, new topics de-duplicate their messages).
          Self::dedup_incoming_messages(&mut dc.messages);
          for topic in std::mem::take(&mut dc.archived_topics) {
            Self::merge_chat_topic(&mut dc, topic);
          }
          locked.store.cue_direct_chats.push(dc);
        }
      }

      if include_full_config {
        if let Some(app_cfg) = payload.app_config {
          if let Some(mut cu) = app_cfg.computer_use {
            cu.local_brain_agent_id = cu
              .local_brain_agent_id
              .map(|s| s.trim().to_string())
              .filter(|s| !s.is_empty());
            cu.local_brain_agent_keys =
              crate::storage::normalize_local_brain_agent_keys(&cu.local_brain_agent_keys);
            cu.max_steps = cu.max_steps.clamp(1, 30);
            locked.store.settings.computer_use = cu;
            restored_app_config = true;
          }
          for srv in app_cfg.mcp_servers {
            let clean_id = srv.id.trim().to_string();
            let clean_name = srv.name.trim().to_string();
            if clean_id.is_empty() || clean_name.is_empty() {
              continue;
            }
            if let Some(existing) = locked
              .store
              .settings
              .mcp_servers
              .iter_mut()
              .find(|m| m.id == clean_id || m.name.eq_ignore_ascii_case(&clean_name))
            {
              *existing = srv;
            } else if locked.store.settings.mcp_servers.len() < 60 {
              locked.store.settings.mcp_servers.push(srv);
            }
            merged_mcp_servers += 1;
            restored_app_config = true;
          }
          if let Some(mut lmcp) = app_cfg.local_mcp {
            if lmcp.port < 1024 {
              lmcp.port = crate::storage::default_local_mcp_port();
            }
            locked.store.settings.local_mcp = lmcp;
            restored_app_config = true;
          }
          if let Some(mut gw) = app_cfg.local_gateway {
            if gw.port < 1024 {
              gw.port = crate::storage::default_local_gateway_port();
            }
            locked.store.settings.local_gateway = gw;
            restored_app_config = true;
          }
          for ch in app_cfg.im_channels {
            if ch.id.trim().is_empty() {
              continue;
            }
            if let Some(existing) = locked
              .store
              .settings
              .im_channels
              .iter_mut()
              .find(|c| c.id == ch.id)
            {
              *existing = ch;
            } else if locked.store.settings.im_channels.len() < 30 {
              locked.store.settings.im_channels.push(ch);
            }
            restored_app_config = true;
          }
          if let Some(mut bb) = app_cfg.browser_bridge {
            if bb.port < 1024 {
              bb.port = 19731;
            }
            bb.max_agent_steps = bb.max_agent_steps.clamp(1, 30);
            locked.store.settings.browser_bridge = bb;
            restored_app_config = true;
          }
          if let Some(rp) = app_cfg.relay_proxy {
            locked.store.settings.relay_proxy = rp;
            restored_app_config = true;
          }
          if let Some(prefs) = app_cfg.preferences {
            let s = &mut locked.store.settings;
            if let Some(v) = prefs.minimize_to_tray {
              s.minimize_to_tray = v;
            }
            if let Some(v) = prefs.prevent_sleep {
              s.prevent_sleep = v;
            }
            if let Some(v) = prefs.global_shortcut {
              s.global_shortcut = v;
            }
            if let Some(v) = prefs.ui_zoom_percent {
              s.ui_zoom_percent = v.clamp(70, 150);
            }
            if let Some(v) = prefs.auto_approve {
              s.auto_approve = v;
            }
            if let Some(v) = prefs.isolate_same_proxy_keep_alive {
              s.isolate_same_proxy_keep_alive = v;
            }
            // Device-local perf prefs: ignore values from other devices
            // (older versions still send them) so sync cannot undo the
            // low-power defaults on this machine.
            let _ = prefs.max_warm_desktop_views;
            if let Some(v) = prefs.idle_reclaim_mins {
              s.idle_reclaim_mins = v.clamp(1, 240);
            }
            let _ = prefs.silent_sync_interval_mins;
            if let Some(v) = prefs.enable_protocol_transport {
              s.enable_protocol_transport = v;
            }
            let _ = prefs.reply_notification_enabled;
            let _ = prefs.reply_sound_enabled;
            if let Some(v) = prefs.reply_sound_preset {
              s.reply_sound_preset = v;
            }
            if let Some(v) = prefs.reply_sound_volume {
              s.reply_sound_volume = v.clamp(0, 100);
            }
            if let Some(v) = prefs.notify_only_when_background {
              s.notify_only_when_background = v;
            }
            if let Some(v) = prefs.ai_note_access_enabled {
              s.ai_note_access_enabled = v;
            }
            if let Some(v) = prefs.translation_engine.filter(|e| matches!(e.as_str(), "free" | "muse_side_chat" | "brain")) {
              s.translation_engine = v;
            }
            if let Some(v) = prefs.translation_target_lang.filter(|l| !l.trim().is_empty()) {
              s.translation_target_lang = v.trim().chars().take(24).collect();
            }
            if let Some(v) = prefs.translation_secondary_lang.filter(|l| !l.trim().is_empty()) {
              s.translation_secondary_lang = v.trim().chars().take(24).collect();
            }
            if !prefs.translation_muse_uuids.is_empty() {
              s.translation_muse_uuids = prefs
                .translation_muse_uuids
                .into_iter()
                .map(|x| x.trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty())
                .collect();
            }
            restored_app_config = true;
          }
        }
      }

      let app_data_dir = locked.app_data_dir.clone();
      for acc in &locked.store.accounts {
        if !accepted_cookie_ts.contains_key(&(acc.provider_id.clone(), acc.uuid.clone())) {
          continue;
        }
        let key_str = format!("{}:{}", acc.provider_id.as_str(), acc.uuid);
        if acc.provider_id.is_dot() {
          if let Some(creds) = payload.dot_oauth_credentials.get(&key_str) {
            pending_dot_writes.push((
              AccountKey {
                provider_id: acc.provider_id.clone(),
                uuid: acc.uuid.clone(),
              },
              app_data_dir.join("profiles").join(&acc.uuid),
              creds.clone(),
            ));
          }
        }
        let Some(specs) = payload.account_cookies.get(&key_str) else {
          continue;
        };
        if specs.is_empty() {
          continue;
        }
        let Some(spec) = resolve_provider(&acc.provider_id) else {
          continue;
        };
        if !spec.info.enabled {
          continue;
        }
        let mut merged_specs = specs.clone();
        if acc.provider_id.is_cue() {
          let extracted_tok = specs
            .iter()
            .find(|c| {
              c.name.trim().eq_ignore_ascii_case("cue_session_id") && !c.value.trim().is_empty()
            })
            .or_else(|| {
              specs.iter().find(|c| {
                c.name.trim().eq_ignore_ascii_case("session_id") && !c.value.trim().is_empty()
              })
            })
            .map(|c| c.value.trim().to_string());
          if let Some(tok) = extracted_tok {
            for extra in crate::protocol_cue::build_cue_cookie_specs(&tok) {
              let already_has = merged_specs.iter().any(|existing| {
                existing.name == extra.name
                  && existing.domain.eq_ignore_ascii_case(&extra.domain)
                  && existing.path == extra.path
              });
              if !already_has {
                merged_specs.push(extra);
              }
            }
          }
        }
        let content_hash = Self::synced_cookie_content_hash(&merged_specs);
        if Self::synced_cookie_unchanged(&acc.synced_cookie_hash, &content_hash) {
          // Identical to what this device already imported: rewriting
          // would reset auth_state to Unknown and ping-pong between
          // devices. Keep local session untouched; only the auth
          // timestamp is advanced below.
          unchanged_cookie_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
          continue;
        }
        let critical_hash =
          Self::critical_cookie_hash(&acc.provider_id, &merged_specs);
        accepted_critical_hash.insert(
          (acc.provider_id.clone(), acc.uuid.clone()),
          critical_hash.clone(),
        );
        accepted_cookie_hash.insert(
          (acc.provider_id.clone(), acc.uuid.clone()),
          if critical_hash.is_empty() {
            content_hash
          } else {
            format!("{content_hash}:{critical_hash}")
          },
        );
        let key = AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        };
        let effective_proxy_raw = Self::resolve_account_effective_proxy(&locked.store, &acc)
          .ok()
          .flatten()
          .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)))
          .map(|u| u.to_string())
          .unwrap_or_default();
        pending_cookie_writes.push((
          key,
          spec,
          effective_proxy_raw,
          app_data_dir.join("profiles").join(&acc.uuid),
          merged_specs,
        ));
      }

      for key in &unchanged_cookie_keys {
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          let prev_auth_updated_at_ms = target.auth_updated_at_ms;
          let incoming_auth_ts = accepted_cookie_ts
            .get(&(key.provider_id.clone(), key.uuid.clone()))
            .copied();
          if let Some(ts) = incoming_auth_ts {
            if ts > target.auth_updated_at_ms {
              target.auth_updated_at_ms = ts;
            }
          }
          // Same-hash trap: skipping the rewrite must not skip the
          // state repair. The identical cookie is already in this
          // profile, so a sender-verified login repairs a local
          // Unknown/LoggedOut back to green, and a Gemini sender in
          // web mode switches this device to web mode too. Generic
          // web providers additionally require the sender stamp to
          // be no older than the local one, matching the merge
          // adjudication (a newer local logged-out verdict stands).
          let generic_ts_ok = !key.provider_id.is_generic_web()
            || incoming_auth_ts.is_some_and(|ts| ts >= prev_auth_updated_at_ms);
          if (key.provider_id.is_gemini()
            || key.provider_id.is_muse()
            || key.provider_id.is_generic_web())
            && !target.identity_mismatch
            && generic_ts_ok
          {
            if accepted_incoming_auth
              .get(&(key.provider_id.clone(), key.uuid.clone()))
              == Some(&AuthState::Authenticated)
            {
              target.auth_state = AuthState::Authenticated;
            }
            if key.provider_id.is_gemini() {
              if let Some(&(incoming_lightweight, incoming_mode_ts)) =
                accepted_incoming_mode.get(&(key.provider_id.clone(), key.uuid.clone()))
              {
                if Self::gemini_cookie_landing_forces_web(
                  incoming_lightweight,
                  incoming_mode_ts,
                  target.mode_updated_at_ms,
                ) {
                  target.lightweight_chat = false;
                  if incoming_mode_ts > target.mode_updated_at_ms {
                    target.mode_updated_at_ms = incoming_mode_ts;
                  }
                }
              }
            }
          }
        }
        self.invalidate_protocol_caches_for_key(key);
        super::keepalive::append_auth_event_log(
          &app_data_dir,
          key.provider_id.as_str(),
          &key.uuid,
          "sync_cookie_unchanged",
          "identical_content_skip_rewrite",
        );
      }

      for key in &proxy_changed_keys {
        if let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          let eff = Self::resolve_account_effective_proxy(&locked.store, acc)
            .ok()
            .flatten();
          crate::protocol_client::evict_protocol_http_client(eff.as_ref());
        }
        #[cfg(desktop)]
        {
          locked.prewarm_failed.remove(key);
          if let Some(entry) = locked.warm_pool.remove(key) {
            Self::close_warm_entry(app, entry);
          }
        }
      }

      // Pin the on-stage session presentation before persisting
      // the merge (see stash_active_sync_session_locked).
      let prev_pending =
        Self::stash_active_sync_session_locked(&mut locked, &active_session_pin);
      if let Err(error) = locked.persist() {
        locked.store = previous;
        if let Some((pin_key, ..)) = &active_session_pin {
          match prev_pending {
            Some(pending) => {
              locked.sync_pending_session.insert(pin_key.clone(), pending);
            }
            None => {
              locked.sync_pending_session.remove(pin_key);
            }
          }
        }
        crate::providers::sync_custom_providers(&locked.store.custom_providers);
        return Err(error);
      }
    }

    if !tombstoned_removed_keys.is_empty() {
      // Push the post-deletion snapshot so the server copy drops the
      // account too; only bumped when something was actually removed,
      // so this cannot loop.
      self.mark_store_dirty();
      for key in &tombstoned_removed_keys {
        if key.provider_id.is_cue() {
          self.stop_cue_realtime_listener(&key.uuid);
          self.clear_pending_cue_login(&key.uuid);
        }
        if key.provider_id.is_hark() {
          self.clear_pending_hark_login(&key.uuid);
        }
        if key.provider_id.is_dot() {
          self.cancel_pending_dot_oauth_for_uuid(&key.uuid);
          self.cancel_dot_watchers_for_account(&key.uuid);
        }
        self.invalidate_windows_protocol_cookie_cache(key);
        Self::clear_translate_thread_cache_for_account(&key.provider_id, &key.uuid);
        if key.provider_id.is_muse() {
          crate::protocol_muse::invalidate_account_caches(&key.uuid);
        }
        if self.delete_profile_for_key(app, &key.uuid).await.is_ok() {
          let mut locked = self.inner.lock().await;
          locked.store.pending_cleanup.retain(|k| k != key);
          locked.persist_or_notify(MessageWrites::Unchanged);
        }
      }
    }

    for key in &gemini_binding_changed_keys {
      crate::protocol_gemini::invalidate_account_caches(&key.uuid);
      self.invalidate_windows_protocol_cookie_cache(key);
    }

    // Tombstone removals also resync the singbox runtime: a deleted
    // account may have held a relay/pool outbound that must be torn
    // down, mirroring remove_account.
    let proxy_sync_error = if merged_proxy_pools > 0
      || !proxy_changed_keys.is_empty()
      || !tombstoned_removed_keys.is_empty()
    {
      self.sync_singbox_runtime(app).await.err()
    } else {
      None
    };

    let mut skipped_cookie_accounts = 0usize;
    let mut first_cookie_err: Option<String> = None;
    let mut refreshed_keys: Vec<AccountKey> = Vec::new();

    let mut cookie_ok_keys: HashSet<AccountKey> = HashSet::new();

    for (key, spec, proxy_raw, profile_dir, specs) in pending_cookie_writes {
      // Synced Gemini cookie is the newest import: normalize
      // same-name scope copies (newest wins) and let the write's
      // clear-hosts pass remove every old google-scope copy.
      let specs = if key.provider_id.is_gemini() {
        crate::protocol_gemini::normalize_gemini_cookie_specs(specs)
      } else if key.provider_id.is_hark() {
        crate::protocol_hark::normalize_hark_cookie_specs(specs)
      } else {
        specs
      };
      // Cue session replacement: stop the old session's realtime
      // listener BEFORE writing the synced cookie, so it cannot
      // keep streaming (or judge logout) for the previous login.
      // It is restarted after the write + status refresh below;
      // on write failure the old listener is restored.
      let Ok(url) = Url::parse(&spec.info.entry_url) else {
        skipped_cookie_accounts += 1;
        continue;
      };
      if key.provider_id.is_cue() {
        self.stop_cue_realtime_listener(&key.uuid);
      }
      let clear_hosts = spec.cookie_hosts();
      match self
        .write_imported_cookies_to_store(app, &key, &url, &proxy_raw, &profile_dir, &specs, &clear_hosts)
        .await
      {
        Ok(_) => {
          self.invalidate_protocol_caches_for_key(&key);
          if key.provider_id.is_gemini() {
            // The synced cookie just replaced the profile cookie:
            // any locally rotated-TS shadow now belongs to the old
            // login and would poison protocol mode. Clear it plus
            // the protocol session cache and the Windows snapshot.
            crate::protocol_gemini::clear_rotated_cookie_file(&profile_dir);
            crate::protocol_gemini::clear_gemini_pending_set_cookies(&key.uuid);
          }
          cookie_ok_keys.insert(key.clone());
          if !refreshed_keys.contains(&key) {
            refreshed_keys.push(key);
          }
        }
        Err(err) => {
          if key.provider_id.is_cue() {
            // Write failed: old cookie still in place, restore
            // its listener (no-op unless still Authenticated).
            self.ensure_cue_realtime_listener(app, key.uuid.clone());
          }
          eprintln!(
            "[sync-cookie-import] failed {:?} {}: {}",
            key.provider_id, key.uuid, err
          );
          if first_cookie_err.is_none() {
            first_cookie_err = Some(err);
          }
          skipped_cookie_accounts += 1;
        }
      }
    }

    for (key, profile_dir, creds) in pending_dot_writes {
      match crate::protocol_dot::save_oauth_credentials(&profile_dir, &creds) {
        Ok(_) => {
          self.invalidate_protocol_caches_for_key(&key);
          dot_written_keys.insert(key.clone());
          cookie_ok_keys.insert(key.clone());
          if !refreshed_keys.contains(&key) {
            refreshed_keys.push(key);
          }
        }
        Err(err) => {
          eprintln!("[sync-dot-oauth-import] failed {}: {}", key.uuid, err);
          if first_cookie_err.is_none() {
            first_cookie_err = Some(err);
          }
          if !cookie_ok_keys.contains(&key) {
            skipped_cookie_accounts += 1;
          }
        }
      }
    }
    let imported_cookie_accounts = cookie_ok_keys.len();

    let snap = {
      let mut locked = self.inner.lock().await;
      // Cookie/Dot credentials are already written to the profiles
      // at this point; the account state below (auth_state, synced
      // hash, stamps, restored config) is the second half. If its
      // persist fails, memory must roll back to the on-disk store
      // instead of diverging: a memory-only synced hash would make
      // the next bundle skip the cookie rewrite as "unchanged"
      // while disk still holds the old state, and a restart would
      // silently lose the green state. Rolling back keeps disk and
      // memory identical; the credential itself stays in the
      // profile, and the next sync re-imports it (hash differs)
      // and re-applies this state. Runtime-only marks below
      // (recent_synced_cookie_keys grace window, cleared page
      // errors) intentionally survive the rollback: they protect
      // the just-written login from a stale logged-out verdict.
      let rollback_store = if refreshed_keys.is_empty() && !restored_app_config {
        None
      } else {
        Some(locked.store.clone())
      };
      let prev_auto_approve = self.auto_approve.load(Ordering::SeqCst);
      let prev_ui_zoom_percent = self.ui_zoom_percent.load(Ordering::SeqCst);
      let sync_mark_ts = now_ms();
      locked
        .recent_synced_cookie_keys
        .retain(|_, ts| sync_mark_ts.saturating_sub(*ts) <= 60_000);
      for key in &refreshed_keys {
        locked.account_page_errors.remove(key);
        locked
          .recent_synced_cookie_keys
          .insert(key.clone(), sync_mark_ts);
        #[cfg(desktop)]
        {
          locked.prewarm_failed.remove(key);
          locked.cookie_checked_at.remove(key);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.auth_state = if target.identity_mismatch {
            AuthState::Unknown
          } else {
            Self::synced_auth_state_after_cookie_write(
              &target.provider_id.clone(),
              accepted_incoming_auth
                .get(&(key.provider_id.clone(), key.uuid.clone()))
                .unwrap_or(&AuthState::Unknown),
              &target.auth_state.clone(),
            )
          };
          if let Some(&ts) = accepted_cookie_ts.get(&(key.provider_id.clone(), key.uuid.clone())) {
            if ts > target.auth_updated_at_ms {
              target.auth_updated_at_ms = ts;
            }
          }
          if let Some(hash) =
            accepted_cookie_hash.get(&(key.provider_id.clone(), key.uuid.clone()))
          {
            target.synced_cookie_hash = hash.clone();
          }
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
          // Source in web mode: the synced cookie was verified on
          // the web page, so land this device on the web stage too
          // instead of leaving it in sticky protocol mode where a
          // protocol replay can 403 a good login.
          if key.provider_id.is_gemini() {
            if let Some(&(incoming_lightweight, incoming_mode_ts)) =
              accepted_incoming_mode.get(&(key.provider_id.clone(), key.uuid.clone()))
            {
              if Self::gemini_cookie_landing_forces_web(
                incoming_lightweight,
                incoming_mode_ts,
                target.mode_updated_at_ms,
              ) {
                target.lightweight_chat = false;
                if incoming_mode_ts > target.mode_updated_at_ms {
                  target.mode_updated_at_ms = incoming_mode_ts;
                }
              }
            }
          }
        }
        // Ledger entry so a later logged_out can be correlated with a
        // sync import (auth-events.log). No cookie values, ever.
        super::keepalive::append_auth_event_log(
          &locked.app_data_dir,
          key.provider_id.as_str(),
          &key.uuid,
          "sync_cookie_imported",
          &format!(
            "incoming_auth_updated_at_ms={}",
            accepted_cookie_ts
              .get(&(key.provider_id.clone(), key.uuid.clone()))
              .copied()
              .unwrap_or(0)
          ),
        );
      }
      if restored_app_config {
        // Slim build: synced config cannot re-enable auto-approve on desktop.
        self.auto_approve.store(
          !cfg!(desktop) && locked.store.settings.auto_approve,
          Ordering::SeqCst,
        );
        if !cfg!(desktop) && locked.store.settings.auto_approve {
          self.ensure_auto_approve_watcher_started(app.clone());
        }
        self.ui_zoom_percent.store(locked.store.settings.ui_zoom_percent, Ordering::SeqCst);
        #[cfg(desktop)]
        crate::platform::set_prevent_sleep(false); // Slim build
      }
      // Cookie-phase auth/mode changes (auth after write, Gemini
      // force-web) are pinned the same way as the merge phase.
      Self::stash_active_sync_session_locked(&mut locked, &active_session_pin);
      if let Err(error) = locked.persist_metadata() {
        if let Some(store) = rollback_store {
          locked.store = store;
          // Rollback restored merged values; re-pin presentation.
          Self::stash_active_sync_session_locked(
            &mut locked,
            &active_session_pin,
          );
        }
        if restored_app_config {
          self.auto_approve.store(prev_auto_approve, Ordering::SeqCst);
          self
            .ui_zoom_percent
            .store(prev_ui_zoom_percent, Ordering::SeqCst);
        }
        locked.notice = Some(error.clone());
        return Err(error);
      }
      let mut notice = format!(
        "同步完成：新增 {} 个账号，更新 {} 个账号，写入 {} 个账号登录态",
        added_accounts, updated_accounts, imported_cookie_accounts
      );
      if restored_app_config {
        notice.push_str("，已恢复全量配置（大脑 / MCP / 网关 / 偏好）");
      }
      if merged_proxy_pools > 0 {
        notice.push_str(&format!("，合并 {} 个代理池", merged_proxy_pools));
      }
      if let Some(error) = proxy_sync_error {
        notice.push_str(&format!("，代理池启动失败（{error}）"));
      }
      if skipped_cookie_accounts > 0 {
        let reason = first_cookie_err.unwrap_or_else(|| "未知错误".to_string());
        notice.push_str(&format!(
          "，{} 个账号登录态写入失败（{}）",
          skipped_cookie_accounts, reason
        ));
      }
      if silent {
        eprintln!("[sync] silent apply: {notice}");
      } else {
        locked.notice = Some(notice);
      }
      Self::snapshot_from_locked(&locked)
    };

    self.emit_snapshot(app, &snap);

    #[cfg(desktop)]
    if restored_app_config {
      let (bridge_cfg, local_mcp_cfg, im_cfgs, gateway_enabled) = {
        let locked = self.inner.lock().await;
        (
          locked.store.settings.browser_bridge.clone(),
          locked.store.settings.local_mcp.clone(),
          locked.store.settings.im_channels.clone(),
          locked.store.settings.local_gateway.enabled,
        )
      };
      self
        .browser_bridge
        .sync_with_config(Arc::clone(self), app.clone(), bridge_cfg)
        .await;
      self
        .local_mcp
        .sync_with_config(Arc::clone(self), local_mcp_cfg)
        .await;
      self
        .im_channels
        .sync_channels(Arc::clone(self), app.clone(), im_cfgs);
      crate::extensions::sync_restored_local_gateway(
        app.clone(),
        Arc::clone(self),
        gateway_enabled,
      )
      .await;
    }

    for key in &refreshed_keys {
      // On-stage account with a pinned sync stash: a status
      // probe now would flip the pinned auth presentation
      // mid-session. Verification runs when the stash applies
      // (leave / deferred reload).
      let pinned_pending = {
        let locked = self.inner.lock().await;
        locked.sync_pending_session.contains_key(key)
          && locked
            .active_slot
            .as_ref()
            .is_some_and(|slot| &slot.account_key == key)
      };
      if pinned_pending {
        continue;
      }
      if key.provider_id.is_cue() {
        // Restart against the newly written cookie: stop anything
        // that (re)started during the write, refresh status (which
        // ensures the listener on success), then ensure once more
        // if the account landed Authenticated.
        self.stop_cue_realtime_listener(&key.uuid);
        let _ = self
          .refresh_cue_account_status_with_notice(app, &key.uuid, false)
          .await;
        let authenticated = {
          let locked = self.inner.lock().await;
          locked.store.accounts.iter().any(|a| {
            a.provider_id == key.provider_id
              && a.uuid == key.uuid
              && a.auth_state == AuthState::Authenticated
          })
        };
        if authenticated {
          self.restart_cue_realtime_listener(app, &key.uuid);
        }
      } else if key.provider_id.is_xiaodou()
        || key.provider_id.is_dot()
        || (key.provider_id.is_gemini()
          && self
            .inner
            .lock()
            .await
            .store
            .accounts
            .iter()
            .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.lightweight_chat))
      {
        let _ = self
          .refresh_lightweight_account_status(app, key.clone(), false)
          .await;
      } else if key.provider_id.is_hark() || key.provider_id.is_muse() {
        let is_lightweight = {
          let locked = self.inner.lock().await;
          locked
            .store
            .accounts
            .iter()
            .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.lightweight_chat)
        };
        if is_lightweight {
          let _ = self
            .refresh_lightweight_account_status(app, key.clone(), false)
            .await;
        }
      }
    }

    for key in &refreshed_keys {
      if key.provider_id.is_gemini() {
        let notice = {
          let locked = self.inner.lock().await;
          locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            .and_then(|a| Self::synced_gemini_verify_notice(&a.auth_state, silent))
        };
        if let Some(notice) = notice {
          let mut locked = self.inner.lock().await;
          locked.notice = Some(notice.to_string());
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
        }
      }
    }

    // Sync-triggered rebuild suppression: only a critical
    // login-cookie change, an auth transition, a Dot credential
    // replacement, a Gemini identity-binding change, or a
    // mode/auth flip on a warm page may rebuild/close a page.
    // Ordinary cookie rotation was written to the profile above
    // and is picked up on the next open -- the live page, warm
    // or on stage, is never torn down for it. Eligible accounts
    // go through the coalescing pending queue (warm closes
    // stale immediately; the on-stage account waits for
    // switch-away / unfocus+idle / generation end).
    #[cfg(desktop)]
    {
      let mut eligible: Vec<AccountKey> = Vec::new();
      {
        let locked = self.inner.lock().await;
        for key in &refreshed_keys {
          let (prev_auth, _prev_lightweight, prev_critical) = pre_sync_state
            .get(key)
            .cloned()
            .unwrap_or((AuthState::Unknown, false, String::new()));
          let incoming_auth = accepted_incoming_auth
            .get(&(key.provider_id.clone(), key.uuid.clone()))
            .cloned()
            .unwrap_or_else(|| prev_auth.clone());
          // Post-write auth (pending stash counts as the merged
          // value) is the transition that matters on stage.
          let post_auth = locked
            .sync_pending_session
            .get(key)
            .map(|pending| pending.auth_state.clone())
            .or_else(|| {
              locked
                .store
                .accounts
                .iter()
                .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
                .map(|a| a.auth_state.clone())
            })
            .unwrap_or_else(|| incoming_auth.clone());
          let incoming_critical = accepted_critical_hash
            .get(&(key.provider_id.clone(), key.uuid.clone()))
            .cloned()
            .unwrap_or_default();
          let native_stage = locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            .is_some_and(|a| {
              let mut probe = a.clone();
              if let Some(pending) = locked.sync_pending_session.get(key) {
                probe.lightweight_chat = pending.lightweight_chat;
                probe.auth_state = pending.auth_state.clone();
              }
              Self::uses_native_direct_stage(&probe)
            });
          if !native_stage
            && (Self::sync_reload_eligible(
              &prev_critical,
              &incoming_critical,
              &prev_auth,
              &post_auth,
              dot_written_keys.contains(key),
            ) || gemini_binding_changed_keys.contains(key))
            && (locked
              .active_slot
              .as_ref()
              .is_some_and(|slot| &slot.account_key == key)
              || locked.warm_pool.contains_key(key))
          {
            eligible.push(key.clone());
          }
        }
        // Mode/auth flips without a cookie write (green travels,
        // mode merge): a warm page built under the old state is
        // stale; the on-stage account is pinned + queued.
        for (key, (prev_auth, prev_lightweight, _)) in &pre_sync_state {
          if eligible.contains(key) || refreshed_keys.contains(key) {
            continue;
          }
          let Some(acc) = locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          else {
            continue;
          };
          let pending = locked.sync_pending_session.get(key);
          let post_auth = pending
            .map(|p| p.auth_state.clone())
            .unwrap_or_else(|| acc.auth_state.clone());
          let post_lightweight = pending
            .map(|p| p.lightweight_chat)
            .unwrap_or(acc.lightweight_chat);
          if (post_auth != *prev_auth || post_lightweight != *prev_lightweight)
            && (locked
              .active_slot
              .as_ref()
              .is_some_and(|slot| &slot.account_key == key)
              || locked.warm_pool.contains_key(key))
          {
            eligible.push(key.clone());
          }
        }
      }
      if !eligible.is_empty() {
        eprintln!(
          "[sync] deferred reload queued for {} account(s); ordinary rotation suppressed",
          eligible.len()
        );
        self.enqueue_sync_reloads(app, &eligible).await;
      }
    }

    #[cfg(not(desktop))]
    let _ = (&pre_sync_state, &accepted_critical_hash, &dot_written_keys);
    let final_snap = self.get_snapshot().await;

    Ok(ImportSyncBundleResponse {
      snapshot: final_snap,
      summary: crate::sync_bundle::SyncImportSummary {
        added_accounts,
        updated_accounts,
        imported_cookie_accounts,
        skipped_cookie_accounts,
        merged_groups,
        merged_external_agents,
        merged_proxy_pools,
        merged_mcp_servers,
        restored_app_config,
      },
    })
  }

  pub async fn export_sync_bundle(
    &self,
    app: &AppHandle,
    passphrase: String,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
    include_full_config: bool,
  ) -> Result<crate::sync_bundle::ExportSyncBundleResponse, String> {
    let (payload, cookie_account_count, incomplete_cookie_accounts, withheld_cookie_accounts) =
      self
      .build_sync_bundle_payload(
        app,
        include_proxy,
        account_keys.as_deref(),
        true,
        include_full_config,
      )
      .await?;
    if Self::manual_sync_aborts_on_incomplete(
      &incomplete_cookie_accounts,
      &withheld_cookie_accounts,
    ) {
      return Err(format!(
        "同步打包未完成：{} 个账号登录态读取失败或缺少关键 Cookie（{}），已中止以免覆盖完整登录态，请打开对应账号确认登录后重试",
        incomplete_cookie_accounts.len(),
        incomplete_cookie_accounts.join(", ")
      ));
    }
    let account_count = payload.accounts.len();
    let bundle_json = crate::sync_bundle::encrypt_sync_bundle(&payload, &passphrase)?;
    if bundle_json.len() > crate::sync_bundle::MAX_SYNC_BODY_BYTES {
      return Err("加密备份超过 32 MB 导入上限，请分批选择账号导出".to_string());
    }
    let filename = format!("account-manager-sync-{}.maam", now_ms() / 1000);

    #[cfg(desktop)]
    let (saved_path, download_id) = {
      let base_dir = self
        .configured_download_directory()
        .or_else(|| app.path().download_dir().ok().filter(|p| p.is_dir()))
        .unwrap_or_else(|| app.path().app_data_dir().unwrap_or_else(|_| PathBuf::from(".")));
      if let Ok(dest) = Self::write_download_file(&base_dir, &filename, |output| {
        std::io::Write::write_all(output, bundle_json.as_bytes())
      }) {
        let id = self.download_counter.fetch_add(1, Ordering::SeqCst);
        self
          .recent_downloads
          .lock()
          .unwrap()
          .insert(id, dest.clone());
        (Some(dest.to_string_lossy().to_string()), Some(id))
      } else {
        (None, None)
      }
    };
    #[cfg(mobile)]
    let (saved_path, download_id) = (
      Some(
        Self::save_mobile_export(app, &filename, bundle_json.as_bytes(), "application/octet-stream")
          .await?,
      ),
      None,
    );

    Ok(crate::sync_bundle::ExportSyncBundleResponse {
      filename,
      saved_path,
      download_id,
      bundle_json,
      account_count,
      cookie_account_count,
    })
  }

  pub async fn import_sync_bundle(
    self: &Arc<Self>,
    app: &AppHandle,
    bundle_json: String,
    passphrase: String,
    include_proxy: bool,
    include_full_config: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    let payload = crate::sync_bundle::decrypt_sync_bundle(&bundle_json, &passphrase)?;
    self
      .apply_sync_bundle(app, payload, include_proxy, include_full_config, false)
      .await
  }

  pub async fn start_lan_sync_share(
    &self,
    app: &AppHandle,
    passphrase: Option<String>,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
    include_full_config: bool,
  ) -> Result<crate::sync_bundle::LanSyncShareInfo, String> {
    #[cfg(target_os = "android")]
    if !crate::platform::mobile::ensure_local_network_permission(app).await? {
      return Err("未授予本地网络权限，请在系统设置中允许智能组织引擎访问本地网络后重试".to_string());
    }
    let _ = self.stop_lan_sync_share(app).await;

    let pass = match passphrase.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      Some(p) => crate::sync_bundle::validate_sync_passphrase(p)?,
      None => crate::sync_bundle::generate_lan_pin(),
    };

    let (payload, cookie_account_count, incomplete_cookie_accounts, withheld_cookie_accounts) =
      self
      .build_sync_bundle_payload(
        app,
        include_proxy,
        account_keys.as_deref(),
        false,
        include_full_config,
      )
      .await?;
    if Self::manual_sync_aborts_on_incomplete(
      &incomplete_cookie_accounts,
      &withheld_cookie_accounts,
    ) {
      return Err(format!(
        "同步打包未完成：{} 个账号登录态读取失败或缺少关键 Cookie（{}），已中止以免覆盖完整登录态，请打开对应账号确认登录后重试",
        incomplete_cookie_accounts.len(),
        incomplete_cookie_accounts.join(", ")
      ));
    }
    let account_count = payload.accounts.len();
    let encrypted = crate::sync_bundle::encrypt_sync_bundle(&payload, &pass)?;
    let started = crate::sync_bundle::spawn_lan_sync_server(encrypted, pass.clone(), 3, 180).await?;

    {
      let mut locked = self.inner.lock().await;
      if let Some(prev) = locked.lan_sync_cancel.take() {
        let _ = prev.send(());
      }
      locked.lan_sync_cancel = Some(started.cancel_tx);
    }

    Ok(crate::sync_bundle::LanSyncShareInfo {
      mode: "lan".to_string(),
      relay_url: None,
      address: started.address,
      passphrase: pass,
      sync_uri: started.sync_uri,
      qr_svg: started.qr_svg,
      expires_at_ms: started.expires_at_ms,
      max_downloads: started.max_downloads,
      account_count,
      cookie_account_count,
    })
  }

  pub async fn start_relay_sync_share(
    &self,
    app: &AppHandle,
    relay_url: Option<String>,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
    include_full_config: bool,
  ) -> Result<crate::sync_bundle::LanSyncShareInfo, String> {
    let _ = self.stop_lan_sync_share(app).await;

    let base_url =
      crate::sync_bundle::normalize_relay_base_url(relay_url.as_deref().unwrap_or(""))?;
    let (payload, cookie_account_count, incomplete_cookie_accounts, withheld_cookie_accounts) =
      self
      .build_sync_bundle_payload(
        app,
        include_proxy,
        account_keys.as_deref(),
        false,
        include_full_config,
      )
      .await?;
    if Self::manual_sync_aborts_on_incomplete(
      &incomplete_cookie_accounts,
      &withheld_cookie_accounts,
    ) {
      return Err(format!(
        "同步打包未完成：{} 个账号登录态读取失败或缺少关键 Cookie（{}），已中止以免覆盖完整登录态，请打开对应账号确认登录后重试",
        incomplete_cookie_accounts.len(),
        incomplete_cookie_accounts.join(", ")
      ));
    }
    let account_count = payload.accounts.len();
    let prepared = crate::sync_bundle::prepare_relay_drop(&payload, &base_url, 3, 180)?;
    crate::sync_bundle::upload_relay_drop(app, &base_url, prepared.upload_json).await?;

    {
      let mut locked = self.inner.lock().await;
      locked.active_relay_drop = Some(crate::sync_bundle::ActiveRelayDrop {
        relay_url: base_url.clone(),
        channel_id: prepared.channel_id.clone(),
        delete_token: prepared.delete_token,
      });
    }

    let host = url::Url::parse(&base_url)
      .ok()
      .and_then(|u| u.host_str().map(str::to_string))
      .unwrap_or_else(|| base_url.clone());

    Ok(crate::sync_bundle::LanSyncShareInfo {
      mode: "relay".to_string(),
      relay_url: Some(base_url),
      address: format!("{host} / {}", &prepared.channel_id[..8]),
      passphrase: "每次随机 256-bit 密钥（仅含于二维码）".to_string(),
      sync_uri: prepared.sync_uri,
      qr_svg: prepared.qr_svg,
      expires_at_ms: prepared.expires_at_ms,
      max_downloads: prepared.max_downloads,
      account_count,
      cookie_account_count,
    })
  }

  pub async fn stop_lan_sync_share(&self, app: &AppHandle) -> Result<(), String> {
    let relay_drop = {
      let mut locked = self.inner.lock().await;
      if let Some(cancel) = locked.lan_sync_cancel.take() {
        let _ = cancel.send(());
      }
      locked.active_relay_drop.take()
    };
    if let Some(drop) = relay_drop {
      let _ = crate::sync_bundle::delete_relay_drop(app, &drop).await;
    }
    Ok(())
  }

  pub async fn pull_lan_sync_share(
    self: &Arc<Self>,
    app: &AppHandle,
    address: String,
    passphrase: String,
    include_proxy: bool,
    include_full_config: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    if crate::sync_bundle::is_relay_sync_uri(&address) {
      let target = crate::sync_bundle::parse_relay_target(&address, &passphrase)?;
      let resp = crate::sync_bundle::fetch_relay_drop(app, &target).await?;
      let payload = crate::sync_bundle::decrypt_relay_drop(&resp, &target.key)?;
      return self
        .apply_sync_bundle(app, payload, include_proxy, include_full_config, false)
        .await;
    }
    let (ip, port, pass) = crate::sync_bundle::parse_lan_target(&address, &passphrase)?;
    #[cfg(target_os = "android")]
    if !crate::platform::mobile::ensure_local_network_permission(app).await? {
      return Err("未授予本地网络权限，请在系统设置中允许智能组织引擎访问本地网络后重试".to_string());
    }
    let encrypted = crate::sync_bundle::fetch_lan_sync_bundle(ip, port, &pass).await?;
    let payload = crate::sync_bundle::decrypt_sync_bundle(&encrypted, &pass)?;
    self
      .apply_sync_bundle(app, payload, include_proxy, include_full_config, false)
      .await
  }

  pub async fn scan_sync_qr_code(&self, app: &AppHandle) -> Result<ScanQrResult, String> {
    #[cfg(mobile)]
    {
      let res = platform::mobile::scan_qr_code(app).await?;
      Ok(ScanQrResult {
        content: res.content,
        cancelled: res.cancelled,
      })
    }
    #[cfg(not(mobile))]
    {
      let _ = app;
      Err("桌面端请使用加密备份文件或输入局域网同步地址".to_string())
    }
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn persist_cloud_sync_config(
    &self,
    app: &AppHandle,
    req_cfg: &crate::sync_bundle::CloudSyncRequestConfig,
    resolved_gist_id: Option<&str>,
    sync_passphrase: Option<&str>,
    exported_at_ms: Option<u64>,
    status_note: Option<&str>,
  ) -> Result<(), String> {
    let clean_file = crate::sync_bundle::normalize_cloud_filename(req_cfg.filename.as_deref());
    let clean_slot = crate::sync_bundle::normalize_cloud_slot_id(&req_cfg.slot_id)
      .unwrap_or_else(|_| "default".to_string());
    let snap = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.webdav.clone();
      let mut next = previous.clone();
      next.provider = req_cfg.provider;
      next.url = req_cfg.url.trim().to_string();
      next.username = req_cfg.username.trim().to_string();
      next.password = req_cfg.password.clone();
      next.filename = clean_file;
      next.auth_header_name = req_cfg.auth_header_name.trim().to_string();
      next.auth_token = req_cfg.auth_token.trim().to_string();
      next.gist_id = resolved_gist_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| req_cfg.gist_id.trim())
        .to_string();
      next.slot_id = clean_slot;
      if let Some(pass) = sync_passphrase {
        if !pass.trim().is_empty() {
          next.sync_passphrase = pass.to_string();
        }
      }
      if let Some(ts) = exported_at_ms {
        next.last_sync_at_ms = now_ms();
        if ts > next.last_remote_exported_at_ms {
          next.last_remote_exported_at_ms = ts;
        }
      }
      if let Some(st) = status_note {
        next.last_sync_status = st.to_string();
      }
      locked.store.settings.webdav = next;
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings.webdav = previous;
        return Err(err);
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(())
  }

  pub async fn test_cloud_sync(
    &self,
    app: &AppHandle,
    cfg: crate::sync_bundle::CloudSyncRequestConfig,
  ) -> Result<crate::sync_bundle::CloudSyncTestResult, String> {
    let res = crate::sync_bundle::test_cloud_sync_connection(app, &cfg).await?;
    let _ = self
      .persist_cloud_sync_config(
        app,
        &cfg,
        res.resolved_gist_id.as_deref(),
        None,
        None,
        Some("云端连接测试通过"),
      )
      .await;
    Ok(res)
  }

  // -----------------------------------------------------------------
  // Dual-bundle cloud push/pull (core accounts first, large messages
  // chunked). Status copy distinguishes 账号已同步 from 消息待重试.
  // -----------------------------------------------------------------

  pub(super) fn note_large_push_failure(&self, err: &str) {
    let deterministic = Self::auto_push_failure_is_deterministic(err)
      || err.contains("1 GB");
    let attempt = self.large_push_fail_attempt.fetch_add(1, Ordering::SeqCst);
    let delay_secs = Self::auto_push_backoff_delay_secs(attempt, deterministic);
    self.large_push_pending.store(true, Ordering::SeqCst);
    self
      .large_push_backoff_until_ms
      .store(now_ms() + delay_secs * 1000, Ordering::SeqCst);
    eprintln!(
      "[sync-dual] large push failed (deterministic={deterministic} attempt={attempt}); core already synced, message retry in {delay_secs}s"
    );
  }

  pub(super) fn clear_large_push_pending(&self) {
    self.large_push_pending.store(false, Ordering::SeqCst);
    self.large_push_backoff_until_ms.store(0, Ordering::SeqCst);
    self.large_push_fail_attempt.store(0, Ordering::SeqCst);
  }

  pub(super) fn large_push_backoff_active(&self) -> bool {
    self.large_push_pending.load(Ordering::SeqCst)
      && self.large_push_backoff_until_ms.load(Ordering::SeqCst) > now_ms()
  }

  /// Upload the large half: stream-serialize+gzip to a temp
  /// file, then 4 MiB chunks as encrypted blob envelopes with
  /// HEAD dedup, then the manifest commit (publish point).
  /// Any failure leaves the previous manifest untouched.
  pub(super) async fn push_large_bundle(
    &self,
    app: &AppHandle,
    cfg: &crate::sync_bundle::CloudSyncRequestConfig,
    passphrase: &str,
    large: crate::sync_bundle::SyncBundlePayload,
  ) -> Result<u64, String> {
    use std::io::Read;
    let exported_at_ms = large.exported_at_ms;
    let (gzip_file, total_bytes, gzip_sha256) =
      crate::sync_bundle::build_large_gzip_file(&large)?;
    drop(large);
    let mut file = std::fs::File::open(&gzip_file.path)
      .map_err(|e| format!("读取消息同步临时文件失败: {e}"))?;
    let mut chunk_sha256s: Vec<String> = Vec::new();
    let mut envelope_total: u64 = 0;
    let mut buf = vec![0u8; crate::sync_bundle::LARGE_CHUNK_BYTES];
    loop {
      let mut filled = 0usize;
      while filled < buf.len() {
        let n = file
          .read(&mut buf[filled..])
          .map_err(|e| format!("读取消息同步临时文件失败: {e}"))?;
        if n == 0 {
          break;
        }
        filled += n;
      }
      if filled == 0 {
        break;
      }
      if chunk_sha256s.len() >= crate::sync_bundle::MAX_LARGE_CHUNKS {
        return Err("消息同步分片数量超过上限（最多 256 片）".to_string());
      }
      let (sha256, envelope_json) = crate::sync_bundle::encrypt_sync_blob_envelope(
        &buf[..filled],
        passphrase,
        crate::self_hosted_sync::EVENT_SCOPE_DEFAULT,
      )?;
      envelope_total += envelope_json.len() as u64;
      crate::self_hosted_sync::upload_blob_envelope(
        app,
        &cfg.url,
        &cfg.auth_token,
        &sha256,
        envelope_json,
      )
      .await?;
      chunk_sha256s.push(sha256);
    }
    if envelope_total > crate::sync_bundle::MAX_LARGE_TOTAL_BYTES {
      return Err("消息同步包超过 1 GB 上限，已停止上传".to_string());
    }
    // Expected revision from the current manifest: a commit
    // racing another device gets 409 revision_conflict and
    // the retry pre-merges instead of overwriting. A newer
    // exportedAtMs likewise aborts before commit.
    let existing =
      crate::self_hosted_sync::pull_large_manifest(app, &cfg.url, &cfg.auth_token).await?;
    if let Some(existing) = &existing {
      if existing.exported_at_ms > exported_at_ms {
        return Err("云端消息包已被其他设备更新，消息待重试".to_string());
      }
    }
    let expected_revision = existing
      .as_ref()
      .and_then(|m| m.revision)
      .unwrap_or(0);
    let manifest = crate::sync_bundle::LargeSnapshotManifest {
      chunk_sha256s,
      // Server contract: totalBytes = sum of chunk blob sizes.
      total_bytes: envelope_total,
      sha256: gzip_sha256,
      exported_at_ms,
      revision: None,
    };
    manifest.validate()?;
    crate::self_hosted_sync::push_large_manifest(
      app,
      &cfg.url,
      &cfg.auth_token,
      &manifest,
      expected_revision,
    )
    .await?;
    eprintln!(
      "[sync-dual] large push committed chunks={} gzip_bytes={}",
      manifest.chunk_sha256s.len(),
      total_bytes
    );
    Ok(total_bytes)
  }

  /// Download + assemble the large half from a manifest into a
  /// temp gzip file (chunk-at-a-time), then stream-parse it.
  pub(super) async fn pull_large_bundle(
    &self,
    app: &AppHandle,
    cfg: &crate::sync_bundle::CloudSyncRequestConfig,
    passphrase: &str,
    manifest: &crate::sync_bundle::LargeSnapshotManifest,
  ) -> Result<crate::sync_bundle::SyncBundlePayload, String> {
    use sha2::Digest;
    use std::io::Write;
    manifest.validate()?;
    let tmp = crate::sync_bundle::LargeTempFile::new("pull")?;
    let mut out = std::io::BufWriter::new(
      std::fs::File::create(&tmp.path)
        .map_err(|e| format!("创建消息同步临时文件失败: {e}"))?,
    );
    let mut hasher = sha2::Sha256::new();
    let mut plain_total: u64 = 0;
    for chunk_sha in &manifest.chunk_sha256s {
      let envelope = crate::self_hosted_sync::download_blob_envelope(
        app,
        &cfg.url,
        &cfg.auth_token,
        chunk_sha,
      )
      .await?;
      let plain = crate::sync_bundle::decrypt_sync_blob_envelope(
        &envelope,
        passphrase,
        crate::self_hosted_sync::EVENT_SCOPE_DEFAULT,
      )?;
      if plain.len() > crate::sync_bundle::LARGE_CHUNK_BYTES {
        return Err("消息同步分片大小无效".to_string());
      }
      plain_total += plain.len() as u64;
      if plain_total > crate::sync_bundle::MAX_LARGE_TOTAL_BYTES {
        return Err("消息同步包超过 1 GB 上限，已停止拉取".to_string());
      }
      hasher.update(&plain);
      out.write_all(&plain)
        .map_err(|e| format!("写入消息同步临时文件失败: {e}"))?;
    }
    out.flush()
      .map_err(|e| format!("写入消息同步临时文件失败: {e}"))?;
    drop(out);
    let actual_sha = format!("{:x}", hasher.finalize());
    if actual_sha != manifest.sha256 {
      return Err("消息同步包哈希校验失败".to_string());
    }
    crate::sync_bundle::read_large_gzip_file(&tmp.path, manifest)
  }

  /// Push one built payload with the dual-bundle policy:
  /// - self-hosted + server feature: core first (must land),
  ///   then large chunked; large failure is reported in the
  ///   outcome, never as a push error, and backs off separately.
  /// - otherwise: legacy full bundle while it fits; oversize
  ///   falls back to core-only with a warning (accounts/login
  ///   state still sync, messages stay local).
  pub(super) async fn push_cloud_payload(
    &self,
    app: &AppHandle,
    cfg: &crate::sync_bundle::CloudSyncRequestConfig,
    passphrase: &str,
    payload: crate::sync_bundle::SyncBundlePayload,
    expected_revision: Option<u64>,
    allow_large: bool,
  ) -> Result<CloudPushOutcome, String> {
    let dual = cfg.provider == CloudSyncProvider::SelfHosted
      && crate::self_hosted_sync::dual_bundle_supported(app, &cfg.url).await;
    if dual {
      let (core, large) = crate::sync_bundle::split_sync_bundle_payload(payload);
      let core_encrypted = crate::sync_bundle::encrypt_sync_bundle(&core, passphrase)?;
      drop(core);
      if core_encrypted.len() > crate::sync_bundle::MAX_SYNC_BODY_BYTES {
        return Err(format!(
          "账号同步包约 {:.1} MB，超过 32 MB 上限，已停止上传以免覆盖云端快照",
          core_encrypted.len() as f64 / (1024.0 * 1024.0)
        ));
      }
      let core_size = core_encrypted.len();
      let (remote_url, resolved_gist_id) = crate::sync_bundle::upload_cloud_sync_bundle(
        app,
        cfg,
        core_encrypted,
        expected_revision,
      )
      .await?;
      // Core landed: dirty is the caller's to clear now. Large
      // runs after and can only degrade to 消息待重试.
      let mut outcome = CloudPushOutcome {
        remote_url,
        resolved_gist_id,
        size_bytes: core_size,
        warning: crate::sync_bundle::sync_snapshot_size_warning(core_size),
        large_error: None,
        core_only: false,
      };
      if !allow_large {
        let err = "云端消息包拉取失败，为防覆盖本次未上传消息包".to_string();
        self.note_large_push_failure(&err);
        outcome.large_error = Some(err);
        return Ok(outcome);
      }
      if self.large_push_backoff_active() {
        outcome.large_error =
          Some("消息同步退避重试中（账号已同步）".to_string());
        return Ok(outcome);
      }
      match self.push_large_bundle(app, cfg, passphrase, large).await {
        Ok(large_bytes) => {
          self.clear_large_push_pending();
          outcome.size_bytes += large_bytes as usize;
        }
        Err(err) => {
          self.note_large_push_failure(&err);
          outcome.large_error = Some(err);
        }
      }
      return Ok(outcome);
    }

    // Legacy single bundle while it fits (old devices keep
    // reading); media already stripped by the builder.
    let estimated = Self::estimate_sync_payload_bytes(&payload);
    if estimated <= crate::sync_bundle::MAX_SYNC_PLAINTEXT_BYTES {
      let encrypted = crate::sync_bundle::encrypt_sync_bundle(&payload, passphrase)?;
      if encrypted.len() <= crate::sync_bundle::MAX_SYNC_BODY_BYTES {
        let size_bytes = encrypted.len();
        let (remote_url, resolved_gist_id) =
          crate::sync_bundle::upload_cloud_sync_bundle(
            app,
            cfg,
            encrypted,
            expected_revision,
          )
          .await?;
        return Ok(CloudPushOutcome {
          remote_url,
          resolved_gist_id,
          size_bytes,
          warning: crate::sync_bundle::sync_snapshot_size_warning(size_bytes),
          large_error: None,
          core_only: false,
        });
      }
    }
    // Oversize without the dual-bundle channel: core-only
    // fallback so account login state still syncs.
    let (core, _large) = crate::sync_bundle::split_sync_bundle_payload(payload);
    let core_encrypted = crate::sync_bundle::encrypt_sync_bundle(&core, passphrase)?;
    drop(core);
    if core_encrypted.len() > crate::sync_bundle::MAX_SYNC_BODY_BYTES {
      return Err(format!(
        "账号同步包约 {:.1} MB，超过 32 MB 上限，已停止上传以免覆盖云端快照",
        core_encrypted.len() as f64 / (1024.0 * 1024.0)
      ));
    }
    let size_bytes = core_encrypted.len();
    let (remote_url, resolved_gist_id) =
      crate::sync_bundle::upload_cloud_sync_bundle(app, cfg, core_encrypted, expected_revision)
        .await?;
    Ok(CloudPushOutcome {
      remote_url,
      resolved_gist_id,
      size_bytes,
      warning: Some(
        "同步包超过 32 MB 上限，本次仅同步账号与登录态，消息历史未上传（请升级自建同步服务以启用分片同步）"
          .to_string(),
      ),
      large_error: None,
      core_only: true,
    })
  }

  /// Download core (or legacy full) plus, when present and not
  /// stale, the large half. Large failures are captured in the
  /// outcome so callers apply core first and never roll back.
  pub(super) async fn download_cloud_payloads(
    &self,
    app: &AppHandle,
    cfg: &crate::sync_bundle::CloudSyncRequestConfig,
    passphrase: &str,
  ) -> Result<CloudPullOutcome, String> {
    let (encrypted, remote_revision) =
      crate::sync_bundle::download_cloud_sync_bundle(app, cfg).await?;
    let core = crate::sync_bundle::decrypt_sync_bundle(&encrypted, passphrase)?;
    drop(encrypted);
    let core_exported_at_ms = core.exported_at_ms;
    let mut outcome = CloudPullOutcome {
      core: Some(core),
      large: None,
      large_error: None,
      remote_revision,
      core_exported_at_ms,
      manifest_exported_at_ms: 0,
    };
    if cfg.provider != CloudSyncProvider::SelfHosted {
      return Ok(outcome);
    }
    let core_kind = outcome
      .core
      .as_ref()
      .and_then(|p| p.bundle_kind.clone());
    match crate::self_hosted_sync::pull_large_manifest(app, &cfg.url, &cfg.auth_token).await {
      Ok(Some(manifest)) => {
        outcome.manifest_exported_at_ms = manifest.exported_at_ms;
        // Pairing rule: a manifest older than the core bundle
        // is not this split's large half (sender's large push
        // failed / core-only fallback). Applying it could
        // regress app config, so skip it and report messages
        // as pending retry on the sender. Same-or-newer
        // manifest pairs with the core (large retry commits
        // carry a newer stamp than the core they follow).
        if manifest.exported_at_ms >= core_exported_at_ms {
          match self.pull_large_bundle(app, cfg, passphrase, &manifest).await {
            Ok(large) => outcome.large = Some(large),
            Err(err) => outcome.large_error = Some(err),
          }
        } else if core_kind.as_deref() == Some(crate::sync_bundle::BUNDLE_KIND_CORE) {
          outcome.large_error =
            Some("云端消息包尚未更新（原设备消息待重试）".to_string());
        }
      }
      Ok(None) => {
        if core_kind.as_deref() == Some(crate::sync_bundle::BUNDLE_KIND_CORE) {
          outcome.large_error =
            Some("云端尚无消息包（原设备消息待重试）".to_string());
        }
      }
      Err(err) => {
        // Only a core bundle depends on the manifest; a legacy
        // full bundle is complete without it.
        if core_kind.as_deref() == Some(crate::sync_bundle::BUNDLE_KIND_CORE) {
          outcome.large_error = Some(err);
        }
      }
    }
    Ok(outcome)
  }

  pub async fn push_cloud_sync(
    &self,
    app: &AppHandle,
    cfg: crate::sync_bundle::CloudSyncRequestConfig,
    passphrase: String,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
    include_full_config: bool,
  ) -> Result<crate::sync_bundle::CloudSyncPushResult, String> {
    crate::sync_bundle::validate_cloud_sync_request_config(&cfg, false)?;
    let _ = crate::sync_bundle::validate_sync_passphrase(&passphrase)?;
    // Explicit user push overrides auto-push failure backoff.
    self.reset_auto_push_backoff();
    // ...and the large-half backoff: a manual push retries
    // messages immediately.
    self.large_push_backoff_until_ms.store(0, Ordering::SeqCst);
    let _guard = self.webdav_sync_lock.lock().await;
    if cfg.provider == CloudSyncProvider::SelfHosted {
      // No-op unless media-blob sync was explicitly opted in
      // (default off, text-only sync).
      self
        .ensure_self_hosted_media_blobs_uploaded(app, &cfg.url, &cfg.auth_token, &passphrase)
        .await;
    }
    let ver = self.store_mutation_version.load(Ordering::SeqCst);
    let (payload, cookie_account_count, incomplete_cookie_accounts, withheld_cookie_accounts) =
      self
      .build_sync_bundle_payload(
        app,
        include_proxy,
        account_keys.as_deref(),
        false,
        include_full_config,
      )
      .await?;
    if Self::manual_sync_aborts_on_incomplete(
      &incomplete_cookie_accounts,
      &withheld_cookie_accounts,
    ) {
      return Err(format!(
        "同步打包未完成：{} 个账号登录态读取失败或缺少关键 Cookie（{}），已中止以免覆盖完整登录态，请打开对应账号确认登录后重试",
        incomplete_cookie_accounts.len(),
        incomplete_cookie_accounts.join(", ")
      ));
    }
    let exported_at = payload.exported_at_ms;
    let account_count = payload.accounts.len();
    let outcome = self
      .push_cloud_payload(app, &cfg, &passphrase, payload, None, true)
      .await?;
    // Core (or legacy full) landed: clear dirty even when the
    // large half still owes a retry.
    self
      .last_pushed_mutation_version
      .store(ver, Ordering::SeqCst);
    let status = if let Some(err) = &outcome.large_error {
      format!("账号已同步，消息待重试：{err}")
    } else if outcome.core_only {
      "账号已同步，消息未上传（同步包超限）".to_string()
    } else {
      "已手动加密上传至云端".to_string()
    };
    let _ = self
      .persist_cloud_sync_config(
        app,
        &cfg,
        outcome.resolved_gist_id.as_deref(),
        Some(&passphrase),
        Some(exported_at),
        Some(&status),
      )
      .await;
    let warning = match (&outcome.large_error, &outcome.warning) {
      (Some(err), _) => Some(format!("账号已同步，消息待重试：{err}")),
      (None, w) => w.clone(),
    };
    Ok(crate::sync_bundle::CloudSyncPushResult {
      remote_url: outcome.remote_url,
      resolved_gist_id: outcome.resolved_gist_id,
      account_count,
      cookie_account_count,
      size_bytes: outcome.size_bytes,
      warning,
    })
  }

  pub async fn pull_cloud_sync(
    self: &Arc<Self>,
    app: &AppHandle,
    cfg: crate::sync_bundle::CloudSyncRequestConfig,
    passphrase: String,
    include_proxy: bool,
    include_full_config: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    crate::sync_bundle::validate_cloud_sync_request_config(&cfg, true)?;
    let _ = crate::sync_bundle::validate_sync_passphrase(&passphrase)?;
    let _guard = self.webdav_sync_lock.lock().await;
    let outcome = self.download_cloud_payloads(app, &cfg, &passphrase).await?;
    // Watermark only advances past the large half when it
    // actually applied, so auto-pull retries a failed large.
    let mut exported_at = if outcome.large_error.is_some() {
      outcome.core_exported_at_ms
    } else {
      outcome
        .core_exported_at_ms
        .max(outcome.manifest_exported_at_ms)
    };
    // Core first; large after. A large failure never rolls
    // back the account apply — it degrades to 消息待重试.
    // Both applies coalesce into one snapshot emit.
    let _emit_guard = self.coalesce_snapshot_emits(app);
    let core = outcome.core.expect("core payload present");
    let mut response = self
      .apply_sync_bundle(app, core, include_proxy, include_full_config, false)
      .await?;
    let mut status = "已从云端拉取并合并".to_string();
    if let Some(large) = outcome.large {
      match self
        .apply_sync_bundle(app, large, include_proxy, include_full_config, false)
        .await
      {
        Ok(large_response) => {
          response.summary.merged_groups += large_response.summary.merged_groups;
          response.summary.merged_external_agents +=
            large_response.summary.merged_external_agents;
          response.summary.restored_app_config |=
            large_response.summary.restored_app_config;
          response.snapshot = large_response.snapshot;
        }
        Err(err) => {
          status = format!("账号已同步，消息待重试：{err}");
          exported_at = outcome.core_exported_at_ms;
        }
      }
    } else if let Some(err) = &outcome.large_error {
      status = format!("账号已同步，消息待重试：{err}");
    }
    drop(_emit_guard);
    let _ = self
      .persist_cloud_sync_config(
        app,
        &cfg,
        None,
        Some(&passphrase),
        Some(exported_at),
        Some(&status),
      )
      .await;
    Ok(response)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn update_cloud_sync_config(
    self: &Arc<Self>,
    app: &AppHandle,
    mut cfg: crate::sync_bundle::CloudSyncRequestConfig,
    sync_passphrase: &str,
    auto_sync_enabled: bool,
    auto_pull_on_startup: bool,
    auto_push_on_auth: bool,
    auto_pull_on_resume: bool,
    auto_push_interval_mins: u16,
    auto_include_proxy: bool,
    auto_include_full_config: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    // Config/passphrase change may fix a deterministic failure
    // (auth, wrong passphrase): clear failure backoff.
    self.reset_auto_push_backoff();
    let official_acct = {
      let locked = self.inner.lock().await;
      let acct = &locked.store.cloud_account;
      let is_official = crate::self_hosted_sync::official_server_url()
        .is_some_and(|u| crate::self_hosted_sync::same_server_origin(&u, &acct.server_url));
      (acct.is_logged_in() && is_official).then(|| acct.clone())
    };
    if let Some(ref acct) = official_acct {
      if cfg.provider == CloudSyncProvider::SelfHosted
        && (cfg.auth_token.trim().is_empty()
          || cfg.url.trim().is_empty()
          || crate::self_hosted_sync::same_server_origin(&cfg.url, &acct.server_url))
      {
        cfg.url = acct.server_url.clone();
        cfg.username = acct.username.clone();
        cfg.auth_token = acct.access_token.clone();
      }
    }
    if auto_sync_enabled {
      crate::sync_bundle::validate_cloud_sync_request_config(&cfg, false)?;
      let _ = crate::sync_bundle::validate_sync_passphrase(sync_passphrase)?;
    }
    let clean_file = crate::sync_bundle::normalize_cloud_filename(cfg.filename.as_deref());
    let clean_slot = crate::sync_bundle::normalize_cloud_slot_id(&cfg.slot_id)
      .unwrap_or_else(|_| "default".to_string());
    let interval = auto_push_interval_mins.clamp(1, 1440);
    let (snap, next_cfg) = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.webdav.clone();
      let mut next = previous.clone();
      next.provider = cfg.provider;
      next.url = cfg.url.trim().to_string();
      next.username = cfg.username.trim().to_string();
      next.password = cfg.password;
      next.filename = clean_file;
      next.auth_header_name = cfg.auth_header_name.trim().to_string();
      next.auth_token = cfg.auth_token.trim().to_string();
      next.gist_id = cfg.gist_id.trim().to_string();
      next.slot_id = clean_slot;
      if let Some(ref acct) = official_acct {
        if next.provider == CloudSyncProvider::SelfHosted
          && crate::self_hosted_sync::same_server_origin(&next.url, &acct.server_url)
          && !acct.device_id.trim().is_empty()
        {
          next.sync_device_id = acct.device_id.clone();
        }
      }
      next.sync_passphrase = sync_passphrase.to_string();
      next.auto_sync_enabled = auto_sync_enabled;
      next.auto_pull_on_startup = auto_pull_on_startup;
      next.auto_push_on_auth = auto_push_on_auth;
      next.auto_pull_on_resume = auto_pull_on_resume;
      next.auto_push_interval_mins = interval;
      next.auto_include_proxy = auto_include_proxy;
      if let Some(full) = auto_include_full_config {
        next.auto_include_full_config = full;
      }
      next.sync_realtime_enabled = cfg.sync_realtime_enabled;
      if (previous.provider == CloudSyncProvider::SelfHosted
        && next.provider != CloudSyncProvider::SelfHosted)
        || (next.provider == CloudSyncProvider::SelfHosted
          && (previous.url.trim() != next.url || previous.username.trim() != next.username))
      {
        next.sync_events_cursor = 0;
        locked.remote_hosts.clear();
      }
      next.last_sync_status = if auto_sync_enabled {
        format!("已开启自动同步（每 {interval} 分钟 / 登录变更即时触发）")
      } else {
        "自动同步已关闭".to_string()
      };
      locked.store.settings.webdav = next.clone();
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings.webdav = previous;
        return Err(err);
      }
      (Self::snapshot_from_locked(&locked), next)
    };
    self
      .self_hosted_rt
      .sync_with_config(Arc::clone(self), app.clone(), next_cfg);
    let _ = snap;
    let updated_snap = self.get_snapshot().await;
    self.emit_snapshot(app, &updated_snap);
    Ok(updated_snap)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn export_cloud_sync_config_qr(
    &self,
    cfg: crate::sync_bundle::CloudSyncRequestConfig,
    sync_passphrase: String,
    auto_sync_enabled: bool,
    auto_pull_on_startup: bool,
    auto_push_on_auth: bool,
    auto_pull_on_resume: bool,
    auto_push_interval_mins: u16,
    auto_include_proxy: bool,
  ) -> Result<crate::sync_bundle::CloudSyncConfigQrResult, String> {
    let payload = crate::sync_bundle::CloudSyncSharePayload {
      v: 1,
      provider: cfg.provider,
      url: cfg.url.trim().to_string(),
      username: cfg.username.trim().to_string(),
      password: cfg.password,
      filename: crate::sync_bundle::normalize_cloud_filename(cfg.filename.as_deref()),
      auth_header_name: cfg.auth_header_name.trim().to_string(),
      auth_token: cfg.auth_token.trim().to_string(),
      gist_id: cfg.gist_id.trim().to_string(),
      slot_id: crate::sync_bundle::normalize_cloud_slot_id(&cfg.slot_id)?,
      sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins: auto_push_interval_mins.clamp(1, 1440),
      auto_include_proxy,
      sync_realtime_enabled: cfg.sync_realtime_enabled,
    };
    crate::sync_bundle::encode_cloud_sync_config_uri(&payload)
  }

  pub async fn import_cloud_sync_config_uri(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_uri: String,
    pull_now: bool,
  ) -> Result<ManagerSnapshot, String> {
    let payload = crate::sync_bundle::decode_cloud_sync_config_uri(&raw_uri)?;
    let req_cfg = crate::sync_bundle::CloudSyncRequestConfig {
      provider: payload.provider,
      url: payload.url,
      username: payload.username,
      password: payload.password,
      filename: Some(payload.filename),
      auth_header_name: payload.auth_header_name,
      auth_token: payload.auth_token,
      gist_id: payload.gist_id,
      slot_id: payload.slot_id,
      sync_realtime_enabled: payload.sync_realtime_enabled,
    };
    let snap = self
      .update_cloud_sync_config(
        app,
        req_cfg.clone(),
        &payload.sync_passphrase,
        payload.auto_sync_enabled,
        payload.auto_pull_on_startup,
        payload.auto_push_on_auth,
        payload.auto_pull_on_resume,
        payload.auto_push_interval_mins,
        payload.auto_include_proxy,
        None,
      )
      .await?;

    if pull_now
      && crate::sync_bundle::validate_cloud_sync_request_config(&req_cfg, true).is_ok()
    {
      let auto_full = {
        let locked = self.inner.lock().await;
        locked.store.settings.webdav.auto_include_full_config
      };
      match self
        .pull_cloud_sync(
          app,
          req_cfg,
          payload.sync_passphrase,
          payload.auto_include_proxy,
          auto_full,
        )
        .await
      {
        Ok(res) => return Ok(res.snapshot),
        Err(err) if err.contains("404") || err.contains("尚无") => return Ok(snap),
        Err(err) => return Err(err),
      }
    }
    Ok(snap)
  }

  pub async fn test_webdav_sync(
    &self,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
  ) -> Result<crate::sync_bundle::WebDavTestResult, String> {
    let res = crate::sync_bundle::test_webdav_connection(
      app,
      &url,
      &username,
      &password,
      filename.as_deref(),
    )
    .await?;
    let cfg = crate::sync_bundle::CloudSyncRequestConfig {
      provider: CloudSyncProvider::Webdav,
      url,
      username,
      password,
      filename,
      auth_header_name: String::new(),
      auth_token: String::new(),
      gist_id: String::new(),
      slot_id: "default".to_string(),
      sync_realtime_enabled: false,
    };
    let _ = self
      .persist_cloud_sync_config(app, &cfg, None, None, None, Some("WebDAV 连接测试通过"))
      .await;
    Ok(res)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn push_webdav_sync(
    &self,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
    passphrase: String,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
    include_full_config: bool,
  ) -> Result<crate::sync_bundle::WebDavPushResult, String> {
    let cfg = crate::sync_bundle::CloudSyncRequestConfig {
      provider: CloudSyncProvider::Webdav,
      url,
      username,
      password,
      filename,
      auth_header_name: String::new(),
      auth_token: String::new(),
      gist_id: String::new(),
      slot_id: "default".to_string(),
      sync_realtime_enabled: false,
    };
    let res = self
      .push_cloud_sync(app, cfg, passphrase, include_proxy, account_keys, include_full_config)
      .await?;
    Ok(crate::sync_bundle::WebDavPushResult {
      remote_url: res.remote_url,
      account_count: res.account_count,
      cookie_account_count: res.cookie_account_count,
      size_bytes: res.size_bytes,
    })
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn pull_webdav_sync(
    self: &Arc<Self>,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
    passphrase: String,
    include_proxy: bool,
    include_full_config: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    let cfg = crate::sync_bundle::CloudSyncRequestConfig {
      provider: CloudSyncProvider::Webdav,
      url,
      username,
      password,
      filename,
      auth_header_name: String::new(),
      auth_token: String::new(),
      gist_id: String::new(),
      slot_id: "default".to_string(),
      sync_realtime_enabled: false,
    };
    self
      .pull_cloud_sync(app, cfg, passphrase, include_proxy, include_full_config)
      .await
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn update_webdav_auto_sync(
    self: &Arc<Self>,
    app: &AppHandle,
    url: &str,
    username: &str,
    password: &str,
    filename: Option<&str>,
    sync_passphrase: &str,
    auto_sync_enabled: bool,
    auto_pull_on_startup: bool,
    auto_push_interval_mins: u16,
    auto_include_proxy: bool,
    auto_include_full_config: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    let (push_on_auth, pull_on_resume) = {
      let locked = self.inner.lock().await;
      (
        locked.store.settings.webdav.auto_push_on_auth,
        locked.store.settings.webdav.auto_pull_on_resume,
      )
    };
    let cfg = crate::sync_bundle::CloudSyncRequestConfig {
      provider: CloudSyncProvider::Webdav,
      url: url.to_string(),
      username: username.to_string(),
      password: password.to_string(),
      filename: filename.map(ToString::to_string),
      auth_header_name: String::new(),
      auth_token: String::new(),
      gist_id: String::new(),
      slot_id: "default".to_string(),
      sync_realtime_enabled: false,
    };
    self
      .update_cloud_sync_config(
        app,
        cfg,
        sync_passphrase,
        auto_sync_enabled,
        auto_pull_on_startup,
        push_on_auth,
        pull_on_resume,
        auto_push_interval_mins,
        auto_include_proxy,
        auto_include_full_config,
      )
      .await
  }

  pub(super) async fn update_webdav_sync_meta(
    &self,
    app: &AppHandle,
    sync_at_ms: Option<u64>,
    remote_exported_at_ms: Option<u64>,
    status: String,
    resolved_gist_id: Option<&str>,
  ) {
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      // Repeated identical failure status: no state change, so do
      // not persist or emit a full manager snapshot again. On
      // mobile every emit is an immediate full UI re-render;
      // a failing sync loop must not look like the app restarting.
      let unchanged_failure = sync_at_ms.is_none()
        && resolved_gist_id.map(str::trim).filter(|s| !s.is_empty()).is_none()
        && locked.store.settings.webdav.last_sync_status == status
        && remote_exported_at_ms
          .is_none_or(|rts| rts <= locked.store.settings.webdav.last_remote_exported_at_ms);
      if unchanged_failure {
        return;
      }
      let w = &mut locked.store.settings.webdav;
      if let Some(ts) = sync_at_ms {
        w.last_sync_at_ms = ts;
      }
      if let Some(rts) = remote_exported_at_ms {
        if rts > w.last_remote_exported_at_ms {
          w.last_remote_exported_at_ms = rts;
        }
      }
      if let Some(gid) = resolved_gist_id.map(str::trim).filter(|s| !s.is_empty()) {
        w.gist_id = gid.to_string();
      }
      w.last_sync_status = status;
      if locked.persist_metadata().is_ok() {
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };
    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  pub(crate) fn schedule_auth_cloud_push(self: &Arc<Self>, app: &AppHandle) {
    self.schedule_auth_cloud_push_delayed(app, 3);
  }

  pub(crate) fn schedule_auth_cloud_push_delayed(
    self: &Arc<Self>,
    app: &AppHandle,
    delay_secs: u64,
  ) {
    let seq = self.auth_sync_push_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(tokio::time::Duration::from_secs(delay_secs)).await;
      if mgr.auth_sync_push_seq.load(Ordering::SeqCst) != seq {
        return;
      }
      let enabled = {
        let locked = mgr.inner.lock().await;
        locked.conflicts.is_empty()
          && locked.store.settings.webdav.auto_sync_enabled
          && locked.store.settings.webdav.auto_push_on_auth
      };
      if enabled {
        mgr.run_cloud_auto_push(&app_handle, true).await;
      }
    });
  }

  pub(crate) fn trigger_cloud_pull_on_resume(
    self: &Arc<Self>,
    app: &AppHandle,
    cooldown_ms: u64,
  ) {
    let now = now_ms();
    let prev = self.last_resume_pull_ms.load(Ordering::SeqCst);
    if now > prev && now - prev < cooldown_ms {
      return;
    }
    if self
      .last_resume_pull_ms
      .compare_exchange(prev, now, Ordering::SeqCst, Ordering::SeqCst)
      .is_err()
    {
      return;
    }
    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
      let enabled = {
        let locked = mgr.inner.lock().await;
        locked.conflicts.is_empty()
          && locked.store.settings.webdav.auto_sync_enabled
          && locked.store.settings.webdav.auto_pull_on_resume
      };
      if enabled {
        mgr.run_cloud_auto_pull(&app_handle, false).await;
      }
    });
  }

  pub(crate) async fn run_cloud_auto_pull(self: &Arc<Self>, app: &AppHandle, is_startup: bool) {
    let cfg = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return;
      }
      locked.store.settings.webdav.clone()
    };
    if !cfg.auto_sync_enabled || cfg.sync_passphrase.trim().len() < 4 {
      return;
    }
    if is_startup && !cfg.auto_pull_on_startup {
      return;
    }
    if !is_startup
      && !cfg.auto_pull_on_resume
      && !(cfg.provider == CloudSyncProvider::SelfHosted && cfg.sync_realtime_enabled)
    {
      return;
    }
    let req_cfg = crate::sync_bundle::CloudSyncRequestConfig::from_webdav_config(&cfg);
    if crate::sync_bundle::validate_cloud_sync_request_config(&req_cfg, true).is_err() {
      return;
    }
    let prefix = if is_startup { "启动" } else { "恢复" };
    let _guard = self.webdav_sync_lock.lock().await;
    let outcome = match self
      .download_cloud_payloads(app, &req_cfg, &cfg.sync_passphrase)
      .await
    {
      Ok(outcome) => outcome,
      Err(err) => {
        if err.contains("404") || err.contains("尚无") || err.contains("不存在") {
          self
            .update_webdav_sync_meta(
              app,
              None,
              None,
              "云端尚无备份，变更后将自动创建".to_string(),
              None,
            )
            .await;
        } else if err.contains("口令错误") || err.contains("解密") {
          self
            .update_webdav_sync_meta(app, None, None, format!("自动解密失败：{err}"), None)
            .await;
        } else {
          self
            .update_webdav_sync_meta(
              app,
              None,
              None,
              format!("{prefix}自动拉取跳过：{err}"),
              None,
            )
            .await;
        }
        return;
      }
    };
    let core_ts = outcome.core_exported_at_ms;
    let manifest_ts = outcome.manifest_exported_at_ms;
    let core_new = core_ts > cfg.last_remote_exported_at_ms;
    let large_new = manifest_ts > cfg.last_remote_exported_at_ms;
    if !core_new && !large_new {
      self
        .update_webdav_sync_meta(
          app,
          Some(now_ms()),
          None,
          format!("{prefix}检查：本地已是最新"),
          None,
        )
        .await;
      return;
    }
    // Core first, large after; large failure never rolls back.
    // Both applies coalesce into one snapshot emit.
    let _emit_guard = self.coalesce_snapshot_emits(app);
    let mut summary_line: Option<String> = None;
    let mut applied_ts = cfg.last_remote_exported_at_ms;
    if core_new {
      let core = outcome.core.expect("core payload present");
      match self
        .apply_sync_bundle(app, core, cfg.auto_include_proxy, cfg.auto_include_full_config, true)
        .await
      {
        Ok(res) => {
          applied_ts = applied_ts.max(core_ts);
          summary_line = Some(format!(
            "新增 {} / 更新 {} 账号 / 同步 {} 登录态",
            res.summary.added_accounts,
            res.summary.updated_accounts,
            res.summary.imported_cookie_accounts
          ));
        }
        Err(err) => {
          self
            .update_webdav_sync_meta(
              app,
              None,
              None,
              format!("{prefix}自动合并失败：{err}"),
              None,
            )
            .await;
          return;
        }
      }
    }
    let mut large_error = outcome.large_error.clone();
    if large_new {
      if let Some(large) = outcome.large {
        match self
          .apply_sync_bundle(app, large, cfg.auto_include_proxy, cfg.auto_include_full_config, true)
          .await
        {
          Ok(_) => {
            applied_ts = applied_ts.max(manifest_ts);
          }
          Err(err) => {
            large_error = Some(err);
          }
        }
      }
    }
    drop(_emit_guard);
    // Only advance the remote watermark past halves that
    // actually applied, so a failed large retries next pull.
    let status = if let Some(err) = large_error {
      format!("账号已同步，消息待重试：{err}")
    } else if let Some(line) = summary_line {
      format!("{prefix}已自动合并（{line}）")
    } else {
      format!("{prefix}已自动合并消息")
    };
    self
      .update_webdav_sync_meta(app, Some(now_ms()), Some(applied_ts), status, None)
      .await;
  }

  pub(super) async fn run_cloud_auto_push(self: &Arc<Self>, app: &AppHandle, bypass_interval: bool) {
    let mut cur_ver = self.store_mutation_version.load(Ordering::SeqCst);
    let pushed_ver = self.last_pushed_mutation_version.load(Ordering::SeqCst);
    // A due large-half retry runs even with a clean dirty
    // marker: core already landed, messages still owe upload.
    let large_due = self.large_push_pending.load(Ordering::SeqCst)
      && !self.large_push_backoff_active();
    if !bypass_interval && (cur_ver == 0 || cur_ver == pushed_ver) && !large_due {
      return;
    }
    let cfg = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return;
      }
      locked.store.settings.webdav.clone()
    };
    if !cfg.auto_sync_enabled || cfg.sync_passphrase.trim().len() < 4 {
      return;
    }
    let req_cfg = crate::sync_bundle::CloudSyncRequestConfig::from_webdav_config(&cfg);
    if crate::sync_bundle::validate_cloud_sync_request_config(&req_cfg, false).is_err() {
      return;
    }
    if !bypass_interval && !large_due {
      let interval_ms = u64::from(cfg.auto_push_interval_mins.max(1)) * 60_000;
      let now = now_ms();
      if cfg.last_sync_at_ms > 0 && now.saturating_sub(cfg.last_sync_at_ms) < interval_ms {
        return;
      }
    }
    // Failure backoff gate (volume/deterministic precheck): the
    // 3s dirty loop and auth-change triggers land here first.
    // While backing off, do not download/decrypt the remote,
    // rebuild the payload, or re-serialize/re-encrypt a large
    // snapshot that just failed the same way. A due large retry
    // is exempt: its backoff is tracked separately.
    if !large_due
      && Self::auto_push_backoff_blocks(
        now_ms(),
        self.auto_push_backoff_until_ms.load(Ordering::SeqCst),
        self
          .auto_push_backoff_changed_allow_ms
          .load(Ordering::SeqCst),
        self.auto_push_backoff_ver.load(Ordering::SeqCst),
        cur_ver,
      )
    {
      return;
    }

    let entry_pushed_ver = self.last_pushed_mutation_version.load(Ordering::SeqCst);
    let _guard = self.webdav_sync_lock.lock().await;
    // Lock-queue recheck: dirty/periodic/auth triggers queue on
    // this lock; by the time a queued run wakes, an earlier run
    // may already have pushed this version or failed into
    // backoff. Discard the stale push instead of repeating the
    // full download/build/encrypt cycle. (Only when the pushed
    // version advanced while waiting: an immediate auth push
    // with no queueing keeps its bypass semantics.)
    {
      let now_ver = self.store_mutation_version.load(Ordering::SeqCst);
      let pushed_ver = self.last_pushed_mutation_version.load(Ordering::SeqCst);
      if now_ver == cur_ver
        && pushed_ver > entry_pushed_ver
        && pushed_ver >= cur_ver
        && cur_ver != 0
        && !self.large_push_pending.load(Ordering::SeqCst)
      {
        return;
      }
      cur_ver = now_ver;
      if !large_due
        && Self::auto_push_backoff_blocks(
          now_ms(),
          self.auto_push_backoff_until_ms.load(Ordering::SeqCst),
          self
            .auto_push_backoff_changed_allow_ms
            .load(Ordering::SeqCst),
          self.auto_push_backoff_ver.load(Ordering::SeqCst),
          cur_ver,
        )
      {
        return;
      }
    }
    let mut remote_ts_seen = cfg.last_remote_exported_at_ms;
    // Optimistic lock for the core PUT below: revision from the
    // pre-merge GET, so a snapshot another device writes between
    // our GET and PUT yields 409 instead of being overwritten.
    // On 409 the dirty marker is retained and the next auto-push
    // pre-merges the newer remote before retrying.
    let mut expected_revision: Option<u64> = None;
    // Pre-merge guard: before overwriting the remote bundle, pull and merge
    // any newer remote state. Core download/decrypt/merge failure
    // aborts this upload — pushing anyway would destroy remote-only
    // changes. A large-half failure only blocks the large upload
    // (manifest must not be overwritten); core still lands.
    let mut allow_large = true;
    let premerge = match crate::sync_bundle::validate_cloud_sync_request_config(
      &req_cfg,
      true,
    ) {
      Ok(()) => Some(
        self
          .download_cloud_payloads(app, &req_cfg, &cfg.sync_passphrase)
          .await,
      ),
      Err(err) if Self::is_remote_sync_absent_error(&err) => None,
      Err(err) => {
        self.note_auto_push_failure(cur_ver, &format!("配置不可用：{err}"));
        let msg = format!("自动同步已暂停（云端配置不可用，防覆盖）：{err}");
        {
          // Persistent config problem: keep a banner, but human
          // copy only; the full reason stays in the sync status.
          let mut locked = self.inner.lock().await;
          locked.notice =
            Some("自动同步已暂停，请在同步设置中检查云端配置".to_string());
        }
        self
          .update_webdav_sync_meta(app, None, Some(remote_ts_seen), msg, None)
          .await;
        return;
      }
    };
    if let Some(download_result) = premerge {
      match download_result {
        Ok(outcome) => {
          expected_revision = outcome.remote_revision;
          let core_ts = outcome.core_exported_at_ms;
          let manifest_ts = outcome.manifest_exported_at_ms;
          if outcome.large_error.is_some()
            && manifest_ts > remote_ts_seen
            && manifest_ts >= core_ts
          {
            // Remote messages we could not read: do not
            // overwrite their manifest with our large half.
            allow_large = false;
          }
          // Pre-merge core+large applies coalesce into one emit.
          let _emit_guard = self.coalesce_snapshot_emits(app);
          if core_ts > remote_ts_seen {
            remote_ts_seen = core_ts;
            let core = outcome.core.expect("core payload present");
            match self
              .apply_sync_bundle(
                app,
                core,
                cfg.auto_include_proxy,
                cfg.auto_include_full_config,
                true,
              )
              .await
            {
              Ok(_) => {}
              Err(err) => {
                // Transient until proven otherwise: sync status +
                // log only, no sticky banner; backoff retries.
                self.note_auto_push_failure(cur_ver, &err);
                eprintln!("[sync] auto-push pre-merge apply paused: {err}");
                let msg =
                  format!("自动同步已暂停（合并云端备份失败，防覆盖）：{err}");
                self
                  .update_webdav_sync_meta(
                    app,
                    None,
                    Some(remote_ts_seen),
                    msg,
                    None,
                  )
                  .await;
                return;
              }
            }
          }
          if manifest_ts > cfg.last_remote_exported_at_ms {
            if let Some(large) = outcome.large {
              match self
                .apply_sync_bundle(
                  app,
                  large,
                  cfg.auto_include_proxy,
                  cfg.auto_include_full_config,
                  true,
                )
                .await
              {
                Ok(_) => {
                  remote_ts_seen = remote_ts_seen.max(manifest_ts);
                }
                Err(_) => {
                  allow_large = false;
                }
              }
            }
          }
        }
        Err(err) if Self::is_remote_sync_absent_error(&err) => {
          // Explicitly no remote backup yet: first upload may
          // proceed, still guarded (absent snapshot = revision 0)
          // against another device creating it in the meantime.
          if cfg.provider == CloudSyncProvider::SelfHosted {
            expected_revision = Some(0);
          }
        }
        Err(err) if err.contains("口令错误") || err.contains("解密") => {
          self.note_auto_push_failure(cur_ver, &format!("解密失败：{err}"));
          let msg =
            format!("云端备份解密失败，已暂停自动上传防覆盖：{err}");
          let snap = {
            // Persistent passphrase/decrypt problem: keep a
            // banner, but human copy only; full reason in status.
            let mut locked = self.inner.lock().await;
            locked.notice =
              Some("自动同步已暂停，请在同步设置中检查同步口令".to_string());
            locked.store.settings.webdav.last_sync_status = msg;
            let _ = locked.persist_metadata();
            Self::snapshot_from_locked(&locked)
          };
          self.emit_snapshot(app, &snap);
          return;
        }
        Err(err) => {
          // Transient network failure: sync status + log only,
          // no sticky banner; backoff retries.
          self.note_auto_push_failure(cur_ver, &err);
          eprintln!("[sync] auto-push pre-merge pull paused: {err}");
          let msg = format!("自动同步已暂停（拉取云端备份失败，防覆盖）：{err}");
          self
            .update_webdav_sync_meta(app, None, Some(remote_ts_seen), msg, None)
            .await;
          return;
        }
      }
    }

    if cfg.provider == CloudSyncProvider::SelfHosted {
      // No-op unless media-blob sync was explicitly opted in.
      self
        .ensure_self_hosted_media_blobs_uploaded(
          app,
          &cfg.url,
          &cfg.auth_token,
          &cfg.sync_passphrase,
        )
        .await;
    }
    let target_ver = self.store_mutation_version.load(Ordering::SeqCst);
    let (payload, _, incomplete_cookie_accounts, _) = match self
      .build_sync_bundle_payload(
        app,
        cfg.auto_include_proxy,
        None,
        false,
        cfg.auto_include_full_config,
      )
      .await
    {
      Ok(v) => v,
      Err(err) => {
        self.note_auto_push_failure(target_ver, &format!("打包失败：{err}"));
        self
          .update_webdav_sync_meta(
            app,
            None,
            Some(remote_ts_seen),
            format!("自动同步打包失败：{err}"),
            None,
          )
          .await;
        return;
      }
    };
    let new_exported_at = payload.exported_at_ms;
    // Volume precheck: beyond the 1 GiB large cap nothing can
    // carry this payload; fail deterministically (backoff)
    // instead of allocating the full envelope first.
    let estimated_plaintext = Self::estimate_sync_payload_bytes(&payload);
    if estimated_plaintext as u64 > crate::sync_bundle::MAX_LARGE_TOTAL_BYTES {
      let err = format!(
        "同步快照体积过大（估算明文约 {:.1} MB，超过 1 GB 上限），已停止自动上传。请清理群聊历史消息后重试",
        estimated_plaintext as f64 / (1024.0 * 1024.0)
      );
      self.note_auto_push_failure(target_ver, &err);
      self
        .update_webdav_sync_meta(app, None, Some(remote_ts_seen), err, None)
        .await;
      return;
    }
    match self
      .push_cloud_payload(
        app,
        &req_cfg,
        &cfg.sync_passphrase,
        payload,
        expected_revision,
        allow_large,
      )
      .await
    {
      Ok(outcome) => {
        self.reset_auto_push_backoff();
        // Core landed: clear dirty even when the large half
        // still owes a retry (tracked separately). Incomplete
        // cookie reads keep dirty so login state retries.
        if Self::sync_push_consumes_dirty(incomplete_cookie_accounts.len()) {
          self
            .last_pushed_mutation_version
            .store(target_ver, Ordering::SeqCst);
          self
            .incomplete_retry_attempt
            .store(0, Ordering::SeqCst);
        } else {
          let attempt = self
            .incomplete_retry_attempt
            .fetch_add(1, Ordering::SeqCst);
          if let Some(delay) = Self::incomplete_retry_delay_secs(attempt) {
            self.schedule_auth_cloud_push_delayed(app, delay);
          }
        }
        let status_label = if let Some(err) = &outcome.large_error {
          format!("账号已同步，消息待重试：{err}")
        } else if !incomplete_cookie_accounts.is_empty() {
          format!(
            "自动同步部分完成：{} 个账号登录态读取失败或缺少关键 Cookie（{}），将重试",
            incomplete_cookie_accounts.len(),
            incomplete_cookie_accounts.join(", ")
          )
        } else if outcome.core_only {
          "账号已同步，消息未上传（同步包超限）".to_string()
        } else if bypass_interval {
          "登录态变更已自动同步至云端".to_string()
        } else {
          "自动静默同步完成".to_string()
        };
        let status_label = match &outcome.warning {
          Some(w) if outcome.large_error.is_none() && !outcome.core_only => {
            format!("{status_label}；{w}")
          }
          _ => status_label,
        };
        self
          .update_webdav_sync_meta(
            app,
            Some(now_ms()),
            Some(new_exported_at.max(remote_ts_seen)),
            status_label,
            outcome.resolved_gist_id.as_deref(),
          )
          .await;
      }
      Err(err) => {
        self.note_auto_push_failure(target_ver, &err);
        self
          .update_webdav_sync_meta(
            app,
            None,
            Some(remote_ts_seen),
            format!("自动上传失败：{err}"),
            None,
          )
          .await;
      }
    }
  }

  pub(super) fn group_metadata_event_payload(
    g: &GroupChatRecord,
  ) -> crate::self_hosted_sync::SyncEventPayload {
    let mut slim = g.clone();
    slim.messages.clear();
    crate::sync_bundle::strip_data_urls_in_text(&mut slim.shared_context);
    crate::self_hosted_sync::SyncEventPayload::GroupUpsert { group: slim }
  }

  pub(super) fn sanitize_sync_message_for_event(msg: &GroupChatMessage) -> GroupChatMessage {
    let mut out = msg.clone();
    // Text-only sync events too: media bytes, embedded data
    // URLs and attachment binaries stay local.
    crate::sync_bundle::strip_message_media_for_sync(&mut out);
    out
  }

  /// Same-attachment test across a stripped placeholder and
  /// the local original: blob sha, content sha, local path, or
  /// name+kind+size when both sides carry them.
  pub(super) fn media_attachments_match(
    a: &crate::storage::GroupMediaAttachment,
    b: &crate::storage::GroupMediaAttachment,
  ) -> bool {
    if a.kind != b.kind {
      return false;
    }
    if a.sync_blob_sha256.is_some() && a.sync_blob_sha256 == b.sync_blob_sha256 {
      return true;
    }
    if a.content_sha256.is_some() && a.content_sha256 == b.content_sha256 {
      return true;
    }
    if a.local_path.is_some() && a.local_path == b.local_path {
      return true;
    }
    if !a.url.is_empty() && a.url == b.url && a.name == b.name {
      return true;
    }
    a.name.is_some()
      && a.name == b.name
      && a.size_bytes.is_some()
      && a.size_bytes == b.size_bytes
  }

  /// Fill empty fields of `target` from `source` (placeholder
  /// metadata both ways; a real url/local file always wins
  /// over a stripped placeholder).
  pub(super) fn fill_media_placeholder(
    target: &mut crate::storage::GroupMediaAttachment,
    source: &crate::storage::GroupMediaAttachment,
  ) {
    if target.url.is_empty() && !source.url.is_empty() {
      target.url = source.url.clone();
    }
    if target.local_path.is_none() {
      target.local_path = source.local_path.clone();
    }
    if target.name.is_none() {
      target.name = source.name.clone();
    }
    if target.mime_type.is_none() {
      target.mime_type = source.mime_type.clone();
    }
    if target.size_bytes.is_none() {
      target.size_bytes = source.size_bytes;
    }
    if target.sync_blob_sha256.is_none() {
      target.sync_blob_sha256 = source.sync_blob_sha256.clone();
    }
    if target.content_sha256.is_none() {
      target.content_sha256 = source.content_sha256.clone();
    }
    if target.text_preview.is_none() {
      target.text_preview = source.text_preview.clone();
    }
  }

  pub(super) fn merge_message_media_sync_blobs(
    existing: &mut GroupChatMessage,
    incoming: &GroupChatMessage,
  ) -> bool {
    if incoming.media.is_empty() {
      return false;
    }
    if existing.media.is_empty() {
      existing.media = incoming.media.clone();
      return true;
    }
    let mut changed = false;
    for inc in &incoming.media {
      if let Some(target) = existing
        .media
        .iter_mut()
        .find(|em| Self::media_attachments_match(em, inc))
      {
        let before = target.clone();
        Self::fill_media_placeholder(target, inc);
        if *target != before {
          changed = true;
        }
      }
    }
    changed
  }

  pub(super) async fn ensure_self_hosted_media_blobs_uploaded(
    &self,
    app: &AppHandle,
    url: &str,
    token: &str,
    passphrase: &str,
  ) {
    if url.trim().is_empty()
      || token.trim().is_empty()
      || passphrase.trim().chars().count() < 4
    {
      return;
    }
    // Text-only sync: media-blob upload is off unless the user
    // explicitly opted in (no UI yet, default false). Images /
    // files stay on this device; only placeholder metadata
    // syncs in the snapshot.
    {
      let locked = self.inner.lock().await;
      if !locked.store.settings.webdav.sync_media_blobs_enabled {
        return;
      }
    }
    let (app_data_dir, pending_files) = {
      let locked = self.inner.lock().await;
      let mut names = Vec::<String>::new();
      let mut seen = HashSet::<String>::new();
      let mut collect_msgs = |msgs: &[GroupChatMessage]| {
        for msg in msgs {
          for m in &msg.media {
            if m.sync_blob_sha256.is_some() {
              continue;
            }
            if let Some(ref lp) = m.local_path {
              if let Ok(safe) = Self::validate_media_cache_filename(lp) {
                let s = safe.to_string();
                if seen.insert(s.clone()) {
                  names.push(s);
                }
              }
            }
          }
        }
      };
      for grp in &locked.store.group_chats {
        collect_msgs(&grp.messages);
      }
      for dc in &locked.store.cue_direct_chats {
        collect_msgs(&dc.messages);
        for topic in &dc.archived_topics {
          collect_msgs(&topic.messages);
        }
      }
      (locked.app_data_dir.clone(), names)
    };
    if pending_files.is_empty() {
      return;
    }
    let mut uploaded = HashMap::<String, String>::new();
    let cache_dir = app_data_dir.join("media_cache");
    for fname in pending_files {
      let path = cache_dir.join(&fname);
      let Ok(meta) = std::fs::metadata(&path) else {
        continue;
      };
      if meta.len() == 0 || meta.len() > crate::sync_bundle::MAX_SYNC_BLOB_RAW_BYTES as u64 {
        continue;
      }
      let Ok(bytes) = tokio::fs::read(&path).await else {
        continue;
      };
      if let Ok(sha) = crate::self_hosted_sync::upload_encrypted_blob(
        app,
        url,
        token,
        passphrase,
        &bytes,
      )
      .await
      {
        uploaded.insert(fname, sha);
      }
    }
    if uploaded.is_empty() {
      return;
    }
    let mut locked = self.inner.lock().await;
    let mut changed = false;
    let apply_msgs = |msgs: &mut [GroupChatMessage], changed_flag: &mut bool| {
      for msg in msgs {
        for m in &mut msg.media {
          if m.sync_blob_sha256.is_none() {
            if let Some(ref lp) = m.local_path {
              if let Some(sha) = uploaded.get(lp.trim()) {
                m.sync_blob_sha256 = Some(sha.clone());
                *changed_flag = true;
              }
            }
          }
        }
      }
    };
    for grp in &mut locked.store.group_chats {
      apply_msgs(&mut grp.messages, &mut changed);
    }
    for dc in &mut locked.store.cue_direct_chats {
      apply_msgs(&mut dc.messages, &mut changed);
      for topic in &mut dc.archived_topics {
        apply_msgs(&mut topic.messages, &mut changed);
      }
    }
    if changed {
      locked.persist_or_notify(MessageWrites::All);
    }
  }

  pub(crate) fn spawn_self_hosted_event_push(
    app: &AppHandle,
    cfg: &crate::storage::WebDavConfig,
    rt: &Arc<crate::self_hosted_sync::SelfHostedRealtimeRuntime>,
    kind: &'static str,
    entity_id: String,
    payload: crate::self_hosted_sync::SyncEventPayload,
  ) {
    Self::spawn_self_hosted_event_push_with_media(app, cfg, rt, None, kind, entity_id, payload);
  }

  pub(super) fn spawn_self_hosted_event_push_with_media(
    app: &AppHandle,
    cfg: &crate::storage::WebDavConfig,
    rt: &Arc<crate::self_hosted_sync::SelfHostedRealtimeRuntime>,
    app_data_dir: Option<PathBuf>,
    kind: &'static str,
    entity_id: String,
    mut payload: crate::self_hosted_sync::SyncEventPayload,
  ) {
    if cfg.provider != CloudSyncProvider::SelfHosted
      || !cfg.auto_sync_enabled
      || !cfg.sync_realtime_enabled
      || cfg.url.trim().is_empty()
      || cfg.auth_token.trim().is_empty()
      || cfg.sync_passphrase.trim().chars().count() < 4
    {
      return;
    }
    let app_clone = app.clone();
    let rt_clone = Arc::clone(rt);
    let url = cfg.url.clone();
    let token = cfg.auth_token.clone();
    let passphrase = cfg.sync_passphrase.clone();
    // Text-only sync: no media-blob upload unless opted in.
    let cfg_media_blobs_enabled = cfg.sync_media_blobs_enabled;
    let event_id = Uuid::new_v4().hyphenated().to_string();
    tauri::async_runtime::spawn(async move {
      if cfg_media_blobs_enabled {
        if let Some(ref data_dir) = app_data_dir {
        match &mut payload {
          crate::self_hosted_sync::SyncEventPayload::GroupMessageUpsert { message, .. }
          | crate::self_hosted_sync::SyncEventPayload::DirectMessageUpsert { message, .. } => {
            for m in &mut message.media {
              if m.sync_blob_sha256.is_some() {
                continue;
              }
              let Some(ref lp) = m.local_path else {
                continue;
              };
              if let Ok(safe) = Self::validate_media_cache_filename(lp) {
                let path = data_dir.join("media_cache").join(safe);
                if let Ok(bytes) = tokio::fs::read(&path).await {
                  if !bytes.is_empty()
                    && bytes.len() <= crate::sync_bundle::MAX_SYNC_BLOB_RAW_BYTES
                  {
                    if let Ok(sha) = crate::self_hosted_sync::upload_encrypted_blob(
                      &app_clone,
                      &url,
                      &token,
                      &passphrase,
                      &bytes,
                    )
                    .await
                    {
                      m.sync_blob_sha256 = Some(sha);
                    }
                  }
                }
              }
            }
          }
          _ => {}
        }
        }
      }
      if let Ok(latest_seq) = crate::self_hosted_sync::push_single_event(
        &app_clone,
        &url,
        &token,
        &passphrase,
        &event_id,
        kind,
        &entity_id,
        &payload,
      )
      .await
      {
        rt_clone.advance_seq(latest_seq);
      }
    });
  }

  pub(crate) async fn enqueue_group_upsert_by_id(&self, app: &AppHandle, group_id: &str) {
    let locked = self.inner.lock().await;
    if let Some(g) = locked.store.group_chats.iter().find(|g| g.id == group_id) {
      Self::spawn_self_hosted_event_push(
        app,
        &locked.store.settings.webdav,
        &self.self_hosted_rt,
        "group_upsert",
        group_id.to_string(),
        Self::group_metadata_event_payload(g),
      );
    }
  }

  pub(super) fn resolve_remote_target_for_external(
    locked: &InnerState,
    ext: &ExternalAgentRecord,
  ) -> Option<String> {
    let local_id = locked.store.settings.webdav.sync_device_id.trim();
    let host_id = ext.host_device_id.as_deref()?.trim();
    if host_id.is_empty() || host_id == local_id {
      None
    } else {
      Some(host_id.to_string())
    }
  }

  pub(crate) async fn push_local_host_presence(&self, app: &AppHandle) {
    #[cfg(desktop)]
    {
      let payload_info = {
        let locked = self.inner.lock().await;
        let cfg = locked.store.settings.webdav.clone();
        let dev_id = cfg.sync_device_id.trim().to_string();
        if dev_id.is_empty() || !crate::extensions::is_remote_control_sync_allowed(&cfg.url) {
          None
        } else {
          let remote_control_enabled = locked.store.settings.computer_use.enabled
            && locked.store.settings.computer_use.allow_remote_control;
          let hosted_agent_ids = locked
            .store
            .external_agents
            .iter()
            .filter(|e| {
              e.host_device_id.as_deref() == Some(dev_id.as_str())
                || (e.host_device_id.is_none() && e.requires_host_binding())
            })
            .map(|e| e.id.clone())
            .collect::<Vec<_>>();
          Some((cfg, dev_id, remote_control_enabled, hosted_agent_ids))
        }
      };
      let Some((cfg, dev_id, remote_control_enabled, hosted_agent_ids)) = payload_info else {
        return;
      };
      if crate::extensions::verify_remote_control_sync_access(app, &cfg.url)
        .await
        .is_err()
      {
        return;
      }
      Self::spawn_self_hosted_event_push(
        app,
        &cfg,
        &self.self_hosted_rt,
        "remote_host_presence",
        dev_id.clone(),
        crate::self_hosted_sync::SyncEventPayload::RemoteHostPresence {
          device_id: dev_id,
          device_name: crate::self_hosted_sync::default_device_name(),
          platform: platform::current_platform_name().to_string(),
          remote_control_enabled,
          hosted_agent_ids,
          updated_at_ms: now_ms(),
        },
      );
    }
    #[cfg(not(desktop))]
    {
      let _ = app;
    }
  }

  pub(crate) async fn current_self_hosted_cursor(&self) -> u64 {
    let locked = self.inner.lock().await;
    locked.store.settings.webdav.sync_events_cursor
  }

  pub(crate) async fn apply_self_hosted_sync_events(
    self: &Arc<Self>,
    app: &AppHandle,
    envelopes: Vec<crate::self_hosted_sync::SelfHostedEventEnvelope>,
  ) -> Result<usize, String> {
    if envelopes.is_empty() {
      return Ok(0);
    }
    let (passphrase, local_device_id, sync_url) = {
      let locked = self.inner.lock().await;
      let w = &locked.store.settings.webdav;
      if w.provider != CloudSyncProvider::SelfHosted || w.sync_passphrase.trim().chars().count() < 4
      {
        return Err("尚未配置自建同步加密口令".to_string());
      }
      (w.sync_passphrase.clone(), w.sync_device_id.clone(), w.url.clone())
    };
    let remote_ctrl_allowed = crate::extensions::is_remote_control_sync_allowed(&sync_url);

    // Process strictly in seq order and stop at the first undecodable or
    // kind-mismatched event: the cursor only advances over events that were
    // actually applied (or our own), so a bad event is retried next pull
    // instead of being silently skipped forever. Events after the failure
    // are not applied either, keeping application order intact.
    let mut envelopes = envelopes;
    envelopes.sort_by_key(|env| env.seq);
    let mut max_seq = 0u64;
    let mut decoded: Vec<crate::self_hosted_sync::SyncEventPayload> = Vec::new();
    let mut first_failure: Option<(u64, String)> = None;

    for env in envelopes {
      if first_failure.is_some() {
        break;
      }
      if !local_device_id.is_empty() && env.device_id == local_device_id {
        max_seq = max_seq.max(env.seq);
        continue;
      }
      match crate::self_hosted_sync::decrypt_event_payload(&env.ciphertext, &passphrase) {
        Ok(payload) => {
          if !env.kind.trim().eq_ignore_ascii_case(payload.expected_kind()) {
            first_failure = Some((
              env.seq,
              format!(
                "同步事件类型不匹配（信封 {} / 内容 {}）",
                env.kind.trim(),
                payload.expected_kind()
              ),
            ));
            break;
          }
          decoded.push(payload);
          max_seq = max_seq.max(env.seq);
        }
        Err(err) => {
          first_failure = Some((env.seq, err));
          break;
        }
      }
    }

    let has_remote_event = decoded.iter().any(|ev| {
      matches!(
        ev,
        crate::self_hosted_sync::SyncEventPayload::RemoteHostPresence { .. }
          | crate::self_hosted_sync::SyncEventPayload::RemoteTaskDispatch { .. }
          | crate::self_hosted_sync::SyncEventPayload::RemoteApprovalDecision { .. }
          | crate::self_hosted_sync::SyncEventPayload::RemoteTaskCancel { .. }
          | crate::self_hosted_sync::SyncEventPayload::RemoteToolCall { .. }
          | crate::self_hosted_sync::SyncEventPayload::RemoteToolResult { .. }
      )
    });
    let remote_ctrl_verified = remote_ctrl_allowed
      && (!has_remote_event
        || crate::extensions::verify_remote_control_sync_access(app, &sync_url)
          .await
          .is_ok());

    struct PendingRemoteDirectDispatch {
      key: AccountKey,
      ext: ExternalAgentRecord,
      content: String,
      attachments: Vec<crate::protocol_client::DirectUploadAttachment>,
      context_prompt: Option<String>,
      user_msg_id: String,
      assistant_msg_id: String,
    }

    let applied_count = decoded.len();
    let mut pending_dispatches: Vec<PendingRemoteDirectDispatch> = Vec::new();
    let mut pending_approvals: Vec<(String, String)> = Vec::new();
    let mut pending_cancels: Vec<(AccountKey, String)> = Vec::new();
    let mut pending_remote_tool_calls: Vec<crate::extensions::InboundRemoteToolCall> = Vec::new();
    let mut pending_remote_result_ids: Vec<(String, RemoteToolExecResult)> = Vec::new();
    let mut immediate_tool_rejects: Vec<(String, String, String)> = Vec::new();
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      // Rollback snapshot: if persisting the applied events fails,
      // memory returns to the on-disk state (store, active group,
      // remote-host presence) instead of only rolling back the
      // cursor. Keeping the mutations while rewinding the cursor
      // re-applies the same events onto already-mutated state on
      // the next pull, and a duplicate-key record that made the
      // save fail would stay in memory and hard-fail every later
      // save from any path. With the snapshot, a failed batch is
      // simply retried from the same state it first arrived in.
      // Own-event echoes / decode failures mutate only cursor,
      // status and notice, so they skip the clone and roll those
      // fields back individually below. Side effects already
      // emitted while applying (remote-dispatch error push,
      // attachment cache files) cannot be recalled, but they do
      // not touch the store; pending dispatches/approvals/cancels
      // are dropped with the error return, as before.
      let rollback = if decoded.is_empty() {
        None
      } else {
        Some((
          locked.store.clone(),
          locked.active_group_id.clone(),
          locked.remote_hosts.clone(),
        ))
      };
      let prev_last_sync_status = locked.store.settings.webdav.last_sync_status.clone();
      let mut changed = false;

      for event in decoded {
        match event {
          crate::self_hosted_sync::SyncEventPayload::GroupUpsert { mut group } => {
            if group.id.trim().is_empty() || group.name.trim().is_empty() {
              continue;
            }
            if Self::group_blocked_by_tombstone(
              &mut locked.store.deleted_group_chats,
              &group.id,
              group.created_at_ms,
            ) {
              continue;
            }
            if let Some(existing) = locked
              .store
              .group_chats
              .iter_mut()
              .find(|g| g.id == group.id)
            {
              Self::merge_group_record(existing, group);
              changed = true;
            } else {
              // New group lands whole: collapse duplicate members
              // and repeated message ids first (see
              // normalize_new_incoming_group), or one poisoned
              // upsert hard-fails every later save.
              Self::normalize_new_incoming_group(&mut group);
              locked.store.group_chats.push(group);
              changed = true;
            }
          }
          crate::self_hosted_sync::SyncEventPayload::GroupMessageUpsert { group_id, mut message } => {
            let rewritten_error = Self::normalize_incoming_message(&mut message);
            if let Some(existing_grp) = locked
              .store
              .group_chats
              .iter_mut()
              .find(|g| g.id == group_id)
            {
              // Clear tombstone: a realtime upsert for a message
              // created at or below the watermark is a replay of
              // cleared history (other device / queued event) and
              // must not resurrect it. Post-clear messages pass.
              if Self::group_message_blocked_by_clear_watermark(existing_grp, &message) {
                continue;
              }
              if Self::collapse_same_id_duplicates(&mut existing_grp.messages, &message.id) {
                changed = true;
                existing_grp.messages.sort_by_key(|m| m.created_at_ms);
              }
              // Same healing + matching as direct upserts: collapse
              // a pre-existing remote_id duplicate pair, match by
              // id else remote_id, then pair-merge instead of
              // replacing whole (a bound remote_id, the local id,
              // media and the task tombstone/receipts all survive
              // whichever copy wins the content).
              let collapse_target = Self::normalized_remote_id(&message)
                .map(|remote_id| (remote_id.to_string(), message.role.clone()))
                .or_else(|| {
                  existing_grp
                    .messages
                    .iter()
                    .find(|m| m.id == message.id)
                    .and_then(|existing| {
                      Self::normalized_remote_id(existing)
                        .map(|remote_id| (remote_id.to_string(), existing.role.clone()))
                    })
                });
              if let Some((remote_id, role)) = collapse_target {
                if Self::collapse_remote_id_duplicates(&mut existing_grp.messages, &remote_id, &role)
                {
                  changed = true;
                  existing_grp.messages.sort_by_key(|m| m.created_at_ms);
                }
              }
              let existing_index =
                Self::find_message_upsert_index(&existing_grp.messages, &message);
              if let Some(existing_index) = existing_index {
                let before = existing_grp.messages[existing_index].clone();
                Self::merge_message_pair_incoming(
                  &mut existing_grp.messages[existing_index],
                  message,
                  rewritten_error,
                );
                if existing_grp.messages[existing_index] != before {
                  changed = true;
                }
              } else {
                existing_grp.messages.push(message);
                existing_grp.messages.sort_by_key(|m| m.created_at_ms);
                changed = true;
              }
            }
          }
          crate::self_hosted_sync::SyncEventPayload::GroupDelete {
            group_id,
            deleted_at_ms,
          } => {
            // Record the tombstone even if the group is already gone
            // locally, so a later snapshot bundle cannot resurrect it.
            // A local copy created after the deletion is a recreation and
            // is kept (and clears the tombstone via the check below).
            let recreated = locked
              .store
              .group_chats
              .iter()
              .find(|g| g.id == group_id)
              .is_some_and(|g| g.created_at_ms > deleted_at_ms);
            if recreated {
              locked
                .store
                .deleted_group_chats
                .retain(|t| t.id != group_id);
            } else {
              Self::record_group_tombstone(
                &mut locked.store.deleted_group_chats,
                &group_id,
                deleted_at_ms,
              );
              let before = locked.store.group_chats.len();
              locked.store.group_chats.retain(|g| g.id != group_id);
              if locked.store.group_chats.len() != before
                && locked.active_group_id.as_deref() == Some(group_id.as_str())
              {
                locked.active_group_id =
                  locked.store.group_chats.first().map(|g| g.id.clone());
              }
              changed = true;
            }
          }
          crate::self_hosted_sync::SyncEventPayload::DirectMessageUpsert {
            provider_id,
            account_uuid,
            thread_url,
            mut message,
          } => {
            let Some(norm_uuid) = normalize_uuid(&account_uuid) else {
              continue;
            };
            let is_remote_hosted = provider_id.is_external()
              && locked.store.external_agents.iter().any(|e| {
                e.account_key().provider_id == provider_id
                  && e.id == norm_uuid
                  && Self::resolve_remote_target_for_external(&locked, e).is_some()
              });
            let is_recent_msg = now_ms().saturating_sub(message.created_at_ms) <= 180_000;
            let rewritten_error = if is_remote_hosted && is_recent_msg {
              false
            } else {
              Self::normalize_incoming_message(&mut message)
            };
            let pos = locked
              .store
              .cue_direct_chats
              .iter()
              .position(|c| {
                c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &provider_id
                  && c.account_uuid == norm_uuid
              })
              .unwrap_or_else(|| {
                locked.store.cue_direct_chats.push(CueDirectChatRecord {
                  provider_id: if provider_id.is_cue() {
                    None
                  } else {
                    Some(provider_id.clone())
                  },
                  account_uuid: norm_uuid.clone(),
                  thread_url: thread_url.clone(),
                  last_remote_event_id: None,
                  active_topic_id: None,
                  active_topic_title: None,
                  archived_topics: Vec::new(),
                  messages: Vec::new(),
                  extra: Default::default(),
                });
                locked.store.cue_direct_chats.len() - 1
              });
            let chat = &mut locked.store.cue_direct_chats[pos];
            if chat.thread_url.is_none() && thread_url.is_some() {
              chat.thread_url = thread_url;
              changed = true;
            }
            // Heal stored duplicate topics / same-id messages on
            // the touched chat: either one is a repeated writer
            // row/owner and would hard-fail this very save.
            if Self::dedup_archived_topics(chat) {
              changed = true;
            }
            if Self::collapse_same_id_duplicates(&mut chat.messages, &message.id) {
              changed = true;
              chat.messages.sort_by_key(|m| m.created_at_ms);
            }
            // Heal a pre-existing UUID/cue-{remote} duplicate pair for
            // this remote message before matching, so the upsert
            // updates the single surviving copy instead of leaving
            // the second bubble behind.
            let collapse_target = Self::normalized_remote_id(&message)
              .map(|remote_id| (remote_id.to_string(), message.role.clone()))
              .or_else(|| {
                chat
                  .messages
                  .iter()
                  .find(|m| m.id == message.id)
                  .and_then(|existing| {
                    Self::normalized_remote_id(existing)
                      .map(|remote_id| (remote_id.to_string(), existing.role.clone()))
                  })
              });
            if let Some((remote_id, role)) = collapse_target {
              if Self::collapse_remote_id_duplicates(&mut chat.messages, &remote_id, &role) {
                changed = true;
                chat.messages.sort_by_key(|m| m.created_at_ms);
              }
            }
            // Match by id, else by non-empty remote_id: the same reply
            // may exist locally as a UUID placeholder while another
            // device upserts its cue-{remote} copy (or vice versa).
            let existing_index =
              Self::find_direct_message_upsert_index(&chat.messages, &message);
            if let Some(existing_index) = existing_index {
              let existing_msg = &mut chat.messages[existing_index];
              let media_merged = Self::merge_message_media_sync_blobs(existing_msg, &message);
              let existing_terminal = matches!(
                existing_msg.status,
                GroupReplyStatus::Done | GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
              );
              let incoming_terminal = matches!(
                message.status,
                GroupReplyStatus::Done | GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
              );
              // Echo guard, same as the pair merge: a rewritten
              // Error that is a prefix of the local live stream
              // must not kill it; task/extra still absorb below.
              let echo_guard = rewritten_error
                && message.status == GroupReplyStatus::Error
                && matches!(
                  existing_msg.status,
                  GroupReplyStatus::Queued
                    | GroupReplyStatus::Sending
                    | GroupReplyStatus::Streaming
                    | GroupReplyStatus::WaitingApproval
                )
                && existing_msg.content.starts_with(message.content.as_str());
              let should_update = if echo_guard {
                false
              } else if existing_terminal && !incoming_terminal {
                false
              } else if existing_msg.status == GroupReplyStatus::WaitingApproval
                && matches!(message.status, GroupReplyStatus::Sending | GroupReplyStatus::Streaming)
              {
                false
              } else if message.status == GroupReplyStatus::WaitingApproval
                && existing_msg.status == GroupReplyStatus::WaitingApproval
              {
                existing_msg.pending_approval.as_ref().map(|a| &a.approval_id)
                  != message.pending_approval.as_ref().map(|a| &a.approval_id)
              } else {
                (incoming_terminal && !existing_terminal)
                  || (message.status == GroupReplyStatus::WaitingApproval
                    && existing_msg.status != GroupReplyStatus::WaitingApproval)
                  || (message.status == GroupReplyStatus::Streaming
                    && (existing_msg.status != GroupReplyStatus::Streaming
                      || message.stage_label != existing_msg.stage_label
                      || message.content.len() >= existing_msg.content.len()))
                  || message.content.len() > existing_msg.content.len()
                  || (existing_msg.media.is_empty() && !message.media.is_empty())
              };
              if should_update {
                // Winning copy takes over content/status, but the
                // local id and a bound remote_id are never flushed.
                // absorb merges task/extra unconditionally.
                let done_stamp = [
                  (existing_msg.status, Self::task_stamp(&existing_msg.task)),
                  (message.status, Self::task_stamp(&message.task)),
                ]
                .iter()
                .filter(|(status, _)| *status == GroupReplyStatus::Done)
                .map(|(_, stamp)| *stamp)
                .max()
                .unwrap_or(0);
                let loser = existing_msg.clone();
                let mut winner = message;
                Self::absorb_message_metadata(&mut winner, &loser);
                if winner.status == GroupReplyStatus::Done
                  && winner.content.trim().is_empty()
                  && !loser.content.trim().is_empty()
                {
                  winner.content = loser.content.clone();
                }
                if winner.status == GroupReplyStatus::Done {
                  Self::finalize_done_message(&mut winner, done_stamp);
                }
                *existing_msg = winner;
                changed = true;
              } else {
                // Content/status stay local, but task (abandon
                // tombstone, receipts), unknown fields, the remote
                // binding and media absorb unconditionally.
                let before = existing_msg.clone();
                let local_id = existing_msg.id.clone();
                Self::absorb_message_metadata(existing_msg, &message);
                existing_msg.id = local_id;
                if existing_msg.status == GroupReplyStatus::Done {
                  let done_stamp = Self::task_stamp(&before.task);
                  Self::finalize_done_message(existing_msg, done_stamp);
                }
                // Union the persisted segment set either way; an
                // old-client copy without `remoteIds` must not flush
                // the set this device already has. (absorb above
                // already unions it; keep explicit so this branch
                // never depends on that internal detail.)
                Self::absorb_remote_id_set(existing_msg, &message);
                if *existing_msg != before || media_merged {
                  changed = true;
                }
              }
            } else {
              chat.messages.push(message);
              chat.messages.sort_by_key(|m| m.created_at_ms);
              changed = true;
            }
          }
          crate::self_hosted_sync::SyncEventPayload::NoteUpsert { note } => {
            if note.id.trim().is_empty() {
              continue;
            }
            if let Some(existing) = locked.store.notes.iter_mut().find(|n| n.id == note.id) {
              if note.updated_at_ms >= existing.updated_at_ms {
                *existing = note;
                changed = true;
              }
            } else {
              locked.store.notes.push(note);
              changed = true;
            }
            locked.store.notes.sort_by(|a, b| {
              b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
            });
            if locked.store.notes.len() > 500 {
              locked.store.notes.truncate(500);
            }
          }
          crate::self_hosted_sync::SyncEventPayload::NoteDelete { note_id, .. } => {
            let before = locked.store.notes.len();
            locked.store.notes.retain(|n| n.id != note_id);
            if locked.store.notes.len() != before {
              changed = true;
            }
          }
          crate::self_hosted_sync::SyncEventPayload::RemoteHostPresence {
            device_id,
            device_name,
            platform,
            remote_control_enabled,
            hosted_agent_ids,
            updated_at_ms,
          } => {
            if !remote_ctrl_verified {
              continue;
            }
            let clean_id = device_id.trim().to_string();
            if clean_id.is_empty() || clean_id == local_device_id {
              continue;
            }
            let effective_seen = updated_at_ms.min(now_ms());
            let mut updated_presence = false;
            match locked.remote_hosts.get_mut(&clean_id) {
              Some(existing) => {
                if existing.remote_control_enabled != remote_control_enabled
                  || existing.device_name != device_name
                  || existing.hosted_agent_ids != hosted_agent_ids
                {
                  updated_presence = true;
                }
                existing.device_name = device_name;
                existing.platform = platform;
                existing.remote_control_enabled = remote_control_enabled;
                existing.hosted_agent_ids = hosted_agent_ids;
                existing.last_seen_ms = effective_seen;
              }
              None => {
                locked.remote_hosts.insert(
                  clean_id.clone(),
                  crate::storage::RemoteHostPresence {
                    device_id: clean_id,
                    device_name,
                    platform,
                    remote_control_enabled,
                    hosted_agent_ids,
                    last_seen_ms: effective_seen,
                  },
                );
                updated_presence = true;
              }
            }
            if updated_presence {
              changed = true;
            }
          }
          crate::self_hosted_sync::SyncEventPayload::RemoteTaskDispatch {
            target_device_id,
            source_device_id: _,
            provider_id,
            account_uuid,
            user_msg_id,
            assistant_msg_id,
            content,
            attachments,
            created_at_ms,
          } => {
            if !remote_ctrl_verified {
              continue;
            }
            if target_device_id.trim() != local_device_id || local_device_id.is_empty() {
              continue;
            }
            if now_ms().saturating_sub(created_at_ms) > 120_000 {
              continue;
            }
            let Some(norm_uuid) = normalize_uuid(&account_uuid) else {
              continue;
            };
            let key = AccountKey {
              provider_id: provider_id.clone(),
              uuid: norm_uuid.clone(),
            };
            // Both ids must be fresh and distinct: the pair is
            // pushed whole below, and a repeated message id is one
            // writer row that would hard-fail every later save.
            if user_msg_id == assistant_msg_id {
              continue;
            }
            let already_exists = locked.store.cue_direct_chats.iter().any(|c| {
              c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
                && c.account_uuid == norm_uuid
                && c
                  .messages
                  .iter()
                  .any(|m| m.id == assistant_msg_id || m.id == user_msg_id)
            });
            if already_exists {
              continue;
            }

            let matched_ext = locked
              .store
              .external_agents
              .iter()
              .find(|e| {
                e.account_key() == key
                  && e
                    .host_device_id
                    .as_deref()
                    .is_none_or(|hid| hid == local_device_id)
              })
              .cloned();
            let remote_allowed = cfg!(desktop)
              && locked.store.settings.computer_use.enabled
              && locked.store.settings.computer_use.allow_remote_control;

            if !remote_allowed || matched_ext.is_none() {
              let err_text = if !remote_allowed {
                "目标电脑未开启「允许远程控制」或电脑控制开关".to_string()
              } else {
                "目标电脑未找到对应的本地 Agent 配置".to_string()
              };
              let err_msg = GroupChatMessage {
                id: assistant_msg_id.clone(),
                role: "assistant".to_string(),
                sender: Some(key.clone()),
                sender_name: matched_ext
                  .as_ref()
                  .map(|e| e.name.clone())
                  .unwrap_or_else(|| "远程电脑".to_string()),
                content: String::new(),
                created_at_ms: now_ms(),
                status: GroupReplyStatus::Error,
                targets: Vec::new(),
                error: Some(err_text),
                stage_label: None,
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
              Self::spawn_self_hosted_event_push(
                app,
                &locked.store.settings.webdav,
                &self.self_hosted_rt,
                "direct_message_upsert",
                format!("{}:{}:{}", key.provider_id.as_str(), norm_uuid, assistant_msg_id),
                crate::self_hosted_sync::SyncEventPayload::DirectMessageUpsert {
                  provider_id: key.provider_id,
                  account_uuid: norm_uuid,
                  thread_url: None,
                  message: err_msg,
                },
              );
              continue;
            }

            let ext = matched_ext.unwrap();
            let user_media = if attachments.is_empty() {
              Vec::new()
            } else {
              Self::cache_user_upload_attachments(&locked.app_data_dir, &attachments)
                .unwrap_or_default()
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
            let pos = locked
              .store
              .cue_direct_chats
              .iter()
              .position(|c| {
                c.provider_id.as_ref().unwrap_or(&ProviderId::cue()) == &key.provider_id
                  && c.account_uuid == norm_uuid
              })
              .unwrap_or_else(|| {
                locked.store.cue_direct_chats.push(CueDirectChatRecord {
                  provider_id: if key.provider_id.is_cue() {
                    None
                  } else {
                    Some(key.provider_id.clone())
                  },
                  account_uuid: norm_uuid.clone(),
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
            let clean_content = content.trim().chars().take(20000).collect::<String>();
            let base_p = if clean_content.is_empty() && !attachments.is_empty() {
              "请查看并处理我上传的附件。"
            } else {
              clean_content.as_str()
            };
            let mut ctx_prompt =
              Self::build_muse_direct_prompt(&locked.store.cue_direct_chats[pos].messages, base_p);
            if locked.store.settings.ai_note_access_enabled {
              // Slimming (remote dispatch): full catalog+protocol only on
              // the first turn, explicit note intent, or catalog change
              // since the last confirmed delivery (committed in
              // update_direct_reply on Done); otherwise a one-line hint.
              let section_topic_id = locked.store.cue_direct_chats[pos]
                .active_topic_id
                .clone()
                .unwrap_or_default();
              let section_thread_url = locked.store.cue_direct_chats[pos]
                .thread_url
                .clone()
                .unwrap_or_default();
              let force_note = locked.store.cue_direct_chats[pos].messages.is_empty()
                || Self::mentions_note_request(&clean_content);
              let delivered = if force_note {
                None
              } else {
                self.direct_section_delivered(&key, &section_topic_id, &section_thread_url)
              };
              let (note_section, pending_note_hash) = Self::gate_prompt_section(
                Some(note_agent::build_note_index_prompt(&locked.store.notes)),
                delivered.and_then(|sections| sections.note_hash),
                force_note,
              );
              if pending_note_hash.is_some() {
                self.register_direct_section_pending(
                  &key,
                  &assistant_msg_id,
                  &section_topic_id,
                  &section_thread_url,
                  pending_note_hash,
                  None,
                );
              }
              let note_prefix =
                note_section.unwrap_or_else(|| note_agent::NOTE_PROMPT_HINT.to_string());
              let base_user = ctx_prompt.take().unwrap_or_else(|| base_p.to_string());
              ctx_prompt = Some(format!("{note_prefix}\n\n{base_user}"));
            }
            #[cfg(desktop)]
            if let Some(ref attach_note) = cached_attach_note {
              let base_user = ctx_prompt.take().unwrap_or_else(|| base_p.to_string());
              ctx_prompt = Some(format!("{base_user}\n\n{attach_note}"));
            }

            let now_ts = now_ms();
            let user_msg = GroupChatMessage {
              id: user_msg_id.clone(),
              role: "user".to_string(),
              sender: None,
              sender_name: "我（远程）".to_string(),
              content: clean_content.clone(),
              created_at_ms: created_at_ms.min(now_ts),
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
            let assistant_msg = GroupChatMessage {
              id: assistant_msg_id.clone(),
              role: "assistant".to_string(),
              sender: Some(key.clone()),
              sender_name: ext.name.clone(),
              content: String::new(),
              created_at_ms: now_ts,
              status: GroupReplyStatus::Sending,
              targets: Vec::new(),
              error: None,
              stage_label: Some("收到远程指令，正在处理…".to_string()),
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
            let msgs = &mut locked.store.cue_direct_chats[pos].messages;
            msgs.push(user_msg);
            msgs.push(assistant_msg);
            changed = true;
            pending_dispatches.push(PendingRemoteDirectDispatch {
              key,
              ext,
              content: clean_content,
              attachments,
              context_prompt: ctx_prompt,
              user_msg_id,
              assistant_msg_id,
            });
          }
          crate::self_hosted_sync::SyncEventPayload::RemoteApprovalDecision {
            target_device_id,
            provider_id: _,
            account_uuid: _,
            msg_id: _,
            approval_id,
            decision,
          } => {
            if !remote_ctrl_verified {
              continue;
            }
            if target_device_id.trim() != local_device_id
              || local_device_id.is_empty()
              || !locked.store.settings.computer_use.enabled
              || !locked.store.settings.computer_use.allow_remote_control
            {
              continue;
            }
            for c in &mut locked.store.cue_direct_chats {
              for m in &mut c.messages {
                if m
                  .pending_approval
                  .as_ref()
                  .is_some_and(|ap| ap.approval_id == approval_id)
                {
                  m.pending_approval = None;
                  m.status = GroupReplyStatus::Streaming;
                  m.stage_label = Some(if decision.to_ascii_lowercase().contains("deny") {
                    "远程已拒绝，继续处理…".to_string()
                  } else {
                    "远程已授权，继续执行…".to_string()
                  });
                  changed = true;
                }
              }
            }
            pending_approvals.push((approval_id, decision));
          }
          crate::self_hosted_sync::SyncEventPayload::RemoteTaskCancel {
            target_device_id,
            provider_id,
            account_uuid,
            msg_id,
          } => {
            if !remote_ctrl_verified {
              continue;
            }
            if target_device_id.trim() != local_device_id
              || local_device_id.is_empty()
              || !locked.store.settings.computer_use.enabled
              || !locked.store.settings.computer_use.allow_remote_control
            {
              continue;
            }
            if let Some(norm_uuid) = normalize_uuid(&account_uuid) {
              pending_cancels.push((
                AccountKey {
                  provider_id,
                  uuid: norm_uuid,
                },
                msg_id,
              ));
            }
          }
          crate::self_hosted_sync::SyncEventPayload::RemoteToolCall {
            call_id,
            target_device_id,
            source_device_id,
            tool,
            args,
            caller_name: _,
            approved_by_user,
          } => {
            if !remote_ctrl_verified {
              continue;
            }
            if target_device_id.trim() != local_device_id || local_device_id.is_empty() {
              continue;
            }
            if !cfg!(desktop)
              || !locked.store.settings.computer_use.enabled
              || !locked.store.settings.computer_use.allow_remote_control
            {
              immediate_tool_rejects.push((
                call_id,
                source_device_id,
                "目标电脑未开启「允许远程控制」".to_string(),
              ));
              continue;
            }
            pending_remote_tool_calls.push(crate::extensions::InboundRemoteToolCall {
              call_id,
              source_device_id,
              tool,
              args,
              approved_by_user,
            });
          }
          crate::self_hosted_sync::SyncEventPayload::RemoteToolResult {
            call_id,
            target_device_id,
            source_device_id: _,
            ok,
            text,
            screenshot_jpeg_b64,
            outbound_file_name,
            outbound_file_blob_sha256,
            outbound_file_mime,
            outbound_file_size_bytes,
          } => {
            if !remote_ctrl_verified {
              continue;
            }
            if target_device_id.trim() != local_device_id || local_device_id.is_empty() {
              continue;
            }
            pending_remote_result_ids.push((
              call_id,
              RemoteToolExecResult {
                ok,
                text,
                screenshot_jpeg_b64,
                outbound_file_name,
                outbound_file_blob_sha256,
                outbound_file_mime,
                outbound_file_size_bytes,
              },
            ));
          }
        }
      }

      let prev_cursor = locked.store.settings.webdav.sync_events_cursor;
      let cursor_advanced = max_seq > prev_cursor;
      if cursor_advanced {
        locked.store.settings.webdav.sync_events_cursor = max_seq;
      }
      if let Some((failed_seq, err)) = &first_failure {
        let msg = format!(
          "同步事件在 seq {failed_seq} 处失败，已暂停推进游标，下次同步将重试：{err}"
        );
        locked.notice = Some(msg.clone());
        locked.store.settings.webdav.last_sync_status = msg;
      }
      if changed || cursor_advanced || first_failure.is_some() {
        let saved = if changed { locked.persist() } else { locked.persist_metadata() };
        if let Err(error) = saved {
          // Roll the whole batch back, not just the cursor: the
          // next pull retries these events from the on-disk state,
          // and nothing from a failed batch stays in memory to
          // poison later saves.
          if let Some((store, active_group_id, remote_hosts)) = rollback {
            locked.store = store;
            locked.active_group_id = active_group_id;
            locked.remote_hosts = remote_hosts;
          } else {
            locked.store.settings.webdav.sync_events_cursor = prev_cursor;
            locked.store.settings.webdav.last_sync_status = prev_last_sync_status;
          }
          locked.notice = Some(error.clone());
          return Err(error);
        }
      }
      if max_seq > 0 {
        self.self_hosted_rt.advance_seq(max_seq);
      }
      locked.self_hosted_sync_status = self.self_hosted_rt.status();
      if changed || first_failure.is_some() {
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
    for (ap_id, decision) in pending_approvals {
      crate::desktop_tools::resolve_pending_desktop_approval(&ap_id, &decision);
    }
    for (key, msg_id) in pending_cancels {
      let mut matched_inflight = false;
      if let Ok(mut map) = self.direct_inflight_cancels.lock() {
        if let Some(tx) = map.remove(&(key.provider_id.clone(), key.uuid.clone(), msg_id.clone())) {
          matched_inflight = true;
          let _ = tx.send(());
        }
      }
      if matched_inflight {
        crate::desktop_tools::trigger_emergency_stop();
      }
      let _ = self.finalize_cancelled_direct_reply(app, &key, &msg_id).await;
    }
    for item in pending_dispatches {
      self.dispatch_direct_turn(
        app,
        item.key,
        None,
        None,
        Some(item.ext),
        item.content,
        item.attachments,
        None,
        None,
        item.context_prompt,
        Some(item.user_msg_id),
        item.assistant_msg_id,
        true,
      );
    }
    for (call_id, res) in pending_remote_result_ids {
      if let Ok(mut map) = self.remote_tool_waiters.lock() {
        if let Some(tx) = map.remove(&call_id) {
          let _ = tx.send(res);
        }
      }
    }
    if !immediate_tool_rejects.is_empty() || !pending_remote_tool_calls.is_empty() {
      let (webdav_cfg, cu_settings, local_dev_id) = {
        let locked = self.inner.lock().await;
        (
          locked.store.settings.webdav.clone(),
          locked.store.settings.computer_use.clone(),
          locked.store.settings.webdav.sync_device_id.clone(),
        )
      };
      for (call_id, source_device_id, err_text) in immediate_tool_rejects {
        Self::spawn_self_hosted_event_push(
          app,
          &webdav_cfg,
          &self.self_hosted_rt,
          "remote_tool_result",
          call_id.clone(),
          crate::self_hosted_sync::SyncEventPayload::RemoteToolResult {
            call_id,
            target_device_id: source_device_id,
            source_device_id: local_dev_id.clone(),
            ok: false,
            text: err_text,
            screenshot_jpeg_b64: None,
            outbound_file_name: None,
            outbound_file_blob_sha256: None,
            outbound_file_mime: None,
            outbound_file_size_bytes: None,
          },
        );
      }
      for call in pending_remote_tool_calls {
        crate::extensions::spawn_inbound_remote_tool_call(
          app.clone(),
          webdav_cfg.clone(),
          Arc::clone(&self.self_hosted_rt),
          cu_settings.clone(),
          local_dev_id.clone(),
          call,
        );
      }
    }
    if let Some((failed_seq, err)) = first_failure {
      return Err(format!(
        "同步事件在 seq {failed_seq} 处失败，已暂停推进游标，下次同步将重试：{err}"
      ));
    }
    Ok(applied_count)
  }

  pub(crate) async fn self_hosted_sync_pull_events_internal(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<usize, String> {
    let mut total_applied = 0usize;
    for _ in 0..20 {
      let (url, token, cursor) = {
        let locked = self.inner.lock().await;
        let w = &locked.store.settings.webdav;
        if w.provider != CloudSyncProvider::SelfHosted
          || w.url.trim().is_empty()
          || w.auth_token.trim().is_empty()
          || w.sync_passphrase.trim().chars().count() < 4
        {
          return Ok(total_applied);
        }
        (w.url.clone(), w.auth_token.clone(), w.sync_events_cursor)
      };

      let page =
        crate::self_hosted_sync::pull_events(app, &url, &token, cursor, 200).await?;
      self.self_hosted_rt.advance_seq(page.latest_seq);
      if page.events.is_empty() {
        break;
      }
      let next_cursor = page.events.iter().map(|e| e.seq).max().unwrap_or(cursor);
      let applied = self.apply_self_hosted_sync_events(app, page.events).await?;
      total_applied += applied;
      if !page.has_more || next_cursor <= cursor {
        break;
      }
    }
    Ok(total_applied)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn self_hosted_sync_auth(
    self: &Arc<Self>,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    invite_code: Option<String>,
    sync_passphrase: String,
    is_register: bool,
    sync_realtime_enabled: bool,
    privacy_consent_version: Option<String>,
    email: Option<String>,
    nickname: Option<String>,
    email_code: Option<String>,
    totp_code: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let _ = crate::sync_bundle::validate_sync_passphrase(&sync_passphrase)?;
    let local_dev_id = self.resolve_sync_device_id(app).await;
    let (clean_url, auth) = crate::self_hosted_sync::auth_register_or_login(
      app,
      &url,
      &username,
      &password,
      invite_code.as_deref(),
      Some(&local_dev_id),
      is_register,
      privacy_consent_version.as_deref(),
      email.as_deref(),
      nickname.as_deref(),
      email_code.as_deref(),
      totp_code.as_deref(),
    )
    .await?;
    self
      .apply_self_hosted_auth_result(
        app,
        clean_url,
        auth,
        sync_passphrase,
        is_register,
        sync_realtime_enabled,
      )
      .await
  }

  async fn resolve_sync_device_id(&self, app: &AppHandle) -> String {
    let initial_dev_id = {
      let mut locked = self.inner.lock().await;
      let prev = locked.store.settings.webdav.sync_device_id.clone();
      let dev_id = locked.store.settings.webdav.ensure_device_id();
      if locked.store.settings.webdav.sync_device_id != prev {
        locked.persist_or_notify(MessageWrites::Unchanged);
      }
      dev_id
    };
    let (local_dev_id, _) =
      crate::self_hosted_sync::resolve_stable_device_identity(app, &initial_dev_id).await;
    if local_dev_id != initial_dev_id {
      let mut locked = self.inner.lock().await;
      locked.store.settings.webdav.sync_device_id = local_dev_id.clone();
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    local_dev_id
  }

  pub async fn self_hosted_sync_login_email_code(
    self: &Arc<Self>,
    app: &AppHandle,
    url: String,
    email: String,
    code: String,
    sync_passphrase: String,
    sync_realtime_enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let _ = crate::sync_bundle::validate_sync_passphrase(&sync_passphrase)?;
    let local_dev_id = self.resolve_sync_device_id(app).await;
    let (clean_url, auth) = crate::self_hosted_sync::login_email_code(
      app,
      &url,
      &email,
      &code,
      Some(&local_dev_id),
    )
    .await?;
    self
      .apply_self_hosted_auth_result(app, clean_url, auth, sync_passphrase, false, sync_realtime_enabled)
      .await
  }

  #[allow(clippy::too_many_arguments)]
  async fn apply_self_hosted_auth_result(
    self: &Arc<Self>,
    app: &AppHandle,
    clean_url: String,
    auth: crate::self_hosted_sync::SelfHostedAuthResult,
    sync_passphrase: String,
    is_register: bool,
    sync_realtime_enabled: bool,
  ) -> Result<ManagerSnapshot, String> {

    if auth.restricted {
      // Trial expired: keep only the account session so the payment flow
      // can create an order; sync config/credentials stay untouched.
      let mut locked = self.inner.lock().await;
      // Unknown (unreported) profile state must not overwrite known
      // state for the same account: login responses may omit
      // email/bindings/passwordSet entirely.
      let prev_known = {
        let prev = &locked.store.cloud_account;
        if prev.username == auth.username
          && crate::self_hosted_sync::same_server_origin(&prev.server_url, &clean_url)
        {
          (
            prev.email.clone(),
            prev.nickname.clone(),
            prev.bindings.clone(),
            prev.has_password,
            prev.email_bound,
          )
        } else {
          (String::new(), String::new(), Vec::new(), None, None)
        }
      };
      locked.store.cloud_account = crate::storage::CloudAccountSession {
        server_url: clean_url.clone(),
        user_id: auth.user_id.clone(),
        username: auth.username.clone(),
        access_token: auth.access_token.clone(),
        device_id: auth.device_id.clone(),
        plan: if !auth.effective_plan.trim().is_empty() {
          auth.effective_plan.clone()
        } else if auth.plan.trim().is_empty() {
          "trial".to_string()
        } else {
          auth.plan.clone()
        },
        plan_expires_at_ms: auth.plan_expires_at_ms,
        trial_expires_at_ms: auth.trial_expires_at_ms,
        paid_at_ms: auth.paid_at_ms,
        paid_until_ms: auth.paid_until_ms,
        max_devices: 0,
        logged_in_at_ms: now_ms(),
        avatar_url: auth.avatar_url.clone().unwrap_or_default(),
        exempt: auth.exempt.unwrap_or(false),
        email: auth.email.clone().unwrap_or(prev_known.0),
        nickname: auth.nickname.clone().unwrap_or(prev_known.1),
        bindings: auth.bindings.clone().unwrap_or(prev_known.2),
        email_bound: auth.email_bound.or(prev_known.4),
        has_password: auth.has_password.or(prev_known.3),
      };
      let _ = locked.persist_metadata();
      let snap = Self::snapshot_from_locked(&locked);
      drop(locked);
      self.emit_snapshot(app, &snap);
      return Err(crate::self_hosted_sync::commerce_error(
        "trial_expired",
        &serde_json::json!({
          "code": "trial_expired",
          "plan": auth.plan,
          "effectivePlan": auth.effective_plan,
          "exempt": auth.exempt.unwrap_or(false),
          "trialExpiresAt": auth.trial_expires_at_ms,
        })
        .to_string(),
      ));
    }

    let (next_cfg, prev_local_has_data) = {
      let mut locked = self.inner.lock().await;
      let has_data = !locked.store.accounts.is_empty()
        || !locked.store.group_chats.is_empty()
        || !locked.store.cue_direct_chats.is_empty()
        || !locked.store.notes.is_empty()
        || !locked.store.external_agents.is_empty();
      let previous = locked.store.settings.webdav.clone();
      let previous_account = locked.store.cloud_account.clone();
      let mut next = previous.clone();
      let identity_changed = previous.provider != CloudSyncProvider::SelfHosted
        || previous.url.trim() != clean_url
        || previous.username.trim() != auth.username;
      next.provider = CloudSyncProvider::SelfHosted;
      next.url = clean_url.clone();
      next.username = auth.username.clone();
      next.password.clear();
      next.auth_token = auth.access_token.clone();
      next.sync_device_id = auth.device_id.clone();
      next.sync_passphrase = sync_passphrase;
      next.auto_sync_enabled = true;
      next.sync_realtime_enabled = sync_realtime_enabled;
      if identity_changed {
        next.sync_events_cursor = 0;
        next.last_remote_exported_at_ms = 0;
        locked.remote_hosts.clear();
      }
      next.last_sync_at_ms = now_ms();
      next.last_sync_status = if is_register {
        format!("已注册并登录自建账号 {}", auth.username)
      } else {
        format!("已登录自建账号 {}", auth.username)
      };
      // Unknown (unreported) profile state must not overwrite known
      // state for the same account: login responses may omit
      // email/bindings/passwordSet entirely.
      let prev_known = {
        let prev = &previous_account;
        if prev.username == auth.username
          && crate::self_hosted_sync::same_server_origin(&prev.server_url, &clean_url)
        {
          (
            prev.email.clone(),
            prev.nickname.clone(),
            prev.bindings.clone(),
            prev.has_password,
            prev.email_bound,
          )
        } else {
          (String::new(), String::new(), Vec::new(), None, None)
        }
      };
      locked.store.cloud_account = crate::storage::CloudAccountSession {
        server_url: clean_url,
        user_id: auth.user_id,
        username: auth.username,
        access_token: auth.access_token,
        device_id: auth.device_id,
        plan: if !auth.effective_plan.trim().is_empty() {
          auth.effective_plan.clone()
        } else if auth.plan.trim().is_empty() {
          "free".to_string()
        } else {
          auth.plan.clone()
        },
        plan_expires_at_ms: auth.plan_expires_at_ms,
        trial_expires_at_ms: auth.trial_expires_at_ms,
        paid_at_ms: auth.paid_at_ms,
        paid_until_ms: auth.paid_until_ms,
        max_devices: 0,
        logged_in_at_ms: now_ms(),
        avatar_url: auth.avatar_url.clone().unwrap_or_default(),
        exempt: auth.exempt.unwrap_or(false),
        email: auth.email.clone().unwrap_or(prev_known.0),
        nickname: auth.nickname.clone().unwrap_or(prev_known.1),
        bindings: auth.bindings.clone().unwrap_or(prev_known.2),
        email_bound: auth.email_bound.or(prev_known.4),
        has_password: auth.has_password.or(prev_known.3),
      };
      locked.store.settings.webdav = next.clone();
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings.webdav = previous;
        locked.store.cloud_account = previous_account;
        return Err(err);
      }
      (next, has_data)
    };

    self.run_cloud_auto_pull(app, false).await;
    let _ = self.self_hosted_sync_pull_events_internal(app).await;
    let remote_still_empty = {
      let locked = self.inner.lock().await;
      locked.store.settings.webdav.last_remote_exported_at_ms == 0
    };
    if prev_local_has_data && remote_still_empty {
      self.mark_store_dirty();
      self.run_cloud_auto_push(app, true).await;
    }
    self
      .self_hosted_rt
      .sync_with_config(Arc::clone(self), app.clone(), next_cfg);
    let snap = self.get_snapshot().await;
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn self_hosted_sync_list_devices(
    &self,
    app: &AppHandle,
  ) -> Result<Vec<crate::self_hosted_sync::SelfHostedDeviceInfo>, String> {
    let (url, token) = {
      let locked = self.inner.lock().await;
      let w = &locked.store.settings.webdav;
      if w.provider != CloudSyncProvider::SelfHosted || w.auth_token.trim().is_empty() {
        return Err("请先登录自建同步账号".to_string());
      }
      (w.url.clone(), w.auth_token.clone())
    };
    crate::self_hosted_sync::list_devices(app, &url, &token).await
  }

  pub async fn self_hosted_sync_revoke_device(
    self: &Arc<Self>,
    app: &AppHandle,
    device_id: &str,
  ) -> Result<Vec<crate::self_hosted_sync::SelfHostedDeviceInfo>, String> {
    let (url, token, local_device_id) = {
      let locked = self.inner.lock().await;
      let w = &locked.store.settings.webdav;
      if w.provider != CloudSyncProvider::SelfHosted || w.auth_token.trim().is_empty() {
        return Err("请先登录自建同步账号".to_string());
      }
      (
        w.url.clone(),
        w.auth_token.clone(),
        w.sync_device_id.clone(),
      )
    };
    crate::self_hosted_sync::revoke_device(app, &url, &token, device_id).await?;
    if !local_device_id.is_empty() && device_id.trim() == local_device_id {
      let _ = self.self_hosted_sync_logout(app).await;
      return Ok(Vec::new());
    }
    crate::self_hosted_sync::list_devices(app, &url, &token).await
  }

  pub async fn self_hosted_sync_logout(
    &self,
    app: &AppHandle,
  ) -> Result<ManagerSnapshot, String> {
    let (url, token) = {
      let locked = self.inner.lock().await;
      let w = &locked.store.settings.webdav;
      (w.url.clone(), w.auth_token.clone())
    };
    if !url.trim().is_empty() && !token.trim().is_empty() {
      let _ = crate::self_hosted_sync::logout(app, &url, &token).await;
    }
    self.self_hosted_rt.stop();
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.settings.webdav.auth_token.clear();
      locked.store.settings.webdav.last_sync_status = "已退出自建同步账号".to_string();
      if !url.trim().is_empty()
        && crate::self_hosted_sync::same_server_origin(&locked.store.cloud_account.server_url, &url)
      {
        locked.store.cloud_account = crate::storage::CloudAccountSession::default();
      }
      locked.remote_hosts.clear();
      locked.persist_metadata()?;
      locked.self_hosted_sync_status = self.self_hosted_rt.status();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn self_hosted_sync_pull_events_now(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<ManagerSnapshot, String> {
    self.run_cloud_auto_pull(app, false).await;
    let applied = self.self_hosted_sync_pull_events_internal(app).await?;
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.settings.webdav.last_sync_at_ms = now_ms();
      locked.store.settings.webdav.last_sync_status = if applied > 0 {
        format!("已同步 {applied} 条最新消息与变更")
      } else {
        "实时消息已是最新".to_string()
      };
      locked.persist_or_notify(MessageWrites::Unchanged);
      locked.self_hosted_sync_status = self.self_hosted_rt.status();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  #[cfg_attr(not(has_local_extensions), allow(dead_code))]
  pub async fn self_hosted_auth_token_for_server(&self, server_url: &str) -> Option<String> {
    let locked = self.inner.lock().await;
    let acct = &locked.store.cloud_account;
    if acct.is_logged_in()
      && crate::self_hosted_sync::same_server_origin(&acct.server_url, server_url)
    {
      return Some(acct.access_token.trim().to_string());
    }
    let w = &locked.store.settings.webdav;
    if w.provider != CloudSyncProvider::SelfHosted || w.auth_token.trim().is_empty() {
      return None;
    }
    if crate::self_hosted_sync::same_server_origin(&w.url, server_url) {
      Some(w.auth_token.trim().to_string())
    } else {
      None
    }
  }

  async fn resolve_logged_account_credentials(&self) -> Result<(String, String, String), String> {
    let locked = self.inner.lock().await;
    let acct = &locked.store.cloud_account;
    if acct.is_logged_in() {
      return Ok((
        acct.server_url.clone(),
        acct.access_token.clone(),
        acct.device_id.clone(),
      ));
    }
    let w = &locked.store.settings.webdav;
    if w.provider == CloudSyncProvider::SelfHosted
      && !w.url.trim().is_empty()
      && !w.auth_token.trim().is_empty()
    {
      return Ok((
        w.url.clone(),
        w.auth_token.clone(),
        w.sync_device_id.clone(),
      ));
    }
    Err("请先登录智能组织引擎账号".to_string())
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn account_auth(
    self: &Arc<Self>,
    app: &AppHandle,
    server_url: Option<String>,
    username: String,
    password: String,
    invite_code: Option<String>,
    is_register: bool,
    privacy_consent_version: Option<String>,
    email: Option<String>,
    nickname: Option<String>,
    email_code: Option<String>,
    totp_code: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let (resolved_url, local_dev_id) = self
      .resolve_account_server_and_device(app, server_url)
      .await?;
    let (clean_url, auth) = crate::self_hosted_sync::auth_register_or_login(
      app,
      &resolved_url,
      &username,
      &password,
      invite_code.as_deref(),
      Some(&local_dev_id),
      is_register,
      privacy_consent_version.as_deref(),
      email.as_deref(),
      nickname.as_deref(),
      email_code.as_deref(),
      totp_code.as_deref(),
    )
    .await?;
    self.finish_account_auth(app, clean_url, auth, is_register).await
  }

  pub async fn account_login_email_code(
    self: &Arc<Self>,
    app: &AppHandle,
    server_url: Option<String>,
    email: String,
    code: String,
  ) -> Result<ManagerSnapshot, String> {
    let (resolved_url, local_dev_id) = self
      .resolve_account_server_and_device(app, server_url)
      .await?;
    let (clean_url, auth) = crate::self_hosted_sync::login_email_code(
      app,
      &resolved_url,
      &email,
      &code,
      Some(&local_dev_id),
    )
    .await?;
    self
      .finish_account_auth(app, clean_url, auth, false)
      .await
  }

  /// Send an email verification code (register/login/bind). For bind,
  /// the session token is attached only when the target server matches
  /// the logged-in account origin (same guard as payment calls).
  pub async fn account_send_email_code(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
    email: String,
    purpose: String,
  ) -> Result<crate::self_hosted_sync::EmailCodeResult, String> {
    let (url, token) = self.resolve_pay_credentials(server_url).await?;
    let is_bind = purpose.trim().eq_ignore_ascii_case("bind");
    if is_bind && token.trim().is_empty() {
      return Err("请先登录智能组织引擎账号".to_string());
    }
    crate::self_hosted_sync::send_email_code(
      app,
      &url,
      &email,
      &purpose,
      if is_bind { Some(token.as_str()) } else { None },
    )
    .await
  }

  /// Bind an email to the logged-in account (legacy accounts without a
  /// bound email). Never blocks other functionality on failure.
  pub async fn account_bind_email(
    &self,
    app: &AppHandle,
    email: String,
    code: String,
  ) -> Result<ManagerSnapshot, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let profile = crate::self_hosted_sync::bind_email(app, &url, &token, &email, &code).await?;
    let snap = {
      let mut locked = self.inner.lock().await;
      if let Some(bound) = profile.email.clone() {
        locked.store.cloud_account.email = bound;
      }
      if let Some(nickname) = profile.nickname.clone() {
        locked.store.cloud_account.nickname = nickname;
      }
      if let Some(bindings) = profile.bindings.clone() {
        locked.store.cloud_account.bindings = bindings;
      }
      if profile.has_password.is_some() {
        locked.store.cloud_account.has_password = profile.has_password;
      }
      if profile.email_bound.is_some() {
        locked.store.cloud_account.email_bound = profile.email_bound;
      }
      if !profile.username.trim().is_empty() {
        locked.store.cloud_account.username = profile.username.clone();
      }
      if !profile.user_id.trim().is_empty() {
        locked.store.cloud_account.user_id = profile.user_id.clone();
      }
      locked.persist_metadata()?;
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }


  /// Apply binding state from a server profile response to the local
  /// session. Only `bindings` / `hasPassword` are taken here: a bind or
  /// unbind response must never switch the signed-in identity, however
  /// the server shapes it. Returns true when anything changed.
  async fn apply_account_bindings(
    &self,
    profile: &crate::self_hosted_sync::SelfHostedProfileResponse,
  ) -> bool {
    if profile.bindings.is_none() && profile.has_password.is_none() {
      return false;
    }
    let mut locked = self.inner.lock().await;
    if !locked.store.cloud_account.is_logged_in() {
      return false;
    }
    if let Some(bindings) = profile.bindings.clone() {
      locked.store.cloud_account.bindings = bindings;
    }
    if profile.has_password.is_some() {
      locked.store.cloud_account.has_password = profile.has_password;
    }
    if profile.email_bound.is_some() {
      locked.store.cloud_account.email_bound = profile.email_bound;
    }
    let _ = locked.persist_metadata();
    true
  }

  /// Bind a third-party identity (Google / GitHub / Microsoft) to the
  /// signed-in account via the browser authorization flow, then refresh
  /// the profile so the user center shows the server-reported state.
  pub async fn account_oauth_bind(
    self: &Arc<Self>,
    app: &AppHandle,
    provider: String,
  ) -> Result<ManagerSnapshot, String> {
    if !matches!(provider.as_str(), "github" | "google" | "microsoft") {
      return Err("不支持的授权绑定方式".to_string());
    }
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let (clean_url, start) =
      crate::self_hosted_sync::oauth_bind_start(app, &url, &token, &provider).await?;
    crate::updater::open_external_url(app, &start.authorize_url).await?;
    let profile =
      crate::self_hosted_sync::oauth_bind_poll(app, &clean_url, &start.poll_token).await?;
    self.apply_account_bindings(&profile).await;
    // Server-reported profile is authoritative; a refresh failure keeps
    // the binding state the poll already delivered.
    let snap = match self.account_refresh_profile(app).await {
      Ok(snap) => snap,
      Err(_) => self.get_snapshot().await,
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// Unbind a third-party identity. When the server answers without a
  /// profile, drop the binding locally and refresh best-effort.
  pub async fn account_oauth_unbind(
    self: &Arc<Self>,
    app: &AppHandle,
    provider: String,
  ) -> Result<ManagerSnapshot, String> {
    if !matches!(provider.as_str(), "github" | "google" | "microsoft") {
      return Err("不支持的授权绑定方式".to_string());
    }
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let profile = crate::self_hosted_sync::oauth_unbind(app, &url, &token, &provider).await?;
    if !self.apply_account_bindings(&profile).await {
      let mut locked = self.inner.lock().await;
      locked
        .store
        .cloud_account
        .bindings
        .retain(|b| b.provider != provider);
      let _ = locked.persist_metadata();
    }
    let snap = match self.account_refresh_profile(app).await {
      Ok(snap) => snap,
      Err(_) => self.get_snapshot().await,
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// Change the account password (or set the first one for OAuth-only
  /// accounts, where `current_password` is empty). The local session
  /// token stays valid; other devices are the server's call.
  pub async fn account_change_password(
    &self,
    app: &AppHandle,
    current_password: String,
    new_password: String,
    email_code: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    if new_password.chars().count() < 8 || new_password.len() > 256 {
      return Err("新密码长度需为 8~256 个字符".to_string());
    }
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let profile = crate::self_hosted_sync::change_password(
      app,
      &url,
      &token,
      &current_password,
      &new_password,
      email_code.as_deref(),
    )
    .await?;
    self.apply_account_bindings(&profile).await;
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.cloud_account.has_password = Some(true);
      let _ = locked.persist_metadata();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  async fn resolve_account_server_and_device(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
  ) -> Result<(String, String), String> {
    let (resolved_url, initial_dev_id) = {
      let mut locked = self.inner.lock().await;
      let prev = locked.store.settings.webdav.sync_device_id.clone();
      let dev_id = locked.store.settings.webdav.ensure_device_id();
      if locked.store.settings.webdav.sync_device_id != prev {
        locked.persist_or_notify(MessageWrites::Unchanged);
      }
      let explicit = server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let url = explicit
        .or_else(crate::self_hosted_sync::official_server_url)
        .or_else(|| {
          let u = locked.store.cloud_account.server_url.trim();
          (!u.is_empty()).then(|| u.to_string())
        })
        .or_else(|| {
          let w = &locked.store.settings.webdav;
          (w.provider == CloudSyncProvider::SelfHosted && !w.url.trim().is_empty())
            .then(|| w.url.trim().to_string())
        })
        .ok_or_else(|| "请先填写服务器地址".to_string())?;
      (url, dev_id)
    };
    let (local_dev_id, _) =
      crate::self_hosted_sync::resolve_stable_device_identity(app, &initial_dev_id).await;
    if local_dev_id != initial_dev_id {
      let mut locked = self.inner.lock().await;
      locked.store.settings.webdav.sync_device_id = local_dev_id.clone();
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    Ok((resolved_url, local_dev_id))
  }

  pub async fn account_oauth_providers(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
  ) -> Result<Vec<String>, String> {
    let url = {
      let locked = self.inner.lock().await;
      server_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
          let u = locked.store.cloud_account.server_url.trim();
          (!u.is_empty()).then(|| u.to_string())
        })
        .or_else(crate::self_hosted_sync::official_server_url)
        .ok_or_else(|| "请先填写服务器地址".to_string())?
    };
    crate::self_hosted_sync::oauth_providers(app, &url).await
  }

  pub async fn account_auth_capabilities(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
  ) -> Result<crate::self_hosted_sync::AuthCapabilities, String> {
    let url = {
      let locked = self.inner.lock().await;
      server_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
          let u = locked.store.cloud_account.server_url.trim();
          (!u.is_empty()).then(|| u.to_string())
        })
        .or_else(crate::self_hosted_sync::official_server_url)
        .ok_or_else(|| "请先填写服务器地址".to_string())?
    };
    crate::self_hosted_sync::auth_capabilities(app, &url).await
  }

  pub async fn account_oauth_login(
    self: &Arc<Self>,
    app: &AppHandle,
    server_url: Option<String>,
    provider: String,
    privacy_consent_version: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    if !matches!(provider.as_str(), "github" | "google" | "microsoft") {
      return Err("不支持的授权登录方式".to_string());
    }
    let (resolved_url, initial_dev_id) = {
      let mut locked = self.inner.lock().await;
      let prev = locked.store.settings.webdav.sync_device_id.clone();
      let dev_id = locked.store.settings.webdav.ensure_device_id();
      if locked.store.settings.webdav.sync_device_id != prev {
        locked.persist_or_notify(MessageWrites::Unchanged);
      }
      let url = server_url
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string)
        .or_else(crate::self_hosted_sync::official_server_url)
        .or_else(|| {
          let u = locked.store.cloud_account.server_url.trim();
          (!u.is_empty()).then(|| u.to_string())
        })
        .ok_or_else(|| "请先填写服务器地址".to_string())?;
      (url, dev_id)
    };
    let (local_dev_id, _) =
      crate::self_hosted_sync::resolve_stable_device_identity(app, &initial_dev_id).await;
    if local_dev_id != initial_dev_id {
      let mut locked = self.inner.lock().await;
      locked.store.settings.webdav.sync_device_id = local_dev_id.clone();
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    let (clean_url, start) = crate::self_hosted_sync::oauth_start(
      app,
      &resolved_url,
      &provider,
      Some(&local_dev_id),
      privacy_consent_version.as_deref(),
    )
    .await?;
    crate::updater::open_external_url(app, &start.authorize_url).await?;
    let auth =
      crate::self_hosted_sync::oauth_poll(app, &clean_url, &start.poll_token).await?;
    self.finish_account_auth(app, clean_url, auth, false).await
  }

  async fn finish_account_auth(
    self: &Arc<Self>,
    app: &AppHandle,
    clean_url: String,
    auth: crate::self_hosted_sync::SelfHostedAuthResult,
    is_register: bool,
  ) -> Result<ManagerSnapshot, String> {
    if auth.restricted {
      // Trial expired: save the restricted session for the payment flow
      // only; do not link sync, pull, or start realtime.
      let snap = {
        let mut locked = self.inner.lock().await;
        // Unknown (unreported) profile state must not overwrite known
        // state for the same account: login responses may omit
        // email/bindings/passwordSet entirely.
        let prev_known = {
          let prev = &locked.store.cloud_account;
          if prev.username == auth.username
            && crate::self_hosted_sync::same_server_origin(&prev.server_url, &clean_url)
          {
            (
              prev.email.clone(),
              prev.nickname.clone(),
              prev.bindings.clone(),
              prev.has_password,
              prev.email_bound,
            )
          } else {
            (String::new(), String::new(), Vec::new(), None, None)
          }
        };
        locked.store.cloud_account = crate::storage::CloudAccountSession {
          server_url: clean_url.clone(),
          user_id: auth.user_id,
          username: auth.username.clone(),
          access_token: auth.access_token,
          device_id: auth.device_id.clone(),
          plan: if !auth.effective_plan.trim().is_empty() {
            auth.effective_plan.clone()
          } else if auth.plan.trim().is_empty() {
            "trial".to_string()
          } else {
            auth.plan.clone()
          },
          plan_expires_at_ms: auth.plan_expires_at_ms,
          trial_expires_at_ms: auth.trial_expires_at_ms,
          paid_at_ms: auth.paid_at_ms,
        paid_until_ms: auth.paid_until_ms,
          max_devices: 0,
          logged_in_at_ms: now_ms(),
          avatar_url: auth.avatar_url.clone().unwrap_or_default(),
          exempt: auth.exempt.unwrap_or(false),
          email: auth.email.clone().unwrap_or(prev_known.0),
          nickname: auth.nickname.clone().unwrap_or(prev_known.1),
          bindings: auth.bindings.clone().unwrap_or(prev_known.2),
          email_bound: auth.email_bound.or(prev_known.4),
        has_password: auth.has_password.or(prev_known.3),
        };
        locked.persist_metadata()?;
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      return Ok(snap);
    }

    let (rt_cfg, should_pull) = {
      let mut locked = self.inner.lock().await;
      let previous_account = locked.store.cloud_account.clone();
      let previous_webdav = locked.store.settings.webdav.clone();
      // Unknown (unreported) profile state must not overwrite known
      // state for the same account: login responses may omit
      // email/bindings/passwordSet entirely.
      let prev_known = {
        let prev = &previous_account;
        if prev.username == auth.username
          && crate::self_hosted_sync::same_server_origin(&prev.server_url, &clean_url)
        {
          (
            prev.email.clone(),
            prev.nickname.clone(),
            prev.bindings.clone(),
            prev.has_password,
            prev.email_bound,
          )
        } else {
          (String::new(), String::new(), Vec::new(), None, None)
        }
      };
      locked.store.cloud_account = crate::storage::CloudAccountSession {
        server_url: clean_url.clone(),
        user_id: auth.user_id,
        username: auth.username.clone(),
        access_token: auth.access_token.clone(),
        device_id: auth.device_id.clone(),
        plan: if !auth.effective_plan.trim().is_empty() {
          auth.effective_plan.clone()
        } else if auth.plan.trim().is_empty() {
          "free".to_string()
        } else {
          auth.plan.clone()
        },
        plan_expires_at_ms: auth.plan_expires_at_ms,
        trial_expires_at_ms: auth.trial_expires_at_ms,
        paid_at_ms: auth.paid_at_ms,
        paid_until_ms: auth.paid_until_ms,
        max_devices: 0,
        logged_in_at_ms: now_ms(),
        avatar_url: auth.avatar_url.clone().unwrap_or_default(),
        exempt: auth.exempt.unwrap_or(false),
        email: auth.email.clone().unwrap_or(prev_known.0),
        nickname: auth.nickname.clone().unwrap_or(prev_known.1),
        bindings: auth.bindings.clone().unwrap_or(prev_known.2),
        email_bound: auth.email_bound.or(prev_known.4),
        has_password: auth.has_password.or(prev_known.3),
      };

      let (can_link_webdav, identity_changed) = {
        let w = &locked.store.settings.webdav;
        let same_origin = w.provider == CloudSyncProvider::SelfHosted
          && crate::self_hosted_sync::same_server_origin(&w.url, &clean_url);
        let has_active_other_sync = !w.url.trim().is_empty()
          && !same_origin
          && (!w.auth_token.trim().is_empty()
            || !w.password.trim().is_empty()
            || w.auto_sync_enabled);
        let can_link = !has_active_other_sync;
        let changed = w.provider != CloudSyncProvider::SelfHosted
          || !same_origin
          || w.username.trim() != auth.username;
        (can_link, changed)
      };
      let mut synced_cfg = None;
      let mut pull = false;
      if can_link_webdav {
        if identity_changed {
          locked.remote_hosts.clear();
        }
        let w = &mut locked.store.settings.webdav;
        w.provider = CloudSyncProvider::SelfHosted;
        w.url = clean_url.clone();
        w.username = auth.username.clone();
        w.password.clear();
        w.auth_token = auth.access_token.clone();
        w.sync_device_id = auth.device_id.clone();
        if identity_changed {
          w.auto_sync_enabled = false;
          w.sync_passphrase.clear();
          w.sync_events_cursor = 0;
          w.last_remote_exported_at_ms = 0;
        }
        w.last_sync_status = if is_register {
          format!("已注册并登录账号 {}", auth.username)
        } else {
          format!("已登录账号 {}", auth.username)
        };
        if w.auto_sync_enabled && w.sync_passphrase.trim().chars().count() >= 4 {
          synced_cfg = Some(w.clone());
          pull = true;
        }
      }

      if let Err(err) = locked.persist_metadata() {
        locked.store.cloud_account = previous_account;
        locked.store.settings.webdav = previous_webdav;
        return Err(err);
      }
      (synced_cfg, pull)
    };

    if should_pull {
      self.run_cloud_auto_pull(app, false).await;
      let _ = self.self_hosted_sync_pull_events_internal(app).await;
    }
    if let Some(cfg) = rt_cfg {
      self
        .self_hosted_rt
        .sync_with_config(Arc::clone(self), app.clone(), cfg);
    }

    let snap = self.get_snapshot().await;
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn account_list_devices(
    &self,
    app: &AppHandle,
  ) -> Result<crate::self_hosted_sync::SelfHostedDevicesResponse, String> {
    let (url, token, dev_id) = self.resolve_logged_account_credentials().await?;
    let mut resp = match crate::self_hosted_sync::list_devices_with_profile(app, &url, &token).await {
      Ok(r) => r,
      Err(err) => {
        if err.starts_with(crate::self_hosted_sync::COMMERCE_ERROR_PREFIX) {
          // Trial expired / account disabled: keep the session (payment
          // flow needs it), refresh plan info from the error body.
          let body = err
            .splitn(3, ':')
            .nth(2)
            .unwrap_or("")
            .to_string();
          let mut locked = self.inner.lock().await;
          if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
            let plan = ["effectivePlan", "plan"]
              .iter()
              .find_map(|k| {
                val.get(*k)
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|p| !p.is_empty())
                  .map(ToString::to_string)
              });
            if let Some(exempt) = val.get("exempt").and_then(|v| v.as_bool()) {
              locked.store.cloud_account.exempt = exempt;
            }
            if let Some(plan) = plan {
              locked.store.cloud_account.plan = plan;
            } else if err.contains(":trial_expired:") {
              locked.store.cloud_account.plan = "trial".to_string();
            }
            let trial_ms = crate::self_hosted_sync::parse_time_value_ms(
              val.get("trialExpiresAt").or_else(|| val.get("trialExpiresAtMs")),
            );
            if trial_ms > 0 {
              locked.store.cloud_account.trial_expires_at_ms = trial_ms;
            }
          }
          let _ = locked.persist_metadata();
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          return Err(err);
        }
        if err.contains("已失效") {
          let mut locked = self.inner.lock().await;
          locked.store.cloud_account = crate::storage::CloudAccountSession::default();
          locked.store.settings.webdav.auth_token.clear();
          let _ = locked.persist_metadata();
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
        }
        return Err(err);
      }
    };
    let snap = {
      let mut locked = self.inner.lock().await;
      if !locked.store.cloud_account.is_logged_in() {
        locked.store.cloud_account.server_url = url;
        locked.store.cloud_account.access_token = token;
        locked.store.cloud_account.device_id = dev_id;
        locked.store.cloud_account.logged_in_at_ms = now_ms();
      }
      if !resp.username.trim().is_empty() {
        locked.store.cloud_account.username = resp.username.clone();
      }
      // Devices response may omit entitlement fields entirely; only
      // overwrite stored values the server actually sent.
      let resp_plan = if !resp.effective_plan.trim().is_empty() {
        resp.effective_plan.clone()
      } else {
        resp.plan.clone()
      };
      if !resp_plan.trim().is_empty() {
        locked.store.cloud_account.plan = resp_plan.clone();
      }
      if let Some(exempt) = resp.exempt {
        locked.store.cloud_account.exempt = exempt;
      }
      if resp.plan_expires_at_ms > 0 {
        locked.store.cloud_account.plan_expires_at_ms = resp.plan_expires_at_ms;
      }
      if resp.trial_expires_at_ms > 0
        || (resp_plan.trim().eq_ignore_ascii_case("buyout") || resp_plan.trim().eq_ignore_ascii_case("paid"))
        || resp.exempt == Some(true)
      {
        locked.store.cloud_account.trial_expires_at_ms = resp.trial_expires_at_ms;
      }
      if resp.paid_at_ms > 0 {
        locked.store.cloud_account.paid_at_ms = resp.paid_at_ms;
      }
      if resp.paid_until_ms > 0 {
        locked.store.cloud_account.paid_until_ms = resp.paid_until_ms;
        locked.store.cloud_account.plan_expires_at_ms = resp.paid_until_ms;
      }
      if resp.max_devices > 0 {
        locked.store.cloud_account.max_devices = resp.max_devices;
      } else {
        resp.max_devices = locked.store.cloud_account.max_devices;
      }
      locked.store.cloud_account.avatar_url =
        resp.avatar_url.clone().unwrap_or_default();
      if let Some(email) = resp.email.clone() {
        locked.store.cloud_account.email = email;
      }
      if let Some(nickname) = resp.nickname.clone() {
        locked.store.cloud_account.nickname = nickname;
      }
      if let Some(bindings) = resp.bindings.clone() {
        locked.store.cloud_account.bindings = bindings;
      }
      if resp.has_password.is_some() {
        locked.store.cloud_account.has_password = resp.has_password;
      }
      if resp.email_bound.is_some() {
        locked.store.cloud_account.email_bound = resp.email_bound;
      }
      let _ = locked.persist_metadata();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(resp)
  }

  pub async fn account_refresh_profile(
    &self,
    app: &AppHandle,
  ) -> Result<ManagerSnapshot, String> {
    let is_logged = {
      let locked = self.inner.lock().await;
      locked.store.cloud_account.is_logged_in()
        || (locked.store.settings.webdav.provider == CloudSyncProvider::SelfHosted
          && !locked.store.settings.webdav.url.trim().is_empty()
          && !locked.store.settings.webdav.auth_token.trim().is_empty())
    };
    if !is_logged {
      return Ok(self.get_snapshot().await);
    }
    // Prefer the profile endpoint (plan / trial / buyout state); older
    // servers without it fall back to the devices call as before.
    if let Ok((url, token, _dev_id)) = self.resolve_logged_account_credentials().await {
      match crate::self_hosted_sync::fetch_profile(app, &url, &token).await {
        Ok(profile) => {
          let snap = {
            let mut locked = self.inner.lock().await;
            if !profile.username.trim().is_empty() {
              locked.store.cloud_account.username = profile.username.clone();
            }
            if !profile.user_id.trim().is_empty() {
              locked.store.cloud_account.user_id = profile.user_id.clone();
            }
            let profile_plan = if !profile.effective_plan.trim().is_empty() {
              profile.effective_plan.clone()
            } else {
              profile.plan.clone()
            };
            if !profile_plan.trim().is_empty() {
              locked.store.cloud_account.plan = profile_plan.clone();
            }
            if let Some(exempt) = profile.exempt {
              locked.store.cloud_account.exempt = exempt;
            }
            if profile.plan_expires_at_ms > 0 {
              locked.store.cloud_account.plan_expires_at_ms = profile.plan_expires_at_ms;
            }
            if profile.trial_expires_at_ms > 0
              || (profile_plan.trim().eq_ignore_ascii_case("buyout") || profile_plan.trim().eq_ignore_ascii_case("paid"))
              || profile.exempt == Some(true)
            {
              locked.store.cloud_account.trial_expires_at_ms = profile.trial_expires_at_ms;
            }
            if profile.paid_at_ms > 0 {
              locked.store.cloud_account.paid_at_ms = profile.paid_at_ms;
            }
            if profile.paid_until_ms > 0 {
              locked.store.cloud_account.paid_until_ms = profile.paid_until_ms;
              locked.store.cloud_account.plan_expires_at_ms = profile.paid_until_ms;
            }
            if profile.max_devices > 0 {
              locked.store.cloud_account.max_devices = profile.max_devices;
            }
            // Profile returns avatarUrl:null after deletion on another
            // device; mirror it instead of keeping a stale cache.
            locked.store.cloud_account.avatar_url =
              profile.avatar_url.clone().unwrap_or_default();
            if let Some(email) = profile.email.clone() {
              locked.store.cloud_account.email = email;
            }
            if let Some(nickname) = profile.nickname.clone() {
              locked.store.cloud_account.nickname = nickname;
            }
            if let Some(bindings) = profile.bindings.clone() {
              locked.store.cloud_account.bindings = bindings;
            }
            if profile.has_password.is_some() {
              locked.store.cloud_account.has_password = profile.has_password;
            }
            if profile.email_bound.is_some() {
              locked.store.cloud_account.email_bound = profile.email_bound;
            }
            let _ = locked.persist_metadata();
            Self::snapshot_from_locked(&locked)
          };
          self.emit_snapshot(app, &snap);
          return Ok(snap);
        }
        Err(err)
          if err.starts_with(crate::self_hosted_sync::COMMERCE_ERROR_PREFIX)
            || err.contains("已失效") =>
        {
          // Route through devices handling so session/plan state updates
          // exactly as before, then surface the error.
          let _ = self.account_list_devices(app).await;
          return Err(err);
        }
        Err(_) => {}
      }
    }
    let _ = self.account_list_devices(app).await?;
    Ok(self.get_snapshot().await)
  }

  /// Resolve (server_url, token) for payment calls. The token is only
  /// attached when the target server matches the logged-in account (or
  /// the configured self-hosted sync) origin, so an explicit serverUrl
  /// can never exfiltrate the session token to another host.
  async fn resolve_pay_credentials(
    &self,
    server_url: Option<String>,
  ) -> Result<(String, String), String> {
    let locked = self.inner.lock().await;
    let acct = &locked.store.cloud_account;
    let w = &locked.store.settings.webdav;
    let explicit = server_url
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty())
      .map(ToString::to_string);
    let url = explicit
      .clone()
      .or_else(|| {
        if acct.is_logged_in() {
          Some(acct.server_url.clone())
        } else if w.provider == CloudSyncProvider::SelfHosted && !w.url.trim().is_empty() {
          Some(w.url.clone())
        } else {
          crate::self_hosted_sync::official_server_url()
        }
      })
      .ok_or_else(|| "请先填写服务器地址".to_string())?;
    let token = if acct.is_logged_in()
      && crate::self_hosted_sync::same_server_origin(&acct.server_url, &url)
    {
      acct.access_token.clone()
    } else if w.provider == CloudSyncProvider::SelfHosted
      && !w.auth_token.trim().is_empty()
      && crate::self_hosted_sync::same_server_origin(&w.url, &url)
    {
      w.auth_token.clone()
    } else {
      String::new()
    };
    Ok((url, token))
  }

  pub async fn pay_config(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
  ) -> Result<crate::self_hosted_sync::PayConfigInfo, String> {
    let (url, token) = self.resolve_pay_credentials(server_url).await?;
    crate::self_hosted_sync::pay_config(app, &url, &token).await
  }

  pub async fn check_app_update(
    &self,
    app: &AppHandle,
  ) -> Result<crate::self_hosted_sync::AppVersionInfo, String> {
    // Release info is published only to the commerce server, so update
    // checks always query it directly, regardless of which server the
    // account is logged into (personal / self-hosted instances publish
    // no version info). The endpoint is public; no token is sent.
    let mut info = crate::self_hosted_sync::app_version(
      app,
      crate::self_hosted_sync::COMMERCE_SERVER_URL,
      "",
    )
    .await?;
    // Pick this platform's installer; legacy single link stays fallback.
    let platform_url = if cfg!(target_os = "android") {
      info.download_url_android.trim()
    } else if cfg!(target_os = "windows") {
      info.download_url_windows.trim()
    } else if cfg!(target_os = "macos") {
      info.download_url_macos.trim()
    } else {
      ""
    };
    if !platform_url.is_empty() {
      info.download_url = platform_url.to_string();
    }
    Ok(info)
  }

  pub async fn pay_create_order(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
    method: String,
  ) -> Result<crate::self_hosted_sync::PayOrderInfo, String> {
    let (url, token) = self.resolve_pay_credentials(server_url).await?;
    crate::self_hosted_sync::pay_create_order(app, &url, &token, &method).await
  }

  pub async fn pay_order_status(
    &self,
    app: &AppHandle,
    server_url: Option<String>,
    order_id: String,
  ) -> Result<crate::self_hosted_sync::PayOrderStatusInfo, String> {
    let (url, token) = self.resolve_pay_credentials(server_url).await?;
    crate::self_hosted_sync::pay_order_status(app, &url, &token, &order_id).await
  }

  pub async fn account_upload_avatar(
    &self,
    app: &AppHandle,
    avatar_url: String,
  ) -> Result<ManagerSnapshot, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let saved =
      crate::self_hosted_sync::upload_avatar(app, &url, &token, &avatar_url).await?;
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.cloud_account.avatar_url = saved
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| avatar_url.trim().to_string());
      locked.persist_metadata()?;
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn account_update_nickname(
    &self,
    app: &AppHandle,
    nickname: String,
  ) -> Result<ManagerSnapshot, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let profile =
      crate::self_hosted_sync::update_nickname(app, &url, &token, nickname.trim()).await?;
    let snap = {
      let mut locked = self.inner.lock().await;
      if let Some(saved) = profile.nickname.clone() {
        locked.store.cloud_account.nickname = saved;
      } else {
        locked.store.cloud_account.nickname = nickname.trim().to_string();
      }
      locked.persist_metadata()?;
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn account_submit_feedback(
    &self,
    app: &AppHandle,
    contact: String,
    content: String,
  ) -> Result<(), String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    let client_version = app.package_info().version.to_string();
    crate::self_hosted_sync::submit_feedback(
      app,
      &url,
      &token,
      &contact,
      &content,
      &client_version,
    )
    .await
  }

  /// Mint a one-time web user-center token with the current login
  /// session (cloud account first, self-hosted sync session fallback,
  /// same credential resolution as profile/feedback).
  pub async fn account_web_center_token(
    &self,
    app: &AppHandle,
  ) -> Result<crate::self_hosted_sync::WebCenterTokenResult, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::web_center_token(app, &url, &token).await
  }

  pub async fn account_revoke_device(
    self: &Arc<Self>,
    app: &AppHandle,
    device_id: &str,
  ) -> Result<Vec<crate::self_hosted_sync::SelfHostedDeviceInfo>, String> {
    let (url, token, local_device_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::revoke_device(app, &url, &token, device_id).await?;
    if !local_device_id.is_empty() && device_id.trim() == local_device_id {
      let _ = self.account_logout(app).await;
      return Ok(Vec::new());
    }
    Ok(self.account_list_devices(app).await?.devices)
  }

  pub async fn account_logout(&self, app: &AppHandle) -> Result<ManagerSnapshot, String> {
    let (url, token) = {
      let locked = self.inner.lock().await;
      let acct = &locked.store.cloud_account;
      if acct.is_logged_in() {
        (acct.server_url.clone(), acct.access_token.clone())
      } else {
        let w = &locked.store.settings.webdav;
        (w.url.clone(), w.auth_token.clone())
      }
    };
    if !url.trim().is_empty() && !token.trim().is_empty() {
      let _ = crate::self_hosted_sync::logout(app, &url, &token).await;
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.cloud_account = crate::storage::CloudAccountSession::default();
      let link_matches = !url.trim().is_empty()
        && locked.store.settings.webdav.provider == CloudSyncProvider::SelfHosted
        && crate::self_hosted_sync::same_server_origin(&locked.store.settings.webdav.url, &url);
      if link_matches {
        self.self_hosted_rt.stop();
        locked.store.settings.webdav.auth_token.clear();
        locked.store.settings.webdav.last_sync_status = "已退出账号登录".to_string();
        locked.remote_hosts.clear();
      }
      locked.persist_metadata()?;
      locked.self_hosted_sync_status = self.self_hosted_rt.status();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn account_delete_account(
    &self,
    app: &AppHandle,
    password: String,
  ) -> Result<ManagerSnapshot, String> {
    if password.is_empty() {
      return Err("请输入密码确认注销".to_string());
    }
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::delete_account(app, &url, &token, &password).await?;
    // Server account is gone: clear every local trace of the session the
    // same way logout does (cloud account + linked self-hosted sync
    // token), so the UI falls back to the login form. Local agent
    // accounts and data on this device are untouched.
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.cloud_account = crate::storage::CloudAccountSession::default();
      let link_matches = locked.store.settings.webdav.provider
        == CloudSyncProvider::SelfHosted
        && crate::self_hosted_sync::same_server_origin(
          &locked.store.settings.webdav.url,
          &url,
        );
      if link_matches {
        self.self_hosted_rt.stop();
        locked.store.settings.webdav.auth_token.clear();
        locked.store.settings.webdav.last_sync_status = "账号已注销".to_string();
        locked.remote_hosts.clear();
      }
      locked.persist_metadata()?;
      locked.self_hosted_sync_status = self.self_hosted_rt.status();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  // ---- TOTP two-factor (personal first_only instances only; the
  // status probe reports available=false on commercial instances and
  // the UI then hides the binding entry entirely) ----

  pub async fn account_totp_status(
    &self,
    app: &AppHandle,
  ) -> Result<crate::self_hosted_sync::TotpStatus, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::totp_status(app, &url, &token).await
  }

  pub async fn account_totp_setup(
    &self,
    app: &AppHandle,
  ) -> Result<crate::self_hosted_sync::TotpSetup, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::totp_setup(app, &url, &token).await
  }

  pub async fn account_totp_enable(
    &self,
    app: &AppHandle,
    code: String,
  ) -> Result<crate::self_hosted_sync::TotpStatus, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::totp_enable(app, &url, &token, &code).await
  }

  pub async fn account_totp_disable(
    &self,
    app: &AppHandle,
    password: String,
    code: String,
  ) -> Result<crate::self_hosted_sync::TotpStatus, String> {
    let (url, token, _dev_id) = self.resolve_logged_account_credentials().await?;
    crate::self_hosted_sync::totp_disable(app, &url, &token, &password, &code).await
  }
}

#[cfg(test)]
mod sync_safety_tests {
  use super::*;

  fn msg(id: &str, status: GroupReplyStatus, content: &str) -> GroupChatMessage {
    GroupChatMessage {
      id: id.to_string(),
      role: "assistant".to_string(),
      sender: None,
      sender_name: String::new(),
      content: content.to_string(),
      created_at_ms: 1000,
      status,
      targets: Vec::new(),
      error: None,
      stage_label: None,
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
    }
  }

  #[test]
  fn merge_messages_terminal_state_wins() {
    let mut local = vec![msg("m1", GroupReplyStatus::Streaming, "partial")];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg("m1", GroupReplyStatus::Done, "final answer")],
    );
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].content, "final answer");

    let mut local = vec![msg("m1", GroupReplyStatus::Done, "final")];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg(
        "m1",
        GroupReplyStatus::Streaming,
        "a much longer stale partial stream",
      )],
    );
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].content, "final");

    let mut local = vec![msg("m1", GroupReplyStatus::Error, "")];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg("m1", GroupReplyStatus::Done, "recovered")],
    );
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    let mut local = vec![msg("m1", GroupReplyStatus::Streaming, "x")];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg("m1", GroupReplyStatus::NeedsAuth, "")],
    );
    assert_eq!(local[0].status, GroupReplyStatus::NeedsAuth);
  }

  fn msg_remote(
    id: &str,
    status: GroupReplyStatus,
    content: &str,
    remote_id: Option<&str>,
  ) -> GroupChatMessage {
    let mut message = msg(id, status, content);
    message.remote_id = remote_id.map(str::to_string);
    message
  }

  #[test]
  fn merge_messages_same_remote_id_different_local_ids_collapse() {
    // UUID placeholder (remote_id=R) vs cue-{R} import: one bubble.
    let mut local = vec![msg_remote(
      "uuid-1",
      GroupReplyStatus::Done,
      "final",
      Some("R"),
    )];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote(
        "cue-R",
        GroupReplyStatus::Done,
        "final",
        Some("R"),
      )],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].remote_id.as_deref(), Some("R"));

    // The Done/more complete copy wins regardless of which local id
    // it arrived under; the surviving local id stays stable.
    let mut local = vec![msg_remote(
      "cue-R",
      GroupReplyStatus::Streaming,
      "partial",
      Some("R"),
    )];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote(
        "uuid-1",
        GroupReplyStatus::Done,
        "final answer",
        Some("R"),
      )],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].id, "cue-R");
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].content, "final answer");
    assert_eq!(local[0].remote_id.as_deref(), Some("R"));

    // Duplicates already stored locally heal on the next merge,
    // even with nothing incoming.
    let mut local = vec![
      msg_remote("uuid-1", GroupReplyStatus::Streaming, "partial", Some("R")),
      msg_remote("cue-R", GroupReplyStatus::Done, "final answer", Some("R")),
    ];
    SessionManager::merge_chat_messages(&mut local, Vec::new());
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].content, "final answer");

    // Duplicates inside a single incoming batch also collapse.
    let mut local = Vec::new();
    SessionManager::merge_chat_messages(
      &mut local,
      vec![
        msg_remote("uuid-1", GroupReplyStatus::Done, "final", Some("R")),
        msg_remote("cue-R", GroupReplyStatus::Done, "final", Some("R")),
      ],
    );
    assert_eq!(local.len(), 1);
  }

  #[test]
  fn merge_messages_remote_id_binding_is_never_flushed() {
    // Winning copy without a binding must not flush remote_id.
    let mut local = vec![msg_remote(
      "m1",
      GroupReplyStatus::Streaming,
      "partial",
      Some("R"),
    )];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg("m1", GroupReplyStatus::Done, "final answer")],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].remote_id.as_deref(), Some("R"));

    // Losing copy still donates its binding to the kept copy.
    let mut local = vec![msg("m1", GroupReplyStatus::Done, "final")];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote(
        "m1",
        GroupReplyStatus::Streaming,
        "stale partial",
        Some("R"),
      )],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].content, "final");
    assert_eq!(local[0].remote_id.as_deref(), Some("R"));
  }

  #[test]
  fn merge_messages_unbound_or_distinct_remote_ids_do_not_collapse() {
    // Empty remote_id: identical content stays two messages.
    let mut local = vec![msg("a", GroupReplyStatus::Done, "same")];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg("b", GroupReplyStatus::Done, "same")],
    );
    assert_eq!(local.len(), 2);

    // Blank/whitespace remote_id is still unbound.
    let mut local = vec![msg_remote("a", GroupReplyStatus::Done, "same", Some(""))];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote("b", GroupReplyStatus::Done, "same", Some("  "))],
    );
    assert_eq!(local.len(), 2);

    // Legit repeats: same content, different remote ids.
    let mut local = vec![msg_remote("a", GroupReplyStatus::Done, "same", Some("R1"))];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote("b", GroupReplyStatus::Done, "same", Some("R2"))],
    );
    assert_eq!(local.len(), 2);

    // Same remote_id but different role never merges.
    let mut local = vec![msg_remote("a", GroupReplyStatus::Done, "same", Some("R"))];
    let mut incoming = msg_remote("cue-R", GroupReplyStatus::Done, "same", Some("R"));
    incoming.role = "user".to_string();
    SessionManager::merge_chat_messages(&mut local, vec![incoming]);
    assert_eq!(local.len(), 2);

    // Same remote_id and role but contradictory senders never merge.
    let mut local = vec![msg_remote("a", GroupReplyStatus::Done, "same", Some("R"))];
    local[0].sender = Some(AccountKey {
      provider_id: ProviderId::cue(),
      uuid: "11111111-1111-4111-8111-111111111111".to_string(),
    });
    let mut incoming = msg_remote("cue-R", GroupReplyStatus::Done, "same", Some("R"));
    incoming.sender = Some(AccountKey {
      provider_id: ProviderId::cue(),
      uuid: "22222222-2222-4222-8222-222222222222".to_string(),
    });
    SessionManager::merge_chat_messages(&mut local, vec![incoming]);
    assert_eq!(local.len(), 2);
  }

  #[test]
  fn merge_messages_remote_ids_union_never_flushed() {
    // Local combined bubble carries the full segment set; an
    // old-client copy (no `remoteIds`, stripped on push-back) wins
    // the content merge but must not flush the set.
    let mut local_msg = msg_remote(
      "uuid-1",
      GroupReplyStatus::Streaming,
      "partial",
      Some("seg2"),
    );
    local_msg.absorb_remote_ids(["seg1", "seg2"]);
    let mut local = vec![local_msg];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote(
        "uuid-1",
        GroupReplyStatus::Done,
        "第一段\n\n第二段 final",
        Some("seg2"),
      )],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(
      local[0].remote_ids,
      vec!["seg1".to_string(), "seg2".to_string()]
    );

    // Losing copy donates its segment set to the kept copy.
    let mut incoming = msg_remote("uuid-1", GroupReplyStatus::Streaming, "stale", Some("seg2"));
    incoming.absorb_remote_ids(["seg1", "seg2"]);
    let mut local = vec![msg_remote(
      "uuid-1",
      GroupReplyStatus::Done,
      "final answer",
      Some("seg2"),
    )];
    SessionManager::merge_chat_messages(&mut local, vec![incoming]);
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].content, "final answer");
    assert_eq!(
      local[0].remote_ids,
      vec!["seg1".to_string(), "seg2".to_string()]
    );

    // Per-segment import from another device (cue-{seg1}) unifies
    // with the combined bubble instead of duplicating it.
    let mut combined = msg_remote(
      "uuid-1",
      GroupReplyStatus::Done,
      "第一段\n\n第二段",
      Some("seg2"),
    );
    combined.absorb_remote_ids(["seg1", "seg2"]);
    let mut local = vec![combined];
    SessionManager::merge_chat_messages(
      &mut local,
      vec![msg_remote(
        "cue-seg1",
        GroupReplyStatus::Done,
        "第一段",
        Some("seg1"),
      )],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].id, "uuid-1");
    assert_eq!(
      local[0].remote_ids,
      vec!["seg1".to_string(), "seg2".to_string()]
    );

    // Upsert matching also sees segment ids.
    let messages = local.clone();
    assert_eq!(
      SessionManager::find_direct_message_upsert_index(
        &messages,
        &msg_remote("cue-seg1", GroupReplyStatus::Done, "第一段", Some("seg1")),
      ),
      Some(0)
    );
  }

  #[test]
  fn direct_message_upsert_matches_by_remote_id() {
    let messages = vec![msg_remote(
      "uuid-1",
      GroupReplyStatus::Done,
      "final",
      Some("R"),
    )];
    // cue-{R} upsert updates the UUID placeholder instead of pushing.
    assert_eq!(
      SessionManager::find_direct_message_upsert_index(
        &messages,
        &msg_remote("cue-R", GroupReplyStatus::Done, "final", Some("R")),
      ),
      Some(0)
    );
    // Exact id still matches.
    assert_eq!(
      SessionManager::find_direct_message_upsert_index(
        &messages,
        &msg("uuid-1", GroupReplyStatus::Done, "final"),
      ),
      Some(0)
    );
    // Unbound or differently bound messages push as new.
    assert_eq!(
      SessionManager::find_direct_message_upsert_index(
        &messages,
        &msg("other", GroupReplyStatus::Done, "final"),
      ),
      None
    );
    assert_eq!(
      SessionManager::find_direct_message_upsert_index(
        &messages,
        &msg_remote("other", GroupReplyStatus::Done, "final", Some("R2")),
      ),
      None
    );
    // Same remote_id under a different role does not match.
    let mut wrong_role = msg_remote("cue-R", GroupReplyStatus::Done, "final", Some("R"));
    wrong_role.role = "user".to_string();
    assert_eq!(
      SessionManager::find_direct_message_upsert_index(&messages, &wrong_role),
      None
    );

    // Pre-existing duplicate pair collapses to the complete copy.
    let mut messages = vec![
      msg_remote("uuid-1", GroupReplyStatus::Streaming, "partial", Some("R")),
      msg_remote("cue-R", GroupReplyStatus::Done, "final answer", Some("R")),
      msg_remote("other", GroupReplyStatus::Done, "unrelated", Some("R2")),
    ];
    assert!(SessionManager::collapse_remote_id_duplicates(
      &mut messages,
      "R",
      "assistant"
    ));
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].status, GroupReplyStatus::Done);
    assert_eq!(messages[0].content, "final answer");
    assert_eq!(messages[0].remote_id.as_deref(), Some("R"));
    assert!(!SessionManager::collapse_remote_id_duplicates(
      &mut messages,
      "R",
      "assistant"
    ));
  }

  #[test]
  fn group_tombstone_blocks_old_copy_but_not_recreation() {
    let mut tombstones = Vec::new();
    SessionManager::record_group_tombstone(&mut tombstones, "g1", 2000);
    assert!(SessionManager::group_blocked_by_tombstone(
      &mut tombstones,
      "g1",
      1000
    ));
    assert_eq!(tombstones.len(), 1);
    assert!(!SessionManager::group_blocked_by_tombstone(
      &mut tombstones,
      "g1",
      3000
    ));
    assert!(tombstones.is_empty());

    let mut local = Vec::new();
    SessionManager::merge_group_tombstones(
      &mut local,
      vec![
        crate::storage::GroupChatTombstone {
          id: "g2".to_string(),
          deleted_at_ms: 100,
        },
        crate::storage::GroupChatTombstone {
          id: "g2".to_string(),
          deleted_at_ms: 500,
        },
      ],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].deleted_at_ms, 500);
  }

  #[test]
  fn account_tombstone_blocks_old_copy_but_not_recreation() {
    let muse = ProviderId::muse();
    let uuid = "11111111-1111-4111-8111-111111111111";
    let mut tombstones = Vec::new();
    SessionManager::record_account_tombstone(&mut tombstones, &muse, uuid, 2000);
    // Older copy (created before the deletion) is blocked, tombstone kept.
    assert!(SessionManager::account_blocked_by_tombstone(
      &mut tombstones,
      &muse,
      uuid,
      1000
    ));
    assert_eq!(tombstones.len(), 1);
    // A different provider with the same uuid is not affected.
    assert!(!SessionManager::account_blocked_by_tombstone(
      &mut tombstones,
      &ProviderId::hark(),
      uuid,
      1000
    ));
    assert_eq!(tombstones.len(), 1);
    // Recreation after the deletion wins and clears the tombstone.
    assert!(!SessionManager::account_blocked_by_tombstone(
      &mut tombstones,
      &muse,
      uuid,
      3000
    ));
    assert!(tombstones.is_empty());

    // Merging keeps the newest deletion time per account.
    let mut local = Vec::new();
    SessionManager::merge_account_tombstones(
      &mut local,
      vec![
        crate::storage::DeletedAccountTombstone {
          provider_id: muse.clone(),
          uuid: uuid.to_string(),
          deleted_at_ms: 100,
        },
        crate::storage::DeletedAccountTombstone {
          provider_id: muse.clone(),
          uuid: uuid.to_string(),
          deleted_at_ms: 500,
        },
        crate::storage::DeletedAccountTombstone {
          provider_id: muse.clone(),
          uuid: "not-a-uuid".to_string(),
          deleted_at_ms: 900,
        },
      ],
    );
    assert_eq!(local.len(), 1);
    assert_eq!(local[0].deleted_at_ms, 500);
  }

  #[test]
  fn remote_absent_errors_are_distinguished_from_failures() {
    assert!(SessionManager::is_remote_sync_absent_error(
      "远端尚无备份文件（404）"
    ));
    assert!(SessionManager::is_remote_sync_absent_error(
      "自建同步服务尚无云端快照"
    ));
    assert!(SessionManager::is_remote_sync_absent_error(
      "尚未绑定 GitHub Gist ID，请先从源设备上传或填写已有 Gist ID"
    ));
    assert!(!SessionManager::is_remote_sync_absent_error(
      "从 HTTP 端点拉取失败（HTTP 500）"
    ));
    assert!(!SessionManager::is_remote_sync_absent_error(
      "找不到指定的 GitHub Gist（404）"
    ));
    assert!(!SessionManager::is_remote_sync_absent_error(
      "WebDAV 认证失败，请检查账号或应用密码"
    ));
    assert!(!SessionManager::is_remote_sync_absent_error(
      "远端 WebDAV 备份文件为空"
    ));
  }

  fn muse_receipt(submitted_at_ms: u64) -> crate::storage::MuseReceipt {
    crate::storage::MuseReceipt {
      session_id: "sess-1".to_string(),
      node_id: "node-1".to_string(),
      submitted_at_ms,
      extra: Default::default(),
    }
  }

  fn task(
    task_updated_at_ms: u64,
    submission_cleared_at_ms: u64,
    submission_unconfirmed: bool,
    muse_submitted_at_ms: Option<u64>,
  ) -> Box<GroupReplyTask> {
    Box::new(GroupReplyTask {
      user_msg_id: "u1".to_string(),
      prompt: "prompt".to_string(),
      kind: GroupTaskKind::Reply,
      instruction: None,
      fallback_instruction: None,
      attachment: None,
      dot_receipt: None,
      muse_receipt: muse_submitted_at_ms.map(muse_receipt),
      hark_receipt: None,
      xiaodou_receipt: None,
      cue_receipt: None,
      external_receipt: None,
      gemini_receipt: None,
      submitted_prompt: submission_unconfirmed.then(|| "submitted".to_string()),
      submission_unconfirmed,
      await_dispatch: false,
      commander_round_limit: None,
      has_dispatch: false,
      worker_label: None,
      task_card_id: None,
      task_updated_at_ms,
      submission_cleared_at_ms,
      extra: Default::default(),
    })
  }

  fn msg_task(
    id: &str,
    status: GroupReplyStatus,
    content: &str,
    task: Box<GroupReplyTask>,
  ) -> GroupChatMessage {
    let mut message = msg(id, status, content);
    message.task = Some(task);
    message
  }

  #[test]
  fn abandon_propagates_both_directions_without_resurrecting() {
    // Stale copy: unconfirmed with a receipt submitted at 100.
    let stale = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "partial",
      task(100, 0, true, Some(100)),
    );
    // Abandoning copy: newer stamp, cleared tombstone at 200,
    // flag/prompt/receipt cleared.
    let abandoned = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "partial",
      task(200, 200, false, None),
    );
    for (mut local, incoming) in [
      (stale.clone(), abandoned.clone()),
      (abandoned.clone(), stale.clone()),
    ] {
      SessionManager::merge_message_pair(&mut local, incoming);
      let merged = local.task.as_ref().unwrap();
      assert!(!merged.submission_unconfirmed);
      assert!(merged.submitted_prompt.is_none());
      assert!(merged.muse_receipt.is_none(), "stale receipt must not resurrect");
      assert_eq!(merged.submission_cleared_at_ms, 200);
      assert_eq!(merged.task_updated_at_ms, 200);
    }
    // A legacy zero-stamp receipt is also dead once a tombstone
    // exists, even though it predates stamping entirely.
    let legacy = msg_task("m1", GroupReplyStatus::Error, "partial", task(0, 0, true, Some(0)));
    let mut local = abandoned;
    SessionManager::merge_message_pair(&mut local, legacy);
    let merged = local.task.as_ref().unwrap();
    assert!(!merged.submission_unconfirmed);
    assert!(merged.muse_receipt.is_none());
  }

  #[test]
  fn retry_after_abandon_keeps_new_receipt() {
    let stale = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "partial",
      task(100, 0, true, Some(100)),
    );
    let abandoned = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "partial",
      task(200, 200, false, None),
    );
    // Retry after abandon: newer stamp, tombstone retained, new
    // receipt submitted after the tombstone.
    let mut retry_task = task(300, 200, true, Some(300));
    retry_task.submitted_prompt = Some("retry prompt".to_string());
    let retry = msg_task("m1", GroupReplyStatus::Error, "partial", retry_task);
    for other in [stale, abandoned] {
      for (mut local, incoming) in [(retry.clone(), other.clone()), (other, retry.clone())] {
        SessionManager::merge_message_pair(&mut local, incoming);
        let merged = local.task.as_ref().unwrap();
        assert!(merged.submission_unconfirmed);
        assert_eq!(merged.submitted_prompt.as_deref(), Some("retry prompt"));
        assert_eq!(
          merged.muse_receipt.as_ref().map(|r| r.submitted_at_ms),
          Some(300),
          "post-tombstone receipt survives, pre-tombstone does not"
        );
        assert_eq!(merged.submission_cleared_at_ms, 200);
      }
    }
  }

  #[test]
  fn equal_length_error_keeps_receipt_from_losing_copy() {
    // Same rank, same stamp, same content length: content keeps
    // the deterministic winner, but the receipt still absorbs.
    let mut local = msg_task("m1", GroupReplyStatus::Error, "zzzz", task(100, 0, false, None));
    let incoming = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "aaaa",
      task(100, 0, true, Some(100)),
    );
    SessionManager::merge_message_pair(&mut local, incoming);
    assert_eq!(local.content, "zzzz");
    let merged = local.task.as_ref().unwrap();
    assert!(merged.muse_receipt.is_some());
    assert!(merged.submission_unconfirmed, "equal stamps OR-enrich the flag");
  }

  #[test]
  fn done_empty_absorbs_error_text_but_done_never_downgrades() {
    let done_empty = msg_task("m1", GroupReplyStatus::Done, "", task(100, 0, false, None));
    let mut error_long = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "a much longer partial reply",
      task(50, 0, true, Some(50)),
    );
    error_long.error = Some("stream died".to_string());
    for (mut local, incoming) in [
      (done_empty.clone(), error_long.clone()),
      (error_long.clone(), done_empty.clone()),
    ] {
      SessionManager::merge_message_pair(&mut local, incoming);
      assert_eq!(local.status, GroupReplyStatus::Done);
      assert_eq!(local.content, "a much longer partial reply");
      assert!(local.error.is_none());
      let merged = local.task.as_ref().unwrap();
      assert!(!merged.submission_unconfirmed);
      assert!(merged.muse_receipt.is_none());
      assert!(merged.submitted_prompt.is_none());
      assert_eq!(merged.submission_cleared_at_ms, 100);
    }
    // Done with text keeps its text against a longer Error.
    let mut local = msg_task("m1", GroupReplyStatus::Done, "final", task(100, 0, false, None));
    SessionManager::merge_message_pair(&mut local, error_long);
    assert_eq!(local.status, GroupReplyStatus::Done);
    assert_eq!(local.content, "final");
  }

  #[test]
  fn same_rank_task_stamp_beats_content_length() {
    let mut local = msg_task(
      "m1",
      GroupReplyStatus::Error,
      "old longer partial",
      task(100, 0, true, Some(100)),
    );
    let incoming = msg_task("m1", GroupReplyStatus::Error, "new", task(200, 0, true, Some(200)));
    SessionManager::merge_message_pair(&mut local, incoming);
    assert_eq!(local.content, "new");
    assert_eq!(
      local.task.as_ref().unwrap().muse_receipt.as_ref().map(|r| r.submitted_at_ms),
      Some(200)
    );
  }

  #[test]
  fn legacy_unstamped_copies_or_enrich() {
    let with_receipt = msg_task("m1", GroupReplyStatus::Error, "partial", task(0, 0, true, Some(0)));
    let plain = msg_task("m1", GroupReplyStatus::Error, "partial", task(0, 0, false, None));
    for (mut local, incoming) in [
      (with_receipt.clone(), plain.clone()),
      (plain, with_receipt),
    ] {
      SessionManager::merge_message_pair(&mut local, incoming);
      let merged = local.task.as_ref().unwrap();
      assert!(merged.submission_unconfirmed);
      assert!(merged.muse_receipt.is_some(), "no tombstone: legacy receipt kept");
      assert_eq!(merged.submitted_prompt.as_deref(), Some("submitted"));
    }
  }

  #[test]
  fn task_merge_is_commutative_and_idempotent() {
    let mut a_task = task(100, 0, true, Some(100));
    a_task.extra.insert("fromA".to_string(), serde_json::json!(1));
    a_task.extra.insert("shared".to_string(), serde_json::json!("a"));
    a_task.dot_receipt = Some(crate::protocol_dot::DotFollowupMeta {
      room_id: "room-1".to_string(),
      sent_msg_id: Some("sent-1".to_string()),
      sent_req_id: "req-1".to_string(),
      dot_member_user_ids: ["member-a".to_string()].into_iter().collect(),
      baseline_msg_ids: ["base-a".to_string()].into_iter().collect(),
      initial_remote_ids: vec!["init-b".to_string()],
      asb: None,
      submitted_at_ms: 100,
      extra: Default::default(),
    });
    let mut b_task = task(120, 0, true, None);
    b_task.hark_receipt = Some(crate::storage::HarkReceipt {
      cid: "cid-1".to_string(),
      response_message_id: None,
      idempotency_key: Some("idem-1".to_string()),
      submitted_at_ms: 120,
      before_message_ids: vec!["old-1".to_string()],
      before_message_ids_complete: true,
      observed_message_ids: vec!["obs-1".to_string()],
      submitted_prompt_fingerprint: Some("fp-1".to_string()),
      extra: Default::default(),
    });
    b_task.extra.insert("fromB".to_string(), serde_json::json!(2));
    b_task.extra.insert("shared".to_string(), serde_json::json!("b"));
    b_task.dot_receipt = Some(crate::protocol_dot::DotFollowupMeta {
      room_id: String::new(),
      sent_msg_id: None,
      sent_req_id: String::new(),
      dot_member_user_ids: ["member-b".to_string()].into_iter().collect(),
      baseline_msg_ids: ["base-b".to_string()].into_iter().collect(),
      initial_remote_ids: vec!["init-a".to_string()],
      asb: Some(crate::protocol_dot::DotAsbReceipt {
        thread_id: "thread-1".to_string(),
        client_user_message_id: "client-1".to_string(),
        turn_id: None,
        submitted_at_ms: 120,
        extra: Default::default(),
      }),
      submitted_at_ms: 120,
      extra: Default::default(),
    });
    let a = msg_task("m1", GroupReplyStatus::Error, "partial", a_task);
    let b = msg_task("m1", GroupReplyStatus::Error, "partial", b_task);

    let mut ab = a.clone();
    SessionManager::merge_message_pair(&mut ab, b.clone());
    let mut ba = b.clone();
    SessionManager::merge_message_pair(&mut ba, a.clone());
    assert_eq!(ab, ba, "merge direction must not matter");

    let merged = ab.task.as_ref().unwrap();
    assert!(merged.muse_receipt.is_some());
    assert!(merged.hark_receipt.is_some());
    let hark = merged.hark_receipt.as_ref().unwrap();
    assert_eq!(hark.before_message_ids, vec!["old-1".to_string()]);
    assert!(hark.before_message_ids_complete);
    assert_eq!(hark.observed_message_ids, vec!["obs-1".to_string()]);
    assert_eq!(hark.submitted_prompt_fingerprint.as_deref(), Some("fp-1"));
    let dot = merged.dot_receipt.as_ref().unwrap();
    assert_eq!(dot.room_id, "room-1", "room part unions with ASB part");
    assert!(dot.asb.is_some());
    assert_eq!(dot.dot_member_user_ids.len(), 2);
    assert_eq!(dot.baseline_msg_ids.len(), 2);
    assert_eq!(dot.initial_remote_ids, vec!["init-a".to_string(), "init-b".to_string()]);
    assert_eq!(merged.extra.get("shared"), Some(&serde_json::json!("b")));
    assert!(merged.extra.contains_key("fromA"));
    assert!(merged.extra.contains_key("fromB"));

    // Idempotent: merging either side (or itself) again is a no-op.
    let mut again = ab.clone();
    SessionManager::merge_message_pair(&mut again, b);
    assert_eq!(again, ab);
    let mut itself = ab.clone();
    SessionManager::merge_message_pair(&mut itself, ab.clone());
    assert_eq!(itself, ab);
  }

  #[test]
  fn hark_receipt_merge_never_splices_submissions() {
    // P1-6: different submission stamps win whole; no field is
    // filled from the older submission (Frankenstein receipt).
    let receipt = |cid: &str, submitted: u64| crate::storage::HarkReceipt {
      cid: cid.to_string(),
      response_message_id: Some(format!("resp-{cid}")),
      idempotency_key: Some(format!("idem-{cid}")),
      submitted_at_ms: submitted,
      before_message_ids: vec![format!("before-{cid}")],
      before_message_ids_complete: true,
      observed_message_ids: vec![format!("obs-{cid}")],
      submitted_prompt_fingerprint: Some(format!("fp-{cid}")),
      extra: Default::default(),
    };
    let older = receipt("old", 100);
    let mut newer = receipt("new", 200);
    newer.response_message_id = None;
    newer.submitted_prompt_fingerprint = None;
    for merged in [
      SessionManager::merge_hark_receipt(Some(older.clone()), Some(newer.clone()), 0),
      SessionManager::merge_hark_receipt(Some(newer.clone()), Some(older.clone()), 0),
    ] {
      let merged = merged.unwrap();
      assert_eq!(merged.cid, "new");
      assert_eq!(merged.response_message_id, None, "no fill from older turn");
      assert_eq!(merged.submitted_prompt_fingerprint, None);
      assert_eq!(merged.before_message_ids, vec!["before-new".to_string()]);
      assert_eq!(merged.observed_message_ids, vec!["obs-new".to_string()]);
    }
    // Equal stamps with conflicting identity: one whole winner,
    // commutative, observed ids never unioned across submissions.
    let a = receipt("aaa", 100);
    let b = receipt("bbb", 100);
    let ab = SessionManager::merge_hark_receipt(Some(a.clone()), Some(b.clone()), 0).unwrap();
    let ba = SessionManager::merge_hark_receipt(Some(b), Some(a), 0).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.observed_message_ids.len(), 1);
    // Equal stamps, same submission, complementary anchors merge
    // with a capped observed union.
    let mut a = receipt("same", 100);
    a.before_message_ids = Vec::new();
    a.before_message_ids_complete = false;
    a.observed_message_ids = (0..300).map(|i| format!("obs-{i}")).collect();
    let mut b = receipt("same", 100);
    b.observed_message_ids = vec!["obs-extra".to_string()];
    let merged = SessionManager::merge_hark_receipt(Some(a), Some(b), 0).unwrap();
    assert!(merged.before_message_ids_complete);
    assert_eq!(merged.before_message_ids, vec!["before-same".to_string()]);
    assert!(merged.observed_message_ids.len() <= 256);
  }

  #[test]
  fn unknown_extra_fields_survive_merge() {
    let mut local = msg_task("m1", GroupReplyStatus::Error, "partial", task(100, 0, true, Some(100)));
    local.extra.insert("futureMessageField".to_string(), serde_json::json!({"x": 1}));
    local
      .task
      .as_deref_mut()
      .unwrap()
      .extra
      .insert("futureTaskField".to_string(), serde_json::json!(true));
    let mut incoming = msg_task("m1", GroupReplyStatus::Error, "partial", task(100, 0, true, Some(100)));
    incoming.extra.insert("otherFutureField".to_string(), serde_json::json!("y"));
    incoming
      .task
      .as_deref_mut()
      .unwrap()
      .muse_receipt
      .as_mut()
      .unwrap()
      .extra
      .insert("futureReceiptField".to_string(), serde_json::json!(3));
    SessionManager::merge_message_pair(&mut local, incoming);
    assert!(local.extra.contains_key("futureMessageField"));
    assert!(local.extra.contains_key("otherFutureField"));
    let merged = local.task.as_ref().unwrap();
    assert!(merged.extra.contains_key("futureTaskField"));
    assert!(
      merged
        .muse_receipt
        .as_ref()
        .unwrap()
        .extra
        .contains_key("futureReceiptField")
    );
    // And they serialize back out through the flattened extra.
    let json = serde_json::to_string(&local).unwrap();
    assert!(json.contains("futureMessageField"));
    assert!(json.contains("futureTaskField"));
    assert!(json.contains("futureReceiptField"));
  }

  fn group_record(metadata_updated_at_ms: u64) -> GroupChatRecord {
    GroupChatRecord {
      id: "g1".to_string(),
      name: "group".to_string(),
      members: Vec::new(),
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      metadata_updated_at_ms,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    }
  }


  fn msg_at(id: &str, created_at_ms: u64) -> GroupChatMessage {
    let mut m = msg(id, GroupReplyStatus::Done, id);
    m.created_at_ms = created_at_ms;
    m
  }

  fn card_at(id: &str, created_at_ms: u64) -> GroupTaskCard {
    serde_json::from_value(serde_json::json!({
      "id": id, "title": id,
      "createdAtMs": created_at_ms, "updatedAtMs": created_at_ms,
    }))
    .unwrap()
  }

  #[test]
  fn clear_watermark_blocks_old_bundle_resurrection() {
    // Device A cleared at 2000 and has one post-clear message/card.
    let mut local = group_record(300);
    local.messages_cleared_at_ms = 2000;
    local.messages = vec![msg_at("new", 2500)];
    local.task_cards = vec![card_at("card-new", 2600)];
    // Device B still holds the pre-clear snapshot (older stamp).
    let mut stale = group_record(100);
    stale.messages = vec![msg_at("old", 1000), msg_at("boundary", 2000)];
    stale.task_cards = vec![card_at("card-old", 900)];
    SessionManager::merge_group_record(&mut local, stale);
    assert_eq!(local.messages_cleared_at_ms, 2000);
    assert_eq!(
      local.messages.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
      vec!["new"]
    );
    assert_eq!(
      local.task_cards.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
      vec!["card-new"]
    );
  }

  #[test]
  fn incoming_watermark_prunes_local_even_when_metadata_stale() {
    // Incoming metadata loses LWW (older stamp, different name) but
    // its clear watermark must still prune old local history, and
    // then propagate onward to a third stale device.
    let mut local = group_record(500);
    local.name = "local-name".to_string();
    local.messages = vec![msg_at("old", 1000), msg_at("new", 2500)];
    local.task_cards = vec![card_at("card-old", 900), card_at("card-new", 2600)];
    let mut incoming = group_record(100);
    incoming.name = "stale-name".to_string();
    incoming.messages_cleared_at_ms = 2000;
    assert!(!SessionManager::merge_group_record(&mut local, incoming));
    assert_eq!(local.name, "local-name");
    assert_eq!(local.messages_cleared_at_ms, 2000);
    assert_eq!(
      local.messages.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
      vec!["new"]
    );
    assert_eq!(local.task_cards.len(), 1);
    assert_eq!(local.task_cards[0].id, "card-new");

    // Cross-device propagation: the pruned copy clears a third
    // device that never saw the original clear event.
    let mut third = group_record(600);
    third.messages = vec![msg_at("old", 1000), msg_at("new", 2500)];
    SessionManager::merge_group_record(&mut third, local);
    assert_eq!(third.messages_cleared_at_ms, 2000);
    assert_eq!(
      third.messages.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
      vec!["new"]
    );
  }

  #[test]
  fn post_watermark_messages_from_both_sides_survive() {
    let mut local = group_record(300);
    local.messages_cleared_at_ms = 2000;
    local.messages = vec![msg_at("a-new", 2100)];
    let mut incoming = group_record(300);
    incoming.messages_cleared_at_ms = 2000;
    incoming.messages = vec![msg_at("b-new", 2200), msg_at("b-old", 1500)];
    SessionManager::merge_group_record(&mut local, incoming);
    let ids: Vec<&str> = local.messages.iter().map(|m| m.id.as_str()).collect();
    assert!(ids.contains(&"a-new") && ids.contains(&"b-new"), "{ids:?}");
    assert!(!ids.contains(&"b-old"), "{ids:?}");
  }

  #[test]
  fn clear_watermark_bump_is_monotonic_and_stamps_metadata() {
    let mut g = group_record(100);
    assert_eq!(SessionManager::bump_group_clear_watermark(&mut g, 2000), 2000);
    // Same millisecond / backwards clock still strictly advances.
    assert_eq!(SessionManager::bump_group_clear_watermark(&mut g, 2000), 2001);
    assert_eq!(SessionManager::bump_group_clear_watermark(&mut g, 1500), 2002);
    // Watermark is part of the metadata fingerprint, so a clear
    // stamps the group even when nothing else changed.
    let before = group_record(100);
    let mut cleared = before.clone();
    SessionManager::bump_group_clear_watermark(&mut cleared, 2000);
    assert!(SessionManager::stamp_group_metadata_if_changed(
      &mut cleared, &before, 2000
    ));
    assert!(cleared.metadata_updated_at_ms > 100);
  }

  #[test]
  fn realtime_upsert_blocked_at_or_below_watermark() {
    let mut g = group_record(300);
    g.messages_cleared_at_ms = 2000;
    assert!(SessionManager::group_message_blocked_by_clear_watermark(
      &g,
      &msg_at("old", 1000)
    ));
    assert!(SessionManager::group_message_blocked_by_clear_watermark(
      &g,
      &msg_at("boundary", 2000)
    ));
    assert!(!SessionManager::group_message_blocked_by_clear_watermark(
      &g,
      &msg_at("new", 2001)
    ));
    let never_cleared = group_record(300);
    assert!(!SessionManager::group_message_blocked_by_clear_watermark(
      &never_cleared,
      &msg_at("old", 1000)
    ));
  }

  #[test]
  fn clear_watermark_serde_old_and_new_compat() {
    // Old payload without the field reads as never-cleared.
    let old: GroupChatRecord =
      serde_json::from_str(r#"{"id":"g1","name":"g"}"#).unwrap();
    assert_eq!(old.messages_cleared_at_ms, 0);
    // New payload round-trips through the typed field, not extra.
    let mut g = group_record(300);
    g.messages_cleared_at_ms = 2000;
    let json = serde_json::to_string(&g).unwrap();
    assert!(json.contains("\"messagesClearedAtMs\":2000"), "{json}");
    let back: GroupChatRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(back.messages_cleared_at_ms, 2000);
    assert!(!back.extra.contains_key("messagesClearedAtMs"));
    // Zero watermark stays off the wire (old clients see no change).
    let json0 = serde_json::to_string(&group_record(300)).unwrap();
    assert!(!json0.contains("messagesClearedAtMs"), "{json0}");
  }

  #[test]
  fn group_and_topic_extra_union_rules() {
    // Metadata not applied (stale snapshot): fill-missing only.
    let mut local = group_record(200);
    local.extra.insert("shared".to_string(), serde_json::json!("local"));
    let mut stale = group_record(100);
    stale.extra.insert("shared".to_string(), serde_json::json!("stale"));
    stale.extra.insert("onlyStale".to_string(), serde_json::json!(1));
    assert!(!SessionManager::merge_group_record(&mut local, stale));
    assert_eq!(local.extra.get("shared"), Some(&serde_json::json!("local")));
    assert!(local.extra.contains_key("onlyStale"));

    // Metadata applied (newer snapshot): incoming keys overwrite,
    // local-only keys are retained.
    let mut newer = group_record(300);
    newer.extra.insert("shared".to_string(), serde_json::json!("newer"));
    assert!(SessionManager::merge_group_record(&mut local, newer));
    assert_eq!(local.extra.get("shared"), Some(&serde_json::json!("newer")));
    assert!(local.extra.contains_key("onlyStale"));

    // Archived topic extra: fill-missing only.
    let mut chat = CueDirectChatRecord {
      provider_id: None,
      account_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
      thread_url: None,
      last_remote_event_id: None,
      active_topic_id: None,
      active_topic_title: None,
      archived_topics: vec![DirectChatTopic {
        id: "t1".to_string(),
        title: "topic".to_string(),
        thread_url: None,
        last_remote_event_id: None,
        updated_at_ms: 100,
        messages: Vec::new(),
        extra: [("shared".to_string(), serde_json::json!("local"))]
          .into_iter()
          .collect(),
      }],
      messages: Vec::new(),
      extra: Default::default(),
    };
    SessionManager::merge_chat_topic(
      &mut chat,
      DirectChatTopic {
        id: "t1".to_string(),
        title: "topic".to_string(),
        thread_url: None,
        last_remote_event_id: None,
        updated_at_ms: 200,
        messages: Vec::new(),
        extra: [
          ("shared".to_string(), serde_json::json!("incoming")),
          ("onlyIncoming".to_string(), serde_json::json!(2)),
        ]
        .into_iter()
        .collect(),
      },
    );
    let topic = &chat.archived_topics[0];
    assert_eq!(topic.extra.get("shared"), Some(&serde_json::json!("local")));
    assert!(topic.extra.contains_key("onlyIncoming"));
  }

  #[test]
  fn group_snapshot_normalizes_and_echo_guard_protects_live_stream() {
    // Unconfirmed streaming snapshot copy becomes Error with its
    // content and receipt retained (not Done).
    let mut local = group_record(100);
    let mut incoming = group_record(100);
    incoming.messages = vec![msg_task(
      "m1",
      GroupReplyStatus::Streaming,
      "partial reply",
      task(100, 0, true, Some(100)),
    )];
    SessionManager::merge_group_record(&mut local, incoming);
    assert_eq!(local.messages[0].status, GroupReplyStatus::Error);
    assert_eq!(local.messages[0].content, "partial reply");
    assert!(local.messages[0].task.as_ref().unwrap().submission_unconfirmed);
    assert!(local.messages[0].task.as_ref().unwrap().muse_receipt.is_some());

    // Confirmed streaming snapshot copy with content becomes Done
    // and its task is finalized.
    let mut local = group_record(100);
    let mut incoming = group_record(100);
    incoming.messages = vec![msg_task(
      "m1",
      GroupReplyStatus::Streaming,
      "finished reply",
      task(100, 0, false, Some(100)),
    )];
    SessionManager::merge_group_record(&mut local, incoming);
    assert_eq!(local.messages[0].status, GroupReplyStatus::Done);
    assert!(local.messages[0].task.as_ref().unwrap().muse_receipt.is_none());

    // Echo guard: local live stream, incoming snapshot echo is a
    // prefix of it. The local stream must not be killed, but the
    // receipt still absorbs.
    let mut local = group_record(100);
    local.messages = vec![msg_task(
      "m1",
      GroupReplyStatus::Streaming,
      "hello world, still going",
      task(100, 0, true, None),
    )];
    let mut incoming = group_record(100);
    incoming.messages = vec![msg_task(
      "m1",
      GroupReplyStatus::Streaming,
      "hello world",
      task(100, 0, true, Some(100)),
    )];
    SessionManager::merge_group_record(&mut local, incoming);
    assert_eq!(local.messages[0].status, GroupReplyStatus::Streaming);
    assert_eq!(local.messages[0].content, "hello world, still going");
    assert!(local.messages[0].task.as_ref().unwrap().muse_receipt.is_some());
  }

  #[test]
  fn group_message_upsert_merge_keeps_remote_id() {
    // The upsert path matches by id else remote_id and pair-merges;
    // a winning copy without a binding never flushes remote_id.
    let mut messages = vec![msg_remote("m1", GroupReplyStatus::Streaming, "partial", Some("R"))];
    let incoming = msg("m1", GroupReplyStatus::Done, "final answer");
    let index = SessionManager::find_message_upsert_index(&messages, &incoming).unwrap();
    SessionManager::merge_message_pair(&mut messages[index], incoming);
    assert_eq!(messages[0].id, "m1");
    assert_eq!(messages[0].status, GroupReplyStatus::Done);
    assert_eq!(messages[0].remote_id.as_deref(), Some("R"));

    // Same remote message under a different local id updates the
    // existing bubble instead of pushing a second one.
    let incoming = msg_remote("cue-R", GroupReplyStatus::Done, "final answer", Some("R"));
    assert_eq!(
      SessionManager::find_message_upsert_index(&messages, &incoming),
      Some(0)
    );
    SessionManager::merge_message_pair(&mut messages[0], incoming);
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].id, "m1");
    assert_eq!(messages[0].remote_id.as_deref(), Some("R"));
  }

  fn member(uuid: &str) -> AccountKey {
    AccountKey {
      provider_id: ProviderId::cue(),
      uuid: uuid.to_string(),
    }
  }

  #[test]
  fn group_upsert_duplicate_members_collapse_and_heal_local() {
    // A stale incoming copy must not roll back metadata, but a
    // locally poisoned member list (repeated writer rows) heals.
    let mut local = group_record(100);
    local.members = vec![member("a"), member("a"), member("b")];
    let mut stale = group_record(50);
    stale.members = vec![member("c"), member("c")];
    assert!(!SessionManager::merge_group_record(&mut local, stale));
    assert_eq!(local.members, vec![member("a"), member("b")]);

    // Newer metadata clones members whole (realtime GroupUpsert):
    // duplicates collapse first-wins, matching the bundle member
    // reconcile; roles/skills first-wins, bindings/templates keep
    // the newer stamp, cards keep the later greater-or-equal copy.
    let mut incoming = group_record(200);
    incoming.members = vec![member("b"), member("b"), member("a")];
    incoming.member_roles = vec![
      GroupMemberRole {
        member: member("b"),
        role: "first".to_string(),
        cue_agent_uid: None,
        work_note: String::new(),
        work_note_updated_at_ms: 0,
      },
      GroupMemberRole {
        member: member("b"),
        role: "second".to_string(),
        cue_agent_uid: None,
        work_note: String::new(),
        work_note_updated_at_ms: 0,
      },
    ];
    incoming.thread_bindings = vec![
      GroupThreadBinding {
        member: member("b"),
        thread_url: "old".to_string(),
        updated_at_ms: 100,
      },
      GroupThreadBinding {
        member: member("b"),
        thread_url: "new".to_string(),
        updated_at_ms: 200,
      },
    ];
    incoming.shared_skills = vec![
      GroupSharedSkill {
        id: "s1".to_string(),
        name: "first".to_string(),
        description: String::new(),
        content: String::new(),
        enabled: true,
      },
      GroupSharedSkill {
        id: "s1".to_string(),
        name: "second".to_string(),
        description: String::new(),
        content: String::new(),
        enabled: true,
      },
    ];
    incoming.relay_templates = vec![
      GroupRelayTemplate {
        id: "t1".to_string(),
        name: "old".to_string(),
        description: String::new(),
        steps: Vec::new(),
        created_at_ms: 100,
        updated_at_ms: 100,
      },
      GroupRelayTemplate {
        id: "t1".to_string(),
        name: "new".to_string(),
        description: String::new(),
        steps: Vec::new(),
        created_at_ms: 100,
        updated_at_ms: 200,
      },
    ];
    incoming.task_cards = vec![card_at("card", 100), card_at("card", 200)];
    assert!(SessionManager::merge_group_record(&mut local, incoming));
    assert_eq!(local.members, vec![member("b"), member("a")]);
    assert_eq!(local.member_roles.len(), 1);
    assert_eq!(local.member_roles[0].role, "first");
    assert_eq!(local.thread_bindings.len(), 1);
    assert_eq!(local.thread_bindings[0].thread_url, "new");
    assert_eq!(local.shared_skills.len(), 1);
    assert_eq!(local.shared_skills[0].name, "first");
    assert_eq!(local.relay_templates.len(), 1);
    assert_eq!(local.relay_templates[0].name, "new");
    assert_eq!(local.task_cards.len(), 1);
    assert_eq!(local.task_cards[0].updated_at_ms, 200);
  }

  #[test]
  fn new_incoming_group_dedups_members_and_messages() {
    let mut group = group_record(100);
    group.members = vec![member("a"), member("a"), member("b")];
    group.messages_cleared_at_ms = 500;
    group.messages = vec![
      msg_at("cleared", 400),
      msg("m1", GroupReplyStatus::Streaming, "partial"),
      msg("m1", GroupReplyStatus::Done, "final answer"),
      msg_remote("uuid-1", GroupReplyStatus::Done, "same reply", Some("R")),
      msg_remote("cue-R", GroupReplyStatus::Done, "same reply", Some("R")),
    ];
    SessionManager::normalize_new_incoming_group(&mut group);
    assert_eq!(group.members, vec![member("a"), member("b")]);
    let ids: Vec<&str> = group.messages.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert!(!ids.contains(&"cleared"));
    let m1 = group.messages.iter().find(|m| m.id == "m1").unwrap();
    assert_eq!(m1.status, GroupReplyStatus::Done);
    assert_eq!(m1.content, "final answer");
  }

  fn topic(id: &str, messages: Vec<GroupChatMessage>) -> DirectChatTopic {
    DirectChatTopic {
      id: id.to_string(),
      title: id.to_string(),
      thread_url: None,
      last_remote_event_id: None,
      updated_at_ms: 100,
      messages,
      extra: Default::default(),
    }
  }

  fn direct_chat(active_topic_id: Option<&str>) -> CueDirectChatRecord {
    CueDirectChatRecord {
      provider_id: None,
      account_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
      thread_url: None,
      last_remote_event_id: None,
      active_topic_id: active_topic_id.map(str::to_string),
      active_topic_title: None,
      archived_topics: Vec::new(),
      messages: Vec::new(),
      extra: Default::default(),
    }
  }

  #[test]
  fn direct_topics_dedup_new_duplicate_and_active() {
    // New topic with repeated message ids lands de-duplicated.
    let mut chat = direct_chat(Some("t-active"));
    chat.messages = vec![msg_at("m0", 1000)];
    SessionManager::merge_chat_topic(
      &mut chat,
      topic(
        "t1",
        vec![
          msg("m1", GroupReplyStatus::Streaming, "partial"),
          msg("m1", GroupReplyStatus::Done, "final answer"),
        ],
      ),
    );
    assert_eq!(chat.archived_topics.len(), 1);
    assert_eq!(chat.archived_topics[0].messages.len(), 1);
    assert_eq!(chat.archived_topics[0].messages[0].content, "final answer");

    // Duplicate topic id merges instead of pushing a second row.
    SessionManager::merge_chat_topic(&mut chat, topic("t1", vec![msg_at("m2", 2000)]));
    assert_eq!(chat.archived_topics.len(), 1);
    assert_eq!(chat.archived_topics[0].messages.len(), 2);

    // An archived copy of the active topic folds into the active
    // messages (same writer owner), never a second topic row.
    SessionManager::merge_chat_topic(&mut chat, topic("t-active", vec![msg_at("m3", 3000)]));
    assert_eq!(chat.archived_topics.len(), 1);
    let active_ids: Vec<&str> = chat.messages.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(active_ids, vec!["m0", "m3"]);

    // Stored duplicate topics heal without normalizing local
    // in-flight copies.
    let mut poisoned = direct_chat(Some("t-active"));
    poisoned.messages = vec![msg_at("m0", 1000)];
    poisoned.archived_topics = vec![
      topic("t1", vec![msg("m1", GroupReplyStatus::Streaming, "live")]),
      topic("t1", vec![msg_at("m2", 2000)]),
      topic("t-active", vec![msg_at("m3", 3000)]),
    ];
    assert!(SessionManager::dedup_archived_topics(&mut poisoned));
    assert_eq!(poisoned.archived_topics.len(), 1);
    assert_eq!(poisoned.archived_topics[0].messages.len(), 2);
    assert_eq!(
      poisoned.archived_topics[0].messages[0].status,
      GroupReplyStatus::Streaming
    );
    let active_ids: Vec<&str> = poisoned.messages.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(active_ids, vec!["m0", "m3"]);
    assert!(!SessionManager::dedup_archived_topics(&mut poisoned));
  }

  #[test]
  fn proxy_nodes_dedup_first_wins() {
    let node = |id: &str, name: &str| SubscriptionNode {
      id: id.to_string(),
      name: name.to_string(),
      protocol: "ss".to_string(),
      server: "example.com".to_string(),
      port: 443,
      outbound: serde_json::json!({}),
      enabled: true,
    };
    let mut nodes = vec![node("n1", "first"), node("n2", "two"), node("n1", "second")];
    assert!(SessionManager::dedup_proxy_nodes(&mut nodes));
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "first");
    assert_eq!(nodes[1].name, "two");
    assert!(!SessionManager::dedup_proxy_nodes(&mut nodes));
  }

  #[test]
  fn same_id_message_duplicates_heal_on_merge_and_upsert() {
    // Stored same-id duplicates collapse on the next snapshot
    // merge, even with nothing incoming; the complete copy wins.
    let mut local = vec![
      msg("m1", GroupReplyStatus::Streaming, "partial"),
      msg("m1", GroupReplyStatus::Done, "final answer"),
      msg_at("m2", 2000),
    ];
    SessionManager::merge_chat_messages(&mut local, Vec::new());
    assert_eq!(local.len(), 2);
    assert_eq!(local[0].status, GroupReplyStatus::Done);
    assert_eq!(local[0].content, "final answer");

    // The single-message upsert path collapses its own id first.
    let mut messages = vec![
      msg("m1", GroupReplyStatus::Streaming, "partial"),
      msg_at("m2", 2000),
      msg("m1", GroupReplyStatus::Done, "final answer"),
    ];
    assert!(SessionManager::collapse_same_id_duplicates(&mut messages, "m1"));
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].id, "m1");
    assert_eq!(messages[0].content, "final answer");
    assert!(!SessionManager::collapse_same_id_duplicates(&mut messages, "m1"));
    assert!(!SessionManager::collapse_same_id_duplicates(&mut messages, "missing"));
  }

  #[test]
  fn strip_media_keeps_placeholder_metadata_only() {
    use crate::storage::GroupMediaAttachment;
    let mut blobbed = GroupMediaAttachment {
      kind: "image".to_string(),
      url: format!("data:image/png;base64,{}", "A".repeat(100_000)),
      mime_type: Some("image/png".to_string()),
      name: Some("shot.png".to_string()),
      local_path: Some("shot.png".to_string()),
      text_preview: None,
      size_bytes: Some(75_000),
      sync_blob_sha256: Some("abc123".to_string()),
      content_sha256: None,
    };
    let n = SessionManager::strip_blobbed_media_data_url(&mut blobbed);
    assert!(n > 100_000);
    assert!(blobbed.url.is_empty());
    assert_eq!(blobbed.sync_blob_sha256.as_deref(), Some("abc123"));
    assert_eq!(blobbed.local_path.as_deref(), Some("shot.png"));
    assert!(blobbed.content_sha256.is_some());

    // Text-only sync: inline media without blob/local path is
    // stripped too, placeholder metadata filled from the URL.
    let mut inline = blobbed.clone();
    inline.url = "data:image/png;base64,aGVsbG8=".to_string();
    inline.sync_blob_sha256 = None;
    inline.content_sha256 = None;
    inline.size_bytes = None;
    inline.local_path = None;
    assert!(SessionManager::strip_blobbed_media_data_url(&mut inline) > 0);
    assert!(inline.url.is_empty());
    assert_eq!(inline.size_bytes, Some(5));
    assert_eq!(
      inline.content_sha256.as_deref(),
      Some(crate::sync_bundle::sha256_hex_bytes(b"hello").as_str())
    );

    // Remote URLs are text and stay.
    let mut remote = blobbed.clone();
    remote.url = "https://example.com/shot.png".to_string();
    assert_eq!(SessionManager::strip_blobbed_media_data_url(&mut remote), 0);
    assert_eq!(remote.url, "https://example.com/shot.png");
  }

  #[test]
  fn media_placeholder_merge_fills_from_local_original() {
    use crate::storage::GroupMediaAttachment;
    let placeholder = GroupMediaAttachment {
      kind: "image".to_string(),
      url: String::new(),
      mime_type: Some("image/png".to_string()),
      name: Some("shot.png".to_string()),
      local_path: Some("shot.png".to_string()),
      text_preview: None,
      size_bytes: Some(5),
      sync_blob_sha256: None,
      content_sha256: Some(crate::sync_bundle::sha256_hex_bytes(b"hello")),
    };
    let original = GroupMediaAttachment {
      url: "data:image/png;base64,aGVsbG8=".to_string(),
      content_sha256: None,
      ..placeholder.clone()
    };
    assert!(SessionManager::media_attachments_match(&placeholder, &original));
    let mut target = placeholder.clone();
    SessionManager::fill_media_placeholder(&mut target, &original);
    assert_eq!(target.url, original.url);
    // Reverse direction never blanks a real url.
    let mut target2 = original.clone();
    SessionManager::fill_media_placeholder(&mut target2, &placeholder);
    assert_eq!(target2.url, original.url);
    assert!(target2.content_sha256.is_some());
  }

  #[test]
  fn auto_push_backoff_gate_and_classification() {
    // Deterministic: oversize/auth/decrypt; transient: network/409.
    assert!(SessionManager::auto_push_failure_is_deterministic(
      "同步快照约 40.0 MB，超过 32 MB 上限"
    ));
    assert!(SessionManager::auto_push_failure_is_deterministic(
      "上传快照到自建服务失败（HTTP 413）"
    ));
    assert!(SessionManager::auto_push_failure_is_deterministic(
      "云端备份解密失败"
    ));
    // Jackson single-string limit: deterministic oversize, must
    // not fall into the transient 60s retry ladder.
    assert!(SessionManager::auto_push_failure_is_deterministic(
      "String length (20000001) exceeds the maximum length (20000000)"
    ));
    assert!(SessionManager::auto_push_failure_is_deterministic(
      "上传快照失败: com.fasterxml.jackson.core.exc.StreamConstraintsException:        String length (33554433) exceeds the maximum length (20000000)"
    ));
    assert!(!SessionManager::auto_push_failure_is_deterministic(
      "连接云同步服务失败: timed out"
    ));
    assert!(!SessionManager::auto_push_failure_is_deterministic(
      "云端快照已被其他设备更新，请先拉取一次再上传"
    ));
    assert_eq!(SessionManager::auto_push_backoff_delay_secs(0, true), 1800);
    assert_eq!(SessionManager::auto_push_backoff_delay_secs(0, false), 60);
    assert_eq!(SessionManager::auto_push_backoff_delay_secs(3, false), 480);
    assert_eq!(SessionManager::auto_push_backoff_delay_secs(9, false), 1800);
    // Same version blocked until deadline; changed version allowed
    // after the shorter changed-allow point; expired never blocks.
    let until = 1_800_000u64;
    let changed_allow = 300_000u64;
    assert!(SessionManager::auto_push_backoff_blocks(
      10_000, until, changed_allow, 7, 7
    ));
    assert!(SessionManager::auto_push_backoff_blocks(
      10_000, until, changed_allow, 7, 8
    ));
    assert!(!SessionManager::auto_push_backoff_blocks(
      400_000, until, changed_allow, 7, 8
    ));
    assert!(SessionManager::auto_push_backoff_blocks(
      400_000, until, changed_allow, 7, 7
    ));
    assert!(!SessionManager::auto_push_backoff_blocks(
      until, until, changed_allow, 7, 7
    ));
    assert!(!SessionManager::auto_push_backoff_blocks(0, 0, 0, 7, 7));
  }
}
