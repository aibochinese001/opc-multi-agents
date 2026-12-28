use super::*;

/// Merge a newly checkpointed Dot receipt into the stored one.
///
/// While a submission is unconfirmed, a checkpoint must never destroy
/// receipt evidence that a later read-only sync depends on: an empty
/// incoming receipt keeps the stored one, and the room receipt and the
/// ASB receipt (which arrive through different checkpoints) are combined
/// instead of overwriting each other. Only a confirmed/cleared store
/// (`unconfirmed == false`) replaces the receipt wholesale.
pub(super) fn merge_dot_receipt(
    existing: Option<crate::protocol_dot::DotFollowupMeta>,
    incoming: Option<crate::protocol_dot::DotFollowupMeta>,
    unconfirmed: bool,
) -> Option<crate::protocol_dot::DotFollowupMeta> {
    if !unconfirmed {
        return incoming;
    }
    match (existing, incoming) {
        (existing, None) => existing,
        (None, incoming) => incoming,
        (Some(existing), Some(mut incoming)) => {
            let existing_has_room = !existing.room_id.trim().is_empty();
            let incoming_has_room = !incoming.room_id.trim().is_empty();
            if incoming.asb.is_some() && !incoming_has_room && existing_has_room {
                // ASB-only checkpoint landing on a stored room receipt: keep
                // the room fields (incl. sent_msg_id) and attach the ASB
                // receipt so both sync paths stay available.
                let mut merged = existing;
                merged.asb = incoming.asb;
                return Some(merged);
            }
            if !incoming_has_room && incoming.asb.is_none() && existing_has_room {
                // An empty shell receipt must not wipe a stored room receipt.
                return Some(existing);
            }
            if incoming.asb.is_none() && existing.asb.is_some() {
                // Room checkpoint landing on a stored ASB receipt: retain ASB.
                incoming.asb = existing.asb;
            }
            if incoming.sent_msg_id.is_none()
                && existing.sent_msg_id.is_some()
                && (!incoming_has_room || incoming.room_id == existing.room_id)
            {
                incoming.sent_msg_id = existing.sent_msg_id;
            }
            Some(incoming)
        }
    }
}

/// Merge a newly checkpointed Gemini receipt into the stored one,
/// mirroring `merge_dot_receipt`: while a submission is unconfirmed
/// a checkpoint must never destroy receipt evidence a later
/// read-only sync depends on. The pre-send checkpoint may carry an
/// empty shell (no cid yet for a new conversation) and a later
/// checkpoint the cid/rid/rcid from the first streamed frame, so
/// blank incoming ids keep the stored ones. Only a
/// confirmed/cleared store (`unconfirmed == false`) replaces the
/// receipt wholesale.
/// `GeminiReceipt { cid, rid, rcid: Option<String>,
/// submitted_at_ms: i64 }` (storage).
pub(super) fn merge_gemini_receipt(
    existing: Option<crate::storage::GeminiReceipt>,
    incoming: Option<crate::storage::GeminiReceipt>,
    unconfirmed: bool,
) -> Option<crate::storage::GeminiReceipt> {
    if !unconfirmed {
        return incoming;
    }
    match (existing, incoming) {
        (existing, None) => existing,
        (None, incoming) => incoming,
        (Some(existing), Some(mut incoming)) => {
            fn blank(value: &Option<String>) -> bool {
                value.as_deref().is_none_or(|v| v.trim().is_empty())
            }
            if blank(&incoming.cid) {
                incoming.cid = existing.cid;
            }
            if blank(&incoming.rid) {
                incoming.rid = existing.rid;
            }
            if blank(&incoming.rcid) {
                incoming.rcid = existing.rcid;
            }
            if incoming.submitted_at_ms == 0 {
                incoming.submitted_at_ms = existing.submitted_at_ms;
            }
            Some(incoming)
        }
    }
}

/// Which persisted receipt a read-only protocol sync pulls by.
/// Hark and Xiaodou share the sync flow in
/// `sync_hark_xiaodou_group_message_reply`; only the protocol call
/// (and its outcome type) differs per provider.
enum ReceiptSyncKind {
    Hark(crate::storage::HarkReceipt),
    Xiaodou(crate::storage::XiaodouReceipt),
}

/// Provider-neutral outcome of a read-only Hark/Xiaodou history
/// sync, mirroring `MuseHistorySyncOutcome`: `NotReady` surfaces
/// with the `sync_not_ready:` prefix so the frontend auto-retries,
/// `Failed` is a real failure.
enum ReceiptSyncOutcome {
    Completed(crate::protocol_client::ProtocolReply),
    NotReady(String),
    Failed(String),
}

/// Terminal Dot failure decision across the two read-only sync
/// views (ASB receipt turn, room items) of one submission.
/// Returns `(plain reason, partial text)` for the real-failure
/// tier: no `sync_not_ready:` prefix, so auto-sync stops and the
/// caller clears the unconfirmed marker + receipt, making the
/// reply manually retryable.
///
/// A terminal signal on either view wins over a completed-looking
/// partial reply on the other (terminal beats complete), but an
/// explicit still-generating view wins over the other view's
/// terminal signal: one segment erroring while the turn is still
/// running must not kill a long task, so that stays
/// `sync_not_ready` until the views agree. No terminal signal on
/// either view returns `None` (ordinary not-ready handling).
fn dot_terminal_failure_decision(
    asb: Option<&crate::protocol_dot::RoomReplySnapshot>,
    room: Option<&crate::protocol_dot::RoomReplySnapshot>,
) -> Option<(String, String)> {
    let mut chosen: Option<(&str, &str)> = None;
    for (snapshot, other) in [(asb, room), (room, asb)] {
        let Some(snapshot) = snapshot else { continue };
        let Some(reason) = snapshot.terminal_failure.as_deref() else {
            continue;
        };
        if other.is_some_and(|other| other.in_progress) {
            continue;
        }
        // Both views terminal: keep the fuller partial text.
        if chosen.is_none_or(|(_, text)| snapshot.text.len() > text.len()) {
            chosen = Some((reason, snapshot.text.as_str()));
        }
    }
    chosen.map(|(reason, partial)| {
        let reason = SessionManager::sync_not_ready_detail(reason)
            .unwrap_or(reason)
            .trim();
        let reason = if reason.is_empty() {
            "Dot 原请求生成失败，可点击重试".to_string()
        } else {
            reason.to_string()
        };
        (reason, partial.to_string())
    })
}

/// Which read-only recovery path an unconfirmed group reply takes,
/// by provider. `recover_unconfirmed_group_reply` is called
/// unconditionally from the retry entry point, so it must dispatch
/// per provider instead of assuming Dot: Muse/Hark/Xiaodou/Cue/Gemini pull
/// by their own persisted receipts, Dot by its room/ASB receipt, and
/// anything else has no receipt recovery at all (the caller then
/// reports the generic do-not-resend guard, never a Dot receipt
/// error for a non-Dot reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnconfirmedRecoverRoute {
    Muse,
    HarkXiaodou,
    Cue,
    Gemini,
    Dot,
    Unsupported,
}

fn unconfirmed_recover_route(provider: &ProviderId) -> UnconfirmedRecoverRoute {
    if provider.is_muse() {
        UnconfirmedRecoverRoute::Muse
    } else if provider.is_hark() || provider.is_xiaodou() {
        UnconfirmedRecoverRoute::HarkXiaodou
    } else if provider.is_cue() {
        UnconfirmedRecoverRoute::Cue
    } else if provider.is_gemini() {
        UnconfirmedRecoverRoute::Gemini
    } else if provider.is_dot() {
        UnconfirmedRecoverRoute::Dot
    } else {
        UnconfirmedRecoverRoute::Unsupported
    }
}

/// In-memory state after a group-reply persist failure. A completed
/// (Done) reply whose persist failed stays Done and is NOT marked
/// submission-unconfirmed: the reply demonstrably arrived, so
/// flagging it 待确认 would invite a sync/resend cycle for a reply
/// already in hand. The failure is surfaced via notice + the false
/// return, and persist is retried (immediately, then via the desktop
/// pending-persist flush). Other statuses keep the previous
/// behaviour: Error, unconfirmed marker exactly as it was.
fn persist_failure_state(
    status: GroupReplyStatus,
    previous_unconfirmed: bool,
) -> (GroupReplyStatus, bool) {
    if status == GroupReplyStatus::Done {
        (GroupReplyStatus::Done, false)
    } else {
        (GroupReplyStatus::Error, previous_unconfirmed)
    }
}

/// Whether a pulled-back group reply may be solidified as Done:
/// the protocol layer must report it complete (`complete`; for Dot
/// that is `!snapshot.in_progress`, for the receipt-history syncs
/// the `Completed` outcome itself is the completeness proof --
/// Muse/Cue/Hark/Xiaodou/Gemini only claim `Completed` after their
/// terminal/settle gates, partial output stays `NotReady`, and
/// their reply types carry no separate complete flag), and a
/// commander reply still awaiting its dispatch block must actually
/// carry a complete one. Callers apply this BEFORE flipping the
/// placeholder to Streaming: a `sync_not_ready` raised after that
/// flip would strand the message in Streaming, which the sync
/// entry points reject as still-generating, deadlocking auto
/// re-pull. Empty text is deliberately not judged here: a
/// media-only reply (empty text, non-empty media) is solidifiable,
/// so callers keep their existing empty-text-and-no-media guard
/// (Dot, which has no media-only completion, checks empty text
/// itself) alongside this one, also before Streaming.
fn group_reply_solidifiable(complete: bool, await_dispatch: bool, text: &str) -> bool {
    complete
        && (!await_dispatch || crate::group_orchestrator::has_complete_dispatch(text))
}

impl SessionManager {
    /// Error contract shared by every group-reply sync path (Muse
    /// protocol history, Dot room poll, desktop WebView scrape):
    /// an error starting with this prefix means the original reply
    /// is not ready to pull back yet (still generating, member busy,
    /// transient read failure) and the frontend may auto-retry the
    /// sync; a plain error is a real failure (not logged in, no
    /// receipt, task gone) that auto-sync cannot fix. Sync is
    /// pull-only: neither form ever resends the original message.
    pub(super) const SYNC_NOT_READY_PREFIX: &'static str = "sync_not_ready:";

    pub(super) fn sync_not_ready_error(detail: impl AsRef<str>) -> String {
        let detail = detail.as_ref();
        if detail.starts_with(Self::SYNC_NOT_READY_PREFIX) {
            detail.to_string()
        } else {
            format!("{}{detail}", Self::SYNC_NOT_READY_PREFIX)
        }
    }

    pub(super) fn is_sync_not_ready_error(error: &str) -> bool {
        error.starts_with(Self::SYNC_NOT_READY_PREFIX)
    }

    /// Detail text of a sync-not-ready error, for callers that
    /// surface the message outside the sync UI (which strips the
    /// prefix itself) and must not leak the raw contract prefix.
    pub(super) fn sync_not_ready_detail(error: &str) -> Option<&str> {
        error.strip_prefix(Self::SYNC_NOT_READY_PREFIX)
    }

    /// Strip the sync-not-ready contract prefix for callers that
    /// surface the error outside the sync UI (which strips it
    /// itself); plain errors pass through unchanged.
    pub(super) fn strip_sync_not_ready_prefix(error: String) -> String {
        Self::sync_not_ready_detail(&error)
            .map(str::to_owned)
            .unwrap_or(error)
    }

    /// Precise definition of a *usable* sync receipt, shared by the
    /// abandon guard and (by alignment) the frontend: a receipt is
    /// usable only when the key id(s) its read-only sync path
    /// actually pulls by are present and non-blank. A receipt object
    /// whose key ids are all blank/missing is an empty shell: it
    /// cannot sync and must not block abandoning. Secondary ids
    /// alone never make a receipt usable.
    /// - Dot: `asb` present, or `room_id` non-blank
    ///   (`sent_msg_id`/`sent_req_id` alone are not usable).
    /// - Muse: `session_id` AND `node_id` both non-blank.
    /// - Hark: `cid` non-blank (`response_message_id` /
    ///   `idempotency_key` alone are not usable).
    /// - Xiaodou: `local_msg_id` non-blank (`conversation_id` /
    ///   `question_id` alone are not usable).
    /// - Cue: `session_uid` AND `user_msg_id` both non-blank.
    /// - Gemini: `cid` non-blank (`rid`/`rcid` alone are not usable;
    ///   see `gemini_receipt_usable`).
    /// - External (API/CLI/brain): never usable — there is no
    ///   read-only sync channel, so an `external_receipt` must
    ///   not block abandoning; it is only cleared by abandon.
    fn hark_receipt_usable(task: &GroupReplyTask) -> bool {
        task.hark_receipt
            .as_ref()
            .is_some_and(|receipt| !receipt.cid.trim().is_empty())
    }

    fn non_hark_usable_sync_receipt(task: &GroupReplyTask) -> bool {
        let dot_usable = task
            .dot_receipt
            .as_ref()
            .is_some_and(|receipt| receipt.asb.is_some() || !receipt.room_id.trim().is_empty());
        let muse_usable = task.muse_receipt.as_ref().is_some_and(|receipt| {
            !receipt.session_id.trim().is_empty() && !receipt.node_id.trim().is_empty()
        });
        let xiaodou_usable = task
            .xiaodou_receipt
            .as_ref()
            .is_some_and(|receipt| !receipt.local_msg_id.trim().is_empty());
        let cue_usable = task.cue_receipt.as_ref().is_some_and(|receipt| {
            !receipt.session_uid.trim().is_empty() && !receipt.user_msg_id.trim().is_empty()
        });
        let gemini_usable = task
            .gemini_receipt
            .as_ref()
            .is_some_and(Self::gemini_receipt_usable);
        dot_usable || muse_usable || xiaodou_usable || cue_usable || gemini_usable
    }

    pub(super) fn task_has_usable_sync_receipt(task: &GroupReplyTask) -> bool {
        Self::hark_receipt_usable(task) || Self::non_hark_usable_sync_receipt(task)
    }

    /// Minimum age of a Hark submission before the user may abandon
    /// waiting despite holding a usable Hark receipt. The live poll
    /// caps at 600s and the frontend auto-sync budget (5 attempts,
    /// ~4 minutes of backoff) runs after it, so by 15 minutes both
    /// are long exhausted; a reply still unverifiable then (anchor
    /// ambiguity, deterministic sync failure, server-side loss)
    /// must not deadlock the message forever. The frontend only
    /// offers the button once its auto-sync budget is exhausted
    /// AND this age is reached, and the confirm modal still
    /// requires manual verification first; this backend age check
    /// is what a direct command call cannot bypass. Scoped to
    /// Hark-only receipts: any other provider's usable receipt
    /// still blocks abandoning outright.
    pub(super) const HARK_ABANDON_MIN_AGE_MS: u64 = 15 * 60 * 1000;

    fn hark_abandon_age_escape(task: &GroupReplyTask, now_ms: u64) -> bool {
        if Self::non_hark_usable_sync_receipt(task) {
            return false;
        }
        task.hark_receipt.as_ref().is_some_and(|receipt| {
            // Legacy receipt with no submission stamp: the task
            // stamp was written at/after the submission checkpoint
            // and only moves forward, so its age is a lower bound
            // on the submission age and cannot open the escape
            // early. Without either stamp the escape stays shut.
            let submitted_at_ms = if receipt.submitted_at_ms > 0 {
                receipt.submitted_at_ms
            } else {
                task.task_updated_at_ms
            };
            !receipt.cid.trim().is_empty()
                && submitted_at_ms > 0
                && now_ms.saturating_sub(submitted_at_ms)
                    >= Self::HARK_ABANDON_MIN_AGE_MS
        })
    }

    /// Guard for abandoning an unconfirmed submission. Pure decision
    /// only; the caller must evaluate it and perform the clear
    /// under the same lock (see `abandon_unconfirmed_group_reply`)
    /// so a concurrent sync/checkpoint cannot slip a usable
    /// receipt in between the check and the clear.
    pub(super) fn abandon_unconfirmed_guard(
        status: GroupReplyStatus,
        task: Option<&GroupReplyTask>,
        confirmed: bool,
        now_ms: u64,
    ) -> Result<(), String> {
        if !confirmed {
            return Err("请先确认放弃该待确认请求".to_string());
        }
        if !matches!(
            status,
            GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
        ) {
            return Err("仅失败或待登录的待确认请求可以放弃".to_string());
        }
        let task = task
            .filter(|task| task.submission_unconfirmed)
            .ok_or_else(|| "该请求不是待确认状态".to_string())?;
        if Self::task_has_usable_sync_receipt(task)
            && !Self::hark_abandon_age_escape(task, now_ms)
        {
            return Err("该请求已有同步回执，请使用同步回复，不能放弃".to_string());
        }
        Ok(())
    }

    /// Full clear for an abandoned unconfirmed submission: the
    /// marker, all receipts (the six provider receipts, empty
    /// shells included so no stale shell survives into a later
    /// retry, plus the external receipt) and the submitted
    /// prompt. Never resends anything.
    pub(super) fn clear_abandoned_unconfirmed_task(task: &mut GroupReplyTask) {
        Self::clear_abandoned_unconfirmed_task_at(task, crate::storage::now_ms());
    }

    pub(super) fn clear_abandoned_unconfirmed_task_at(
        task: &mut GroupReplyTask,
        now_ms: u64,
    ) {
        // Stamp the clear like every other checkpoint clear:
        // without a newer task stamp + tombstone, a stale cloud
        // copy merges the unconfirmed marker and receipt right
        // back (equal-stamp OR / receipt survival), resurrecting
        // the abandoned submission. The stamp must also exceed
        // every cleared receipt's submission stamp so the
        // tombstone actually kills them under clock skew.
        let receipt_stamp = [
            task.dot_receipt.as_ref().map_or(0, |r| r.submitted_at_ms),
            task.muse_receipt.as_ref().map_or(0, |r| r.submitted_at_ms),
            task.hark_receipt.as_ref().map_or(0, |r| r.submitted_at_ms),
            task.xiaodou_receipt
                .as_ref()
                .map_or(0, |r| r.submitted_at_ms),
            task.cue_receipt.as_ref().map_or(0, |r| r.submitted_at_ms),
            task.gemini_receipt
                .as_ref()
                .map_or(0, |r| r.submitted_at_ms.max(0) as u64),
            task.external_receipt
                .as_ref()
                .map_or(0, |r| r.submitted_at_ms),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        let stamp = Self::next_metadata_stamp(
            task.task_updated_at_ms
                .max(task.submission_cleared_at_ms)
                .max(receipt_stamp),
            now_ms,
        );
        task.task_updated_at_ms = stamp;
        task.submission_cleared_at_ms = stamp;
        task.submission_unconfirmed = false;
        task.dot_receipt = None;
        task.muse_receipt = None;
        task.hark_receipt = None;
        task.xiaodou_receipt = None;
        task.cue_receipt = None;
        task.gemini_receipt = None;
        task.external_receipt = None;
        task.submitted_prompt = None;
    }

    /// Whether a NeedsAuth outcome may be resent once with a fresh
    /// cookie header. `submission_unconfirmed` is the 判定依据: it is
    /// persisted at the pre-send checkpoint and cleared only when a
    /// provider definitively rejects the submission (or the reply
    /// completes), so `true` means the original request may already
    /// be running server-side and a whole-turn resend could ask
    /// twice. A pre-submission NeedsAuth leaves it `false` and keeps
    /// the stale-cookie recovery resend.
    pub(super) fn fresh_cookie_resend_allowed(
        already_retried: bool,
        outcome_is_needs_auth: bool,
        submission_unconfirmed: bool,
    ) -> bool {
        !already_retried && outcome_is_needs_auth && !submission_unconfirmed
    }

    /// A Gemini receipt can drive a read-only history sync only once
    /// it carries the conversation id; an empty pre-send shell
    /// (cid still unknown) cannot, so it neither blocks the abandon
    /// escape hatch nor counts as a sync handle.
    pub(super) fn gemini_receipt_usable(receipt: &crate::storage::GeminiReceipt) -> bool {
        receipt
            .cid
            .as_deref()
            .is_some_and(|cid| !cid.trim().is_empty())
    }

    pub(super) async fn group_submission_unconfirmed(&self, group_id: &str, msg_id: &str) -> bool {
        let locked = self.inner.lock().await;
        locked
            .store
            .group_chats
            .iter()
            .find(|group| group.id == group_id)
            .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
            .and_then(|message| message.task.as_ref())
            .is_some_and(|task| task.submission_unconfirmed)
    }

    pub(crate) fn normalize_group_member_key(raw: &AccountKey) -> Option<AccountKey> {
        if raw.provider_id.is_cue() {
            let (base, role) = parse_cue_role_uuid(&raw.uuid)?;
            let uuid = match role {
                Some(uid) => format_cue_role_uuid(&base, &uid),
                None => base,
            };
            Some(AccountKey {
                provider_id: raw.provider_id.clone(),
                uuid,
            })
        } else {
            normalize_uuid(&raw.uuid).map(|uuid| AccountKey {
                provider_id: raw.provider_id.clone(),
                uuid,
            })
        }
    }

    pub(super) fn find_group_member_account_locked<'a>(
        locked: &'a InnerState,
        key: &AccountKey,
    ) -> Option<&'a AccountRecord> {
        let base = base_account_key(key);
        locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == base.provider_id && a.uuid == base.uuid)
    }

    pub(crate) fn resolve_member_alias_locked(
        locked: &InnerState,
        key: &AccountKey,
    ) -> Option<String> {
        if key.provider_id.is_external() {
            locked
                .store
                .external_agents
                .iter()
                .find(|e| e.account_key() == *key)
                .map(|e| e.name.clone())
        } else {
            let acc = Self::find_group_member_account_locked(locked, key)?;
            if let Some(role_uid) = cue_role_uid_from_key(key) {
                if let Some(prof) = acc.cue_agents.iter().find(|p| p.agent_uid == role_uid) {
                    let role_name = prof.name.trim();
                    if !role_name.is_empty() {
                        return Some(format!("{}·{}", role_name, acc.alias.trim()));
                    }
                }
            }
            Some(acc.alias.clone())
        }
    }

    pub(super) fn is_account_group_eligible(acc: &AccountRecord, now: u64) -> bool {
        resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
            && acc.auth_state == AuthState::Authenticated
            && !acc.identity_mismatch
            && acc.cookie_expires_at_ms.is_none_or(|exp| exp > now)
    }

    pub(super) fn normalize_group_members(
        locked: &InnerState,
        raw_members: Vec<AccountKey>,
        allowed_existing: Option<&[AccountKey]>,
    ) -> Result<Vec<AccountKey>, String> {
        let now = now_ms();
        let mut members = Vec::new();
        for raw in raw_members {
            let Some(key) = Self::normalize_group_member_key(&raw) else {
                continue;
            };
            if members.contains(&key) {
                continue;
            }
            if key.provider_id.is_external() {
                if !locked
                    .store
                    .external_agents
                    .iter()
                    .any(|e| e.account_key() == key)
                {
                    return Err("所选 API/CLI 成员不存在或已被移除".to_string());
                }
                members.push(key);
                continue;
            }
            let Some(acc) = Self::find_group_member_account_locked(locked, &key) else {
                return Err("所选账号不存在或已被移除".to_string());
            };
            if acc.auth_state == AuthState::LoggedOut {
                return Err(format!("账号「{}」已退出登录，不能加入群聊", acc.alias));
            }
            let already_member = allowed_existing.is_some_and(|ex| ex.contains(&key));
            if !already_member && !Self::is_account_group_eligible(acc, now) {
                return Err(format!(
                    "账号「{}」尚未完成有效登录（或登录态已过期）",
                    acc.alias
                ));
            }
            if let Some(role_uid) = cue_role_uid_from_key(&key) {
                if !already_member && !acc.cue_agents.iter().any(|p| p.agent_uid == role_uid) {
                    return Err(format!("账号「{}」中未找到所选 Cue 角色", acc.alias));
                }
            }
            members.push(key);
        }

        if members.is_empty() {
            return Err("请至少选择 1 个可用成员".to_string());
        }
        if members.len() > MAX_GROUP_MEMBERS {
            return Err(format!("单个群聊最多支持 {} 个成员", MAX_GROUP_MEMBERS));
        }
        Ok(members)
    }

    pub(super) fn set_group_window_title(app: &AppHandle, group_name: Option<&str>) {
        #[cfg(desktop)]
        if let Some(main_win) = app.get_window("main") {
            let title = match group_name {
                Some(name) if !name.trim().is_empty() => {
                    format!("{APP_TITLE} · 群聊 · {}", name.trim())
                }
                _ => format!("{APP_TITLE} · 群聊"),
            };
            let _ = main_win.set_title(&title);
        }
        #[cfg(not(desktop))]
        let _ = (app, group_name);
    }

    pub(super) fn starts_with_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
        let n_chars: Vec<char> = needle.chars().flat_map(|c| c.to_lowercase()).collect();
        if n_chars.is_empty() {
            return None;
        }
        let mut matched_idx = 0usize;
        for (byte_idx, ch) in haystack.char_indices() {
            for lc in ch.to_lowercase() {
                if matched_idx >= n_chars.len() || lc != n_chars[matched_idx] {
                    return None;
                }
                matched_idx += 1;
            }
            if matched_idx == n_chars.len() {
                return Some(byte_idx + ch.len_utf8());
            }
        }
        None
    }

    pub(super) fn member_mention_provider_tag(provider_id: &ProviderId) -> &'static str {
        if provider_id.is_muse() {
            "Muse"
        } else if provider_id.is_hark() {
            "Hark"
        } else if provider_id.is_cue() {
            "Cue"
        } else if provider_id.is_xiaodou() {
            "小豆"
        } else if provider_id.is_dot() {
            "Dot"
        } else if provider_id.is_api() {
            "API"
        } else if provider_id.is_cli() {
            "CLI"
        } else {
            "AI"
        }
    }

    pub(super) fn build_member_mention_tokens(
        members: &[(AccountKey, String)],
    ) -> Vec<(&AccountKey, String)> {
        let mut out = Vec::with_capacity(members.len() * 5);
        for (k, alias) in members {
            let trimmed = alias.trim();
            if trimmed.is_empty() {
                continue;
            }
            let tag = Self::member_mention_provider_tag(&k.provider_id);
            let short_id: String = k.uuid.chars().take(6).collect();
            if !short_id.is_empty() {
                out.push((k, format!("{trimmed}({tag}#{short_id})")));
                out.push((k, format!("{trimmed}#{short_id}")));
            }
            out.push((k, format!("{trimmed}({tag})")));
            out.push((k, format!("{tag}:{trimmed}")));
            out.push((k, trimmed.to_string()));
        }
        out.sort_by_key(|(_, token)| std::cmp::Reverse(token.chars().count()));
        out
    }

    pub(super) fn format_disambiguated_member_mention_token(
        member: &AccountKey,
        alias: &str,
        members: &[(AccountKey, String)],
    ) -> String {
        let trimmed = alias.trim();
        if trimmed.is_empty() {
            return member.uuid.chars().take(6).collect();
        }
        let alias_count = members
            .iter()
            .filter(|(_, a)| a.trim().eq_ignore_ascii_case(trimmed))
            .count();
        if alias_count <= 1 {
            return trimmed.to_string();
        }
        let tag = Self::member_mention_provider_tag(&member.provider_id);
        let same_provider_alias_count = members
            .iter()
            .filter(|(k, a)| {
                a.trim().eq_ignore_ascii_case(trimmed)
                    && Self::member_mention_provider_tag(&k.provider_id) == tag
            })
            .count();
        if same_provider_alias_count <= 1 {
            format!("{trimmed}({tag})")
        } else {
            let short_id: String = member.uuid.chars().take(6).collect();
            format!("{trimmed}({tag}#{short_id})")
        }
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn parse_at_mentions(
        content: &str,
        members: &[(AccountKey, String)],
    ) -> (bool, Vec<AccountKey>) {
        let sorted_aliases = Self::build_member_mention_tokens(members);

        let mut mentioned = Vec::new();
        for (idx, ch) in content.char_indices() {
            if ch != '@' {
                continue;
            }
            if idx > 0
                && content[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(|prev| prev.is_ascii_alphanumeric())
            {
                continue;
            }
            let after = &content[idx + 1..];
            if let Some((open_ch, close_ch)) = after.chars().next().and_then(|c| match c {
                '「' => Some(('「', '」')),
                '『' => Some(('『', '』')),
                _ => None,
            }) {
                let open_len = open_ch.len_utf8();
                if let Some(close_rel) = after[open_len..].find(close_ch) {
                    let inner = &after[open_len..open_len + close_rel];
                    if !inner.is_empty() && inner.chars().count() <= 80 && !inner.contains('\n') {
                        if inner == "全体成员"
                            || inner == "全体"
                            || inner == "所有人"
                            || inner.eq_ignore_ascii_case("all")
                        {
                            return (true, Vec::new());
                        }
                        for (key, alias) in &sorted_aliases {
                            if inner.eq_ignore_ascii_case(alias) {
                                if !mentioned.contains(*key) {
                                    mentioned.push((*key).clone());
                                }
                                break;
                            }
                        }
                        continue;
                    }
                }
            }
            if after.starts_with("全体成员")
                || after.starts_with("全体")
                || after.starts_with("所有人")
            {
                return (true, Vec::new());
            }
            if let Some(end) = Self::starts_with_ignore_case(after, "all") {
                if !after[end..]
                    .chars()
                    .next()
                    .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_' || next == '-')
                {
                    return (true, Vec::new());
                }
            }
            for (key, alias) in &sorted_aliases {
                if let Some(end) = Self::starts_with_ignore_case(after, alias) {
                    let needs_ascii_boundary = alias
                        .chars()
                        .last()
                        .is_some_and(|c| c.is_ascii_alphanumeric());
                    if needs_ascii_boundary
                        && after[end..]
                            .chars()
                            .next()
                            .is_some_and(|next| next.is_ascii_alphanumeric())
                    {
                        continue;
                    }
                    if !mentioned.contains(*key) {
                        mentioned.push((*key).clone());
                    }
                    break;
                }
            }
        }
        (false, mentioned)
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn strip_routing_mentions(
        content: &str,
        members: &[(AccountKey, String)],
    ) -> String {
        let sorted_aliases: Vec<String> = Self::build_member_mention_tokens(members)
            .into_iter()
            .map(|(_, tok)| tok)
            .collect();

        let mut out = String::with_capacity(content.len());
        let mut cursor = 0usize;
        while cursor < content.len() {
            let rest = &content[cursor..];
            let Some(ch) = rest.chars().next() else {
                break;
            };
            if ch != '@' {
                out.push(ch);
                cursor += ch.len_utf8();
                continue;
            }
            let preceded_by_alnum = cursor > 0
                && content[..cursor]
                    .chars()
                    .next_back()
                    .is_some_and(|prev| prev.is_ascii_alphanumeric());
            if preceded_by_alnum {
                out.push(ch);
                cursor += ch.len_utf8();
                continue;
            }

            let after = &content[cursor + 1..];
            let mut matched_len: Option<usize> = None;
            if let Some((open_ch, close_ch)) = after.chars().next().and_then(|c| match c {
                '「' => Some(('「', '」')),
                '『' => Some(('『', '』')),
                _ => None,
            }) {
                let open_len = open_ch.len_utf8();
                if let Some(close_rel) = after[open_len..].find(close_ch) {
                    let inner = &after[open_len..open_len + close_rel];
                    if !inner.is_empty() && inner.chars().count() <= 80 && !inner.contains('\n') {
                        let is_known = inner == "全体成员"
                            || inner == "所有人"
                            || inner == "全体"
                            || inner.eq_ignore_ascii_case("all")
                            || sorted_aliases
                                .iter()
                                .any(|alias| inner.eq_ignore_ascii_case(alias));
                        if is_known {
                            matched_len = Some(open_len + close_rel + close_ch.len_utf8());
                        }
                    }
                }
            }
            if matched_len.is_none() {
                for kw in ["全体成员", "所有人", "全体"] {
                    if after.starts_with(kw) {
                        matched_len = Some(kw.len());
                        break;
                    }
                }
            }
            if matched_len.is_none() {
                if let Some(end) = Self::starts_with_ignore_case(after, "all") {
                    if !after[end..].chars().next().is_some_and(|next| {
                        next.is_ascii_alphanumeric() || next == '_' || next == '-'
                    }) {
                        matched_len = Some(end);
                    }
                }
            }
            if matched_len.is_none() {
                for alias in &sorted_aliases {
                    if let Some(end) = Self::starts_with_ignore_case(after, alias) {
                        let needs_ascii_boundary = alias
                            .chars()
                            .last()
                            .is_some_and(|c| c.is_ascii_alphanumeric());
                        if needs_ascii_boundary
                            && after[end..]
                                .chars()
                                .next()
                                .is_some_and(|next| next.is_ascii_alphanumeric())
                        {
                            continue;
                        }
                        matched_len = Some(end);
                        break;
                    }
                }
            }

            if let Some(m_len) = matched_len {
                cursor += 1 + m_len;
                while let Some(sep) = content[cursor..].chars().next() {
                    if sep == ' ' || sep == '\t' || sep == '、' {
                        cursor += sep.len_utf8();
                    } else {
                        break;
                    }
                }
            } else {
                out.push(ch);
                cursor += ch.len_utf8();
            }
        }

        let cleaned = out
            .trim_start_matches(|c: char| {
                c.is_whitespace() || matches!(c, '，' | ',' | '、' | '：' | ':')
            })
            .trim()
            .to_string();
        if cleaned.is_empty() {
            content.trim().to_string()
        } else {
            cleaned
        }
    }

    pub(super) fn compute_group_knowledge_fingerprint(
        group: &GroupChatRecord,
        member: &AccountKey,
    ) -> u64 {
        use std::hash::{Hash, Hasher};

        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        group.shared_context.hash(&mut hasher);
        for skill in &group.shared_skills {
            if skill.enabled {
                skill.id.hash(&mut hasher);
                skill.name.hash(&mut hasher);
                skill.content.hash(&mut hasher);
            }
        }
        if let Some(role_entry) = group.member_roles.iter().find(|r| &r.member == member) {
            role_entry.role.hash(&mut hasher);
            role_entry.work_note.hash(&mut hasher);
        }
        hasher.finish()
    }

    pub async fn select_group_chat(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: Option<String>,
    ) -> Result<ManagerSnapshot, String> {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (snap, group_name) = {
            let mut locked = self.inner.lock().await;
            let cleaned_id = group_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let resolved = match cleaned_id {
                Some(ref gid) => {
                    let found = locked
                        .store
                        .group_chats
                        .iter()
                        .find(|g| &g.id == gid)
                        .cloned()
                        .ok_or_else(|| "未找到对应的群聊".to_string())?;
                    Some(found)
                }
                None => locked.store.group_chats.first().cloned(),
            };

            self.hide_foreground_slot(app, next_seq, &mut locked).await;
            locked.notice = None;
            locked.active_group_id = resolved.as_ref().map(|g| g.id.clone());
            #[cfg(desktop)]
            Self::apply_desktop_layout_locked(app, &locked);
            (
                Self::snapshot_from_locked(&locked),
                resolved.map(|g| g.name),
            )
        };

        Self::set_group_window_title(app, group_name.as_deref());
        Ok(snap)
    }

    pub async fn create_group_chat(
        self: &Arc<Self>,
        app: &AppHandle,
        name: String,
        members: Vec<AccountKey>,
    ) -> Result<ManagerSnapshot, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("群聊名称不能为空".to_string());
        }
        if clean_name.chars().count() > 32 {
            return Err("群聊名称不能超过 32 个字".to_string());
        }

        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let (snap, final_name) = {
            let mut locked = self.inner.lock().await;
            let valid_members = Self::normalize_group_members(&locked, members, None)?;
            let record = GroupChatRecord {
                id: Uuid::new_v4().hyphenated().to_string(),
                name: clean_name.to_string(),
                members: valid_members,
                created_at_ms: now_ms(),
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
                metadata_updated_at_ms: now_ms(),
                messages_cleared_at_ms: 0,
                extra: Default::default(),
            };
            let new_id = record.id.clone();
            let group_payload = Self::group_metadata_event_payload(&record);
            locked.store.group_chats.push(record);
            if let Err(err) = locked.persist_metadata() {
                locked.store.group_chats.pop();
                return Err(err);
            }
            self.mark_store_dirty();
            Self::spawn_self_hosted_event_push(
                app,
                &locked.store.settings.webdav,
                &self.self_hosted_rt,
                "group_upsert",
                new_id.clone(),
                group_payload,
            );

            self.hide_foreground_slot(app, next_seq, &mut locked).await;
            locked.active_group_id = Some(new_id);
            locked.notice = None;
            #[cfg(desktop)]
            Self::apply_desktop_layout_locked(app, &locked);
            (Self::snapshot_from_locked(&locked), clean_name.to_string())
        };

        Self::set_group_window_title(app, Some(&final_name));
        Ok(snap)
    }

    pub async fn update_group_chat(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: String,
        name: String,
        members: Vec<AccountKey>,
    ) -> Result<ManagerSnapshot, String> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err("群聊名称不能为空".to_string());
        }
        if clean_name.chars().count() > 32 {
            return Err("群聊名称不能超过 32 个字".to_string());
        }

        let (snap, active_name) = {
            let mut locked = self.inner.lock().await;
            let idx = locked
                .store
                .group_chats
                .iter()
                .position(|g| g.id == group_id)
                .ok_or_else(|| "未找到对应的群聊".to_string())?;
            let existing_members = locked.store.group_chats[idx].members.clone();
            let valid_members =
                Self::normalize_group_members(&locked, members, Some(&existing_members))?;

            let before_group = locked.store.group_chats[idx].clone();
            let prev_name = locked.store.group_chats[idx].name.clone();
            let prev_roles = locked.store.group_chats[idx].member_roles.clone();
            let prev_bindings = locked.store.group_chats[idx].thread_bindings.clone();
            let prev_commander = locked.store.group_chats[idx].commander.clone();
            locked.store.group_chats[idx].name = clean_name.to_string();
            locked.store.group_chats[idx].members = valid_members.clone();
            locked.store.group_chats[idx]
                .member_roles
                .retain(|mr| valid_members.contains(&mr.member));
            locked.store.group_chats[idx]
                .thread_bindings
                .retain(|tb| valid_members.contains(&tb.member));
            if locked.store.group_chats[idx]
                .commander
                .as_ref()
                .is_some_and(|c| !valid_members.contains(c))
            {
                locked.store.group_chats[idx].commander = valid_members.first().cloned();
            }
            let metadata_changed = Self::stamp_group_metadata_if_changed(
                &mut locked.store.group_chats[idx],
                &before_group,
                now_ms(),
            );
            if let Err(err) = locked.persist_metadata() {
                locked.store.group_chats[idx].metadata_updated_at_ms =
                    before_group.metadata_updated_at_ms;
                locked.store.group_chats[idx].name = prev_name;
                locked.store.group_chats[idx].members = existing_members;
                locked.store.group_chats[idx].member_roles = prev_roles;
                locked.store.group_chats[idx].thread_bindings = prev_bindings;
                locked.store.group_chats[idx].commander = prev_commander;
                return Err(err);
            }

            #[cfg(desktop)]
            locked
                .group_context_synced
                .retain(|(gid, k), _| gid != &group_id || valid_members.contains(k));
            locked
                .group_member_context_ids
                .retain(|(gid, k), _| gid != &group_id || valid_members.contains(k));

            if metadata_changed {
                self.mark_store_dirty();
            }
            Self::spawn_self_hosted_event_push(
                app,
                &locked.store.settings.webdav,
                &self.self_hosted_rt,
                "group_upsert",
                group_id.clone(),
                Self::group_metadata_event_payload(&locked.store.group_chats[idx]),
            );

            let is_active = locked.active_group_id.as_deref() == Some(group_id.as_str());
            (
                Self::snapshot_from_locked(&locked),
                if is_active {
                    Some(clean_name.to_string())
                } else {
                    None
                },
            )
        };

        if let Some(active_name) = active_name {
            Self::set_group_window_title(app, Some(&active_name));
        }
        Ok(snap)
    }

    pub async fn update_group_knowledge(
        &self,
        group_id: String,
        shared_context: String,
        shared_skills: Vec<GroupSharedSkill>,
        member_roles: Vec<GroupMemberRole>,
    ) -> Result<ManagerSnapshot, String> {
        let clean_context: String = shared_context.trim().chars().take(8000).collect();

        let mut clean_skills = Vec::new();
        let mut seen_ids = HashSet::new();
        for sk in shared_skills {
            let name: String = sk.name.trim().chars().take(40).collect();
            let content: String = sk.content.trim().chars().take(2000).collect();
            if name.is_empty() || content.is_empty() {
                continue;
            }
            if clean_skills.len() >= 30 {
                return Err("单个群聊最多支持 30 个共享技能".to_string());
            }
            let id = if sk.id.trim().is_empty() || seen_ids.contains(sk.id.trim()) {
                Uuid::new_v4().hyphenated().to_string()
            } else {
                sk.id.trim().to_string()
            };
            seen_ids.insert(id.clone());
            clean_skills.push(GroupSharedSkill {
                id,
                name,
                description: sk.description.trim().chars().take(120).collect(),
                content,
                enabled: sk.enabled,
            });
        }

        let mut locked = self.inner.lock().await;
        let idx = locked
            .store
            .group_chats
            .iter()
            .position(|g| g.id == group_id)
            .ok_or_else(|| "未找到对应的群聊".to_string())?;
        let members = locked.store.group_chats[idx].members.clone();

        let before_group = locked.store.group_chats[idx].clone();
        let prev_ctx = locked.store.group_chats[idx].shared_context.clone();
        let prev_skills = locked.store.group_chats[idx].shared_skills.clone();
        let prev_roles = locked.store.group_chats[idx].member_roles.clone();
        let prev_bindings = locked.store.group_chats[idx].thread_bindings.clone();

        let role_update_ts = now_ms();
        let mut clean_roles: Vec<GroupMemberRole> = Vec::new();
        for mr in member_roles {
            let Some(key) = Self::normalize_group_member_key(&mr.member) else {
                continue;
            };
            let role_str: String = mr.role.trim().chars().take(120).collect();
            let cue_agent_uid = mr
                .cue_agent_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let work_note: String = mr.work_note.trim().chars().take(4000).collect();
            if (role_str.is_empty() && cue_agent_uid.is_none() && work_note.is_empty())
                || !members.contains(&key)
                || clean_roles.iter().any(|existing| existing.member == key)
            {
                continue;
            }
            let prev_entry = prev_roles.iter().find(|p| p.member == key);
            let work_note_updated_at_ms = if work_note.is_empty() {
                0
            } else if prev_entry.map(|p| p.work_note.as_str()) != Some(work_note.as_str()) {
                role_update_ts
            } else {
                prev_entry
                    .map(|p| p.work_note_updated_at_ms)
                    .filter(|t| *t > 0)
                    .unwrap_or(role_update_ts)
            };
            clean_roles.push(GroupMemberRole {
                member: key,
                role: role_str,
                cue_agent_uid,
                work_note,
                work_note_updated_at_ms,
            });
        }
        let mut changed_cue_role_members: HashSet<(ProviderId, String)> = HashSet::new();
        for mr in &clean_roles {
            let prev_uid = prev_roles
                .iter()
                .find(|p| p.member == mr.member)
                .and_then(|p| p.cue_agent_uid.as_deref());
            if mr.cue_agent_uid.as_deref() != prev_uid {
                changed_cue_role_members
                    .insert((mr.member.provider_id.clone(), mr.member.uuid.clone()));
            }
        }
        locked.store.group_chats[idx].shared_context = clean_context;
        locked.store.group_chats[idx].shared_skills = clean_skills;
        locked.store.group_chats[idx].member_roles = clean_roles;
        if !changed_cue_role_members.is_empty() {
            locked.store.group_chats[idx].thread_bindings.retain(|tb| {
                !changed_cue_role_members
                    .contains(&(tb.member.provider_id.clone(), tb.member.uuid.clone()))
            });
        }
        let metadata_changed = Self::stamp_group_metadata_if_changed(
            &mut locked.store.group_chats[idx],
            &before_group,
            now_ms(),
        );
        if let Err(err) = locked.persist_metadata() {
            locked.store.group_chats[idx].metadata_updated_at_ms =
                before_group.metadata_updated_at_ms;
            locked.store.group_chats[idx].shared_context = prev_ctx;
            locked.store.group_chats[idx].shared_skills = prev_skills;
            locked.store.group_chats[idx].member_roles = prev_roles;
            locked.store.group_chats[idx].thread_bindings = prev_bindings;
            return Err(err);
        }
        if metadata_changed {
            self.mark_store_dirty();
        }

        locked
            .group_context_synced
            .retain(|(gid, _), _| gid != &group_id);
        locked
            .group_member_context_ids
            .retain(|(gid, _), _| gid != &group_id);

        Ok(Self::snapshot_from_locked(&locked))
    }

    pub async fn append_group_shared_context(
        &self,
        group_id: String,
        snippet: String,
    ) -> Result<ManagerSnapshot, String> {
        let clean_snippet = snippet.trim();
        if clean_snippet.is_empty() {
            return Err("沉淀内容不能为空".to_string());
        }

        let mut locked = self.inner.lock().await;
        let idx = locked
            .store
            .group_chats
            .iter()
            .position(|g| g.id == group_id)
            .ok_or_else(|| "未找到对应的群聊".to_string())?;

        let before_group = locked.store.group_chats[idx].clone();
        let prev = locked.store.group_chats[idx].shared_context.clone();
        let combined = if prev.trim().is_empty() {
            clean_snippet.to_string()
        } else {
            format!("{}\n\n{}", prev.trim(), clean_snippet)
        };
        let final_ctx: String = if combined.chars().count() > 8000 {
            let skip = combined.chars().count() - 8000;
            combined.chars().skip(skip).collect()
        } else {
            combined
        };

        locked.store.group_chats[idx].shared_context = final_ctx;
        let metadata_changed = Self::stamp_group_metadata_if_changed(
            &mut locked.store.group_chats[idx],
            &before_group,
            now_ms(),
        );
        if let Err(err) = locked.persist_metadata() {
            locked.store.group_chats[idx].metadata_updated_at_ms =
                before_group.metadata_updated_at_ms;
            locked.store.group_chats[idx].shared_context = prev;
            return Err(err);
        }
        if metadata_changed {
            self.mark_store_dirty();
        }

        locked
            .group_context_synced
            .retain(|(gid, _), _| gid != &group_id);
        locked
            .group_member_context_ids
            .retain(|(gid, _), _| gid != &group_id);

        Ok(Self::snapshot_from_locked(&locked))
    }

    pub async fn delete_group_chat(
        &self,
        app: &AppHandle,
        group_id: String,
    ) -> Result<ManagerSnapshot, String> {
        self.bump_group_stop_version(&group_id);
        let (snap, next_title, is_group_view, removed_msgs) = {
            let mut locked = self.inner.lock().await;
            let idx = locked
                .store
                .group_chats
                .iter()
                .position(|g| g.id == group_id)
                .ok_or_else(|| "未找到对应的群聊".to_string())?;
            let removed = locked.store.group_chats.remove(idx);
            // Tombstone so sync bundles from other devices cannot resurrect
            // this group; the realtime GroupDelete event alone is not enough
            // for devices that only sync via snapshot bundles.
            let deleted_at_ms = now_ms();
            let previous_tombstones = locked.store.deleted_group_chats.clone();
            Self::record_group_tombstone(
                &mut locked.store.deleted_group_chats,
                &group_id,
                deleted_at_ms,
            );
            if let Err(err) = locked.persist_metadata() {
                locked.store.group_chats.insert(idx, removed);
                locked.store.deleted_group_chats = previous_tombstones;
                return Err(err);
            }
            let removed_msgs = removed.messages;
            self.mark_store_dirty();
            Self::spawn_self_hosted_event_push(
                app,
                &locked.store.settings.webdav,
                &self.self_hosted_rt,
                "group_delete",
                group_id.clone(),
                crate::self_hosted_sync::SyncEventPayload::GroupDelete {
                    group_id: group_id.clone(),
                    deleted_at_ms,
                },
            );
            #[cfg(desktop)]
            locked
                .group_context_synced
                .retain(|(gid, _), _| gid != &group_id);
            locked
                .group_member_context_ids
                .retain(|(gid, _), _| gid != &group_id);
            let was_active = locked.active_group_id.as_deref() == Some(group_id.as_str());
            if was_active {
                locked.active_group_id = locked.store.group_chats.first().map(|g| g.id.clone());
            }
            let next_name = locked
                .active_group_id
                .as_ref()
                .and_then(|gid| locked.store.group_chats.iter().find(|g| &g.id == gid))
                .map(|g| g.name.clone());
            (
                Self::snapshot_from_locked(&locked),
                next_name,
                was_active,
                removed_msgs,
            )
        };

        if let Ok(mut map) = self.group_webview_interactions.lock() {
            for m in &removed_msgs {
                if let Some(tx) = map.remove(&m.id) {
                    let _ = tx.send(("deny".to_string(), None));
                }
            }
        }
        #[cfg(desktop)]
        for m in &removed_msgs {
            if let Some(ref ap) = m.pending_approval {
                if ap.provider == "desktop" {
                    crate::desktop_tools::resolve_pending_desktop_approval(&ap.approval_id, "deny");
                }
            }
            let _ = crate::desktop_tools::take_group_followup_attachments(&m.id);
        }
        self.cancel_group_cue_watchers_for_group(&group_id);
        self.cancel_group_dot_watchers_for_group(&group_id);
        if is_group_view {
            Self::set_group_window_title(app, next_title.as_deref());
        }
        Ok(snap)
    }

    pub async fn get_computer_use_settings(&self) -> crate::storage::ComputerUseSettings {
        self.inner.lock().await.store.settings.computer_use.clone()
    }

    #[cfg(desktop)]
    pub fn get_local_mcp_status(&self) -> crate::storage::LocalMcpStatus {
        self.local_mcp.status()
    }

    #[cfg(desktop)]
    pub async fn update_local_mcp_server(
        self: &Arc<Self>,
        app: &AppHandle,
        enabled: bool,
        port: u16,
        regenerate_token: bool,
    ) -> Result<(ManagerSnapshot, crate::storage::LocalMcpStatus), String> {
        let enabled = false; // Slim build: local MCP server removed on desktop.
        if port < 1024 {
            return Err("端口号须在 1024 ~ 65535 之间".to_string());
        }
        let (next_cfg, snap) = {
            let mut locked = self.inner.lock().await;
            let mut cfg = locked.store.settings.local_mcp.clone();
            cfg.enabled = enabled;
            cfg.port = port;
            if regenerate_token || cfg.token.trim().is_empty() {
                cfg.token = crate::browser_bridge::generate_bridge_token();
            }
            locked.store.settings.local_mcp = cfg.clone();
            locked.persist_metadata()?;
            self.mark_store_dirty();
            let snap = Self::snapshot_from_locked(&locked);
            (cfg, snap)
        };
        self.emit_snapshot(app, &snap);
        self.local_mcp
            .sync_with_config(Arc::clone(self), next_cfg)
            .await;
        Ok((snap, self.local_mcp.status()))
    }

    #[cfg(desktop)]
    pub fn shutdown_local_services(&self) {
        self.local_mcp.stop();
        crate::platform::shutdown_prevent_sleep();
    }

    #[cfg(desktop)]
    pub async fn upsert_mcp_server(
        self: &Arc<Self>,
        app: &AppHandle,
        mut cfg: crate::storage::McpServerConfig,
    ) -> Result<ManagerSnapshot, String> {
        cfg.id = cfg.id.trim().to_string();
        if cfg.id.is_empty() {
            cfg.id = Uuid::new_v4().hyphenated().to_string();
        }
        cfg.name = cfg.name.trim().to_string();
        if cfg.name.is_empty() {
            return Err("请填写 MCP 名称".to_string());
        }
        cfg.command = cfg.command.trim().to_string();
        cfg.url = cfg.url.trim().to_string();
        cfg.bearer_token = cfg.bearer_token.trim().to_string();
        cfg.args = cfg
            .args
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        match cfg.transport {
            crate::storage::McpTransportKind::Stdio if cfg.command.is_empty() => {
                return Err("Stdio MCP 需要填写启动命令".to_string());
            }
            crate::storage::McpTransportKind::Http => {
                let parsed =
                    url::Url::parse(&cfg.url).map_err(|_| "MCP HTTP URL 格式无效".to_string())?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err("MCP HTTP URL 仅支持 http/https".to_string());
                }
            }
            _ => {}
        }
        let snap = {
            let mut locked = self.inner.lock().await;
            let list = &mut locked.store.settings.mcp_servers;
            if let Some(pos) = list.iter().position(|s| s.id == cfg.id) {
                list[pos] = cfg;
            } else {
                if list.len() >= 30 {
                    return Err("最多添加 30 个 MCP 扩展".to_string());
                }
                list.push(cfg);
            }
            locked.persist_metadata()?;
            self.mark_store_dirty();
            Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        Ok(snap)
    }

    #[cfg(desktop)]
    pub async fn delete_mcp_server(
        self: &Arc<Self>,
        app: &AppHandle,
        id: &str,
    ) -> Result<ManagerSnapshot, String> {
        let snap = {
            let mut locked = self.inner.lock().await;
            locked.store.settings.mcp_servers.retain(|s| s.id != id);
            locked.persist_metadata()?;
            self.mark_store_dirty();
            Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        Ok(snap)
    }

    pub async fn update_computer_use_settings(
        self: &Arc<Self>,
        app: &AppHandle,
        mut next: crate::storage::ComputerUseSettings,
    ) -> Result<ManagerSnapshot, String> {
        next.max_steps = next.max_steps.clamp(0, 100);
        next.app_blocklist = next
            .app_blocklist
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(100)
            .collect();
        next.app_allowlist = next
            .app_allowlist
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .take(100)
            .collect();
        next.local_brain_agent_id = next
            .local_brain_agent_id
            .as_deref()
            .and_then(normalize_uuid);
        next.local_brain_agent_keys =
            crate::storage::normalize_local_brain_agent_keys(&next.local_brain_agent_keys);
        // Slim build: computer control / remote control removed; the local
        // brain agent selection above is core and is preserved.
        #[cfg(desktop)]
        {
            next.enabled = false;
            next.allow_remote_control = false;
        }

        let snap = {
            let mut locked = self.inner.lock().await;
            if !crate::extensions::is_remote_control_sync_allowed(&locked.store.settings.webdav.url)
            {
                next.allow_remote_control = false;
            }
            let prev = locked.store.settings.computer_use.clone();
            locked.store.settings.computer_use = next;
            if let Err(err) = locked.persist_metadata() {
                locked.store.settings.computer_use = prev;
                return Err(err);
            }
            Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        self.push_local_host_presence(app).await;
        #[cfg(desktop)]
        self.sync_desktop_webview_bridge_to_open_views(app).await;
        Ok(snap)
    }

    pub async fn resolve_desktop_approval_by_id(
        self: &Arc<Self>,
        app: &AppHandle,
        approval_id: &str,
        decision: &str,
    ) -> Result<ManagerSnapshot, String> {
        let clean_decision = decision.trim().to_string();
        let delivered =
            crate::desktop_tools::resolve_pending_desktop_approval(approval_id, &clean_decision);
        let snap_opt = {
            let mut locked = self.inner.lock().await;
            let mut changed = false;
            for c in &mut locked.store.cue_direct_chats {
                for m in &mut c.messages {
                    if m.pending_approval
                        .as_ref()
                        .is_some_and(|a| a.approval_id == approval_id)
                    {
                        m.pending_approval = None;
                        if delivered {
                            m.status = GroupReplyStatus::Streaming;
                            m.error = None;
                        } else {
                            m.status = GroupReplyStatus::Error;
                            m.error = Some("该桌面审批会话已失效，请重新发起请求".to_string());
                        }
                        changed = true;
                    }
                }
            }
            for g in &mut locked.store.group_chats {
                for m in &mut g.messages {
                    if m.pending_approval
                        .as_ref()
                        .is_some_and(|a| a.approval_id == approval_id)
                    {
                        m.pending_approval = None;
                        if delivered {
                            m.status = GroupReplyStatus::Streaming;
                            m.error = None;
                        } else {
                            m.status = GroupReplyStatus::Error;
                            m.error = Some("该桌面审批会话已失效，请重新发起请求".to_string());
                        }
                        changed = true;
                    }
                }
            }
            if changed {
                locked.persist()?;
                Some(Self::snapshot_from_locked(&locked))
            } else {
                None
            }
        };
        if let Some(snap) = snap_opt {
            self.emit_snapshot(app, &snap);
        }
        Ok(self.get_snapshot().await)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_external_agent(
        &self,
        id: Option<String>,
        kind: ExternalAgentKind,
        name: String,
        base_url: String,
        api_key: String,
        model: String,
        command: String,
        args: Vec<String>,
        workdir: Option<String>,
        provider_preset: Option<String>,
        supports_vision: Option<bool>,
        enable_computer_use: Option<bool>,
    ) -> Result<ManagerSnapshot, String> {
        let mut locked = self.inner.lock().await;
        let existing_pos = id.as_deref().and_then(normalize_uuid).and_then(|norm_id| {
            locked
                .store
                .external_agents
                .iter()
                .position(|e| e.id == norm_id)
        });
        let created_at = existing_pos.map(|pos| locked.store.external_agents[pos].created_at_ms);

        // Rename-only save (brain settings with empty model fields):
        // fill base/model/key from the existing record instead of
        // silently skipping or failing validation.
        let (base_url, api_key, model) = match existing_pos {
            Some(pos)
                if kind == ExternalAgentKind::OpenaiApi
                    && base_url.trim().is_empty()
                    && model.trim().is_empty() =>
            {
                let ex = &locked.store.external_agents[pos];
                (
                    ex.base_url.clone(),
                    if api_key.trim().is_empty() {
                        ex.api_key.clone()
                    } else {
                        api_key
                    },
                    ex.model.clone(),
                )
            }
            _ => (base_url, api_key, model),
        };
        let mut record = group_transport::normalize_external_agent_input(
            id.as_deref(),
            kind,
            &name,
            &base_url,
            &api_key,
            &model,
            &command,
            args,
            workdir.as_deref(),
            provider_preset.as_deref().unwrap_or(""),
            supports_vision.unwrap_or(false),
            enable_computer_use.unwrap_or(false),
            created_at,
        )?;

        let local_dev_id = locked.store.settings.webdav.ensure_device_id();
        let existing_remote = existing_pos.and_then(|pos| {
            let ex = &locked.store.external_agents[pos];
            if ex
                .host_device_id
                .as_deref()
                .is_some_and(|hid| hid != local_dev_id)
            {
                Some((ex.host_device_id.clone(), ex.host_device_name.clone()))
            } else {
                None
            }
        });
        if let Some((hid, hname)) = existing_remote {
            record.host_device_id = hid;
            record.host_device_name = hname;
        } else if record.requires_host_binding() {
            record.host_device_id = Some(local_dev_id);
            record.host_device_name = Some(crate::self_hosted_sync::default_device_name());
        } else {
            record.host_device_id = None;
            record.host_device_name = None;
        }

        // LWW stamp: real change only, monotonic past the previous stamp.
        record.updated_at_ms = match existing_pos {
            Some(pos) => {
                let prev = &locked.store.external_agents[pos];
                let mut cmp = record.clone();
                cmp.updated_at_ms = prev.updated_at_ms;
                if cmp == *prev {
                    prev.updated_at_ms
                } else {
                    Self::next_metadata_stamp(prev.updated_at_ms, now_ms())
                }
            }
            None => now_ms(),
        };
        let prev_agents = locked.store.external_agents.clone();
        let prev_groups = locked.store.group_chats.clone();
        if let Some(pos) = existing_pos {
            let old_key = locked.store.external_agents[pos].account_key();
            let new_key = record.account_key();
            locked.store.external_agents[pos] = record;
            if old_key != new_key {
                for group in &mut locked.store.group_chats {
                    let before_group = group.clone();
                    for m in &mut group.members {
                        if *m == old_key {
                            *m = new_key.clone();
                        }
                    }
                    for mr in &mut group.member_roles {
                        if mr.member == old_key {
                            mr.member = new_key.clone();
                        }
                    }
                    for tb in &mut group.thread_bindings {
                        if tb.member == old_key {
                            tb.member = new_key.clone();
                        }
                    }
                    if group.commander.as_ref() == Some(&old_key) {
                        group.commander = Some(new_key.clone());
                    }
                    for card in &mut group.task_cards {
                        if card.current_owner.as_ref() == Some(&old_key) {
                            card.current_owner = Some(new_key.clone());
                        }
                    }
                    for template in &mut group.relay_templates {
                        for step in &mut template.steps {
                            if step.member == old_key {
                                step.member = new_key.clone();
                            }
                        }
                    }
                    Self::stamp_group_metadata_if_changed(group, &before_group, now_ms());
                }
                // Direct-chat history and brain polling keys are keyed by
                // provider (api/cli) + uuid, so a kind change must move them
                // too or the member would lose its history / brain slot.
                for chat in &mut locked.store.cue_direct_chats {
                    if chat.provider_id.as_ref() == Some(&old_key.provider_id)
                        && chat.account_uuid == old_key.uuid
                    {
                        chat.provider_id = Some(new_key.provider_id.clone());
                    }
                }
                let old_brain_key = format!("{}:{}", old_key.provider_id.as_str(), old_key.uuid);
                let new_brain_key = format!("{}:{}", new_key.provider_id.as_str(), new_key.uuid);
                for key in &mut locked.store.settings.computer_use.local_brain_agent_keys {
                    if *key == old_brain_key {
                        *key = new_brain_key.clone();
                    }
                }
                if locked
                    .active_slot
                    .as_ref()
                    .is_some_and(|slot| slot.account_key == old_key)
                {
                    if let Some(slot) = locked.active_slot.as_mut() {
                        slot.account_key = new_key.clone();
                    }
                }
            }
        } else {
            locked.store.external_agents.push(record);
        }

        if let Err(err) = locked.persist_metadata() {
            locked.store.external_agents = prev_agents;
            locked.store.group_chats = prev_groups;
            return Err(err);
        }
        self.mark_store_dirty();

        Ok(Self::snapshot_from_locked(&locked))
    }

    /// Full record for the edit form. Desktop snapshots slim external
    /// agents (base_url / api_key / model / command blanked), so the
    /// contacts editor must fetch the real values or saving would wipe
    /// them.
    pub async fn get_external_agent(&self, id: String) -> Result<ExternalAgentRecord, String> {
        let norm_id = normalize_uuid(&id).ok_or_else(|| "外部成员 ID 格式非法".to_string())?;
        let locked = self.inner.lock().await;
        locked
            .store
            .external_agents
            .iter()
            .find(|e| e.id == norm_id)
            .cloned()
            .ok_or_else(|| "未找到对应的外部成员".to_string())
    }

    pub async fn delete_external_agent(&self, id: String) -> Result<ManagerSnapshot, String> {
        let norm_id = normalize_uuid(&id).ok_or_else(|| "外部成员 ID 格式非法".to_string())?;
        // The reserved brain channels are managed from the built-in brain
        // settings; deleting them here would silently drop the brain /
        // polling configuration.
        if norm_id == crate::storage::BUILTIN_BRAIN_AGENT_ID
            || norm_id == crate::storage::MOBILE_BRAIN_AGENT_ID
        {
            return Err("内置大脑不能在此删除，请在内置大脑设置中修改".to_string());
        }
        let mut locked = self.inner.lock().await;
        let pos = locked
            .store
            .external_agents
            .iter()
            .position(|e| e.id == norm_id)
            .ok_or_else(|| "未找到对应的外部成员".to_string())?;
        let removed_key = locked.store.external_agents[pos].account_key();
        let previous = locked.store.clone();

        locked.store.external_agents.remove(pos);
        locked.store.cue_direct_chats.retain(|c| {
            !(c.provider_id.as_ref() == Some(&removed_key.provider_id)
                && c.account_uuid == removed_key.uuid)
        });
        for group in &mut locked.store.group_chats {
            let before_group = group.clone();
            group.members.retain(|m| m != &removed_key);
            group.member_roles.retain(|mr| mr.member != removed_key);
            group.thread_bindings.retain(|tb| tb.member != removed_key);
            if group.commander.as_ref() == Some(&removed_key) {
                group.commander = group.members.first().cloned();
            }
            for card in &mut group.task_cards {
                if card.current_owner.as_ref() == Some(&removed_key) {
                    card.current_owner = None;
                    card.current_owner_name = String::new();
                }
            }
            for template in &mut group.relay_templates {
                template.steps.retain(|step| step.member != removed_key);
            }
            Self::stamp_group_metadata_if_changed(group, &before_group, now_ms());
            // Historical messages keep their sender/targets; rendering
            // resolves a missing member to a placeholder instead of
            // crashing, and the history stays readable.
        }
        // Brain references must not keep pointing at a deleted member.
        if locked
            .store
            .settings
            .computer_use
            .local_brain_agent_id
            .as_deref()
            == Some(norm_id.as_str())
        {
            locked.store.settings.computer_use.local_brain_agent_id = None;
        }
        let removed_brain_keys = [format!("api:{norm_id}"), format!("cli:{norm_id}")];
        locked
            .store
            .settings
            .computer_use
            .local_brain_agent_keys
            .retain(|k| !removed_brain_keys.contains(k));

        if let Err(err) = locked.persist_metadata() {
            locked.store = previous;
            return Err(err);
        }
        self.mark_store_dirty();
        if locked
            .active_slot
            .as_ref()
            .is_some_and(|s| s.account_key == removed_key)
        {
            locked.active_slot = None;
        }

        #[cfg(desktop)]
        locked
            .group_context_synced
            .retain(|(_, k), _| k != &removed_key);

        Ok(Self::snapshot_from_locked(&locked))
    }

    pub async fn update_group_workflow(
        &self,
        group_id: String,
        workflow_mode: GroupWorkflowMode,
        max_relay_hops: u8,
        commander: Option<AccountKey>,
        cross_member_context: Option<bool>,
        allow_relay_return: Option<bool>,
        max_revisits_per_member: Option<u8>,
    ) -> Result<ManagerSnapshot, String> {
        let clamped_hops = max_relay_hops.clamp(1, MAX_GROUP_RELAY_HOPS);
        let mut locked = self.inner.lock().await;
        let idx = locked
            .store
            .group_chats
            .iter()
            .position(|g| g.id == group_id)
            .ok_or_else(|| "未找到对应的群聊".to_string())?;
        let before_group = locked.store.group_chats[idx].clone();
        let prev_mode = locked.store.group_chats[idx].workflow_mode;
        let prev_hops = locked.store.group_chats[idx].max_relay_hops;
        let prev_commander = locked.store.group_chats[idx].commander.clone();
        let prev_cross = locked.store.group_chats[idx].cross_member_context;
        let prev_allow_return = locked.store.group_chats[idx].allow_relay_return;
        let prev_revisits = locked.store.group_chats[idx].max_revisits_per_member;

        let next_commander = if let Some(raw_cmd) = commander {
            Self::normalize_group_member_key(&raw_cmd)
                .filter(|k| locked.store.group_chats[idx].members.contains(k))
        } else if workflow_mode == GroupWorkflowMode::Commander {
            prev_commander
                .clone()
                .filter(|k| locked.store.group_chats[idx].members.contains(k))
                .or_else(|| locked.store.group_chats[idx].members.first().cloned())
        } else {
            prev_commander
                .clone()
                .filter(|k| locked.store.group_chats[idx].members.contains(k))
        };

        locked.store.group_chats[idx].workflow_mode = workflow_mode;
        locked.store.group_chats[idx].max_relay_hops = clamped_hops;
        locked.store.group_chats[idx].commander = next_commander;
        if let Some(cross) = cross_member_context {
            locked.store.group_chats[idx].cross_member_context = cross;
        }
        if let Some(allow_ret) = allow_relay_return {
            locked.store.group_chats[idx].allow_relay_return = allow_ret;
        }
        if let Some(revisits) = max_revisits_per_member {
            locked.store.group_chats[idx].max_revisits_per_member = revisits.clamp(1, 10);
        }

        let metadata_changed = Self::stamp_group_metadata_if_changed(
            &mut locked.store.group_chats[idx],
            &before_group,
            now_ms(),
        );
        if let Err(err) = locked.persist_metadata() {
            locked.store.group_chats[idx].metadata_updated_at_ms =
                before_group.metadata_updated_at_ms;
            locked.store.group_chats[idx].workflow_mode = prev_mode;
            locked.store.group_chats[idx].max_relay_hops = prev_hops;
            locked.store.group_chats[idx].commander = prev_commander;
            locked.store.group_chats[idx].cross_member_context = prev_cross;
            locked.store.group_chats[idx].allow_relay_return = prev_allow_return;
            locked.store.group_chats[idx].max_revisits_per_member = prev_revisits;
            return Err(err);
        }
        if metadata_changed {
            self.mark_store_dirty();
        }

        Ok(Self::snapshot_from_locked(&locked))
    }

    pub async fn reset_group_thread_binding(
        &self,
        group_id: String,
        member: AccountKey,
    ) -> Result<ManagerSnapshot, String> {
        let target_key = Self::normalize_group_member_key(&member)
            .ok_or_else(|| "成员标识格式非法".to_string())?;
        let mut locked = self.inner.lock().await;
        let idx = locked
            .store
            .group_chats
            .iter()
            .position(|g| g.id == group_id)
            .ok_or_else(|| "未找到对应的群聊".to_string())?;
        let before_group = locked.store.group_chats[idx].clone();
        let prev_bindings = locked.store.group_chats[idx].thread_bindings.clone();
        locked.store.group_chats[idx]
            .thread_bindings
            .retain(|tb| tb.member != target_key);
        let metadata_changed = Self::stamp_group_metadata_if_changed(
            &mut locked.store.group_chats[idx],
            &before_group,
            now_ms(),
        );
        if let Err(err) = locked.persist_metadata() {
            locked.store.group_chats[idx].metadata_updated_at_ms =
                before_group.metadata_updated_at_ms;
            locked.store.group_chats[idx].thread_bindings = prev_bindings;
            return Err(err);
        }
        if metadata_changed {
            self.mark_store_dirty();
        }
        locked
            .group_context_synced
            .remove(&(group_id.clone(), target_key.clone()));
        locked
            .group_member_context_ids
            .remove(&(group_id, target_key));
        Ok(Self::snapshot_from_locked(&locked))
    }

    pub async fn get_site_adapters(&self) -> SiteAdaptersSnapshot {
        let app_data_dir = {
            let locked = self.inner.lock().await;
            locked.app_data_dir.clone()
        };
        site_adapters::get_adapters_snapshot(&app_data_dir)
    }

    pub async fn save_site_adapter_overrides(
        &self,
        raw_json: String,
    ) -> Result<SiteAdaptersSnapshot, String> {
        let app_data_dir = {
            let locked = self.inner.lock().await;
            locked.app_data_dir.clone()
        };
        site_adapters::validate_and_save_overrides(&app_data_dir, &raw_json)
    }

    pub async fn reset_site_adapter_overrides(&self) -> Result<SiteAdaptersSnapshot, String> {
        let app_data_dir = {
            let locked = self.inner.lock().await;
            locked.app_data_dir.clone()
        };
        site_adapters::reset_overrides(&app_data_dir)
    }

    pub async fn clear_group_messages(&self, group_id: String) -> Result<ManagerSnapshot, String> {
        let mut locked = self.inner.lock().await;
        let idx = locked
            .store
            .group_chats
            .iter()
            .position(|g| g.id == group_id)
            .ok_or_else(|| "未找到对应的群聊".to_string())?;
        // Same in-flight guard as start_group_new_topic: clearing
        // under a live reply would let the execution write its
        // result back into the emptied group (or strand approval
        // waiters), so refuse until the round settles instead of
        // cancelling execution tokens mid-flight. Settled
        // unconfirmed replies may be cleared: the watermark below
        // blocks any later re-pull/upsert from resurrecting them.
        if locked.store.group_chats[idx].messages.iter().any(|m| {
            matches!(
                m.status,
                GroupReplyStatus::Queued
                    | GroupReplyStatus::Sending
                    | GroupReplyStatus::Streaming
                    | GroupReplyStatus::WaitingApproval
            )
        }) {
            return Err("有成员正在回复或等待审批，请等待完成后再清空群聊记录".to_string());
        }
        let before_group = locked.store.group_chats[idx].clone();
        let prev = std::mem::take(&mut locked.store.group_chats[idx].messages);
        let prev_cards = std::mem::take(&mut locked.store.group_chats[idx].task_cards);
        // Tombstone watermark + metadata stamp: without these the
        // next bundle merge / realtime upsert from another device
        // union-merges the cleared history straight back. Thread
        // bindings are deliberately kept (clearing history must not
        // reset member sessions); only start_group_new_topic drops
        // them.
        Self::bump_group_clear_watermark(&mut locked.store.group_chats[idx], now_ms());
        Self::prune_group_below_clear_watermark(&mut locked.store.group_chats[idx]);
        Self::stamp_group_metadata_if_changed(
            &mut locked.store.group_chats[idx],
            &before_group,
            now_ms(),
        );
        if let Err(err) = locked.persist_metadata() {
            let g = &mut locked.store.group_chats[idx];
            g.messages = prev;
            g.task_cards = prev_cards;
            g.messages_cleared_at_ms = before_group.messages_cleared_at_ms;
            g.metadata_updated_at_ms = before_group.metadata_updated_at_ms;
            return Err(err);
        }
        self.mark_store_dirty();
        if let Ok(mut map) = self.group_webview_interactions.lock() {
            for m in &prev {
                map.remove(&m.id);
            }
        }
        locked
            .group_context_synced
            .retain(|(gid, _), _| gid != &group_id);
        locked
            .group_member_context_ids
            .retain(|(gid, _), _| gid != &group_id);
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.cancel_group_cue_watchers_for_group(&group_id);
        self.cancel_group_dot_watchers_for_group(&group_id);
        Ok(snap)
    }

    pub async fn start_group_new_topic(
        &self,
        group_id: String,
        keep_shared_context: bool,
    ) -> Result<ManagerSnapshot, String> {
        let mut locked = self.inner.lock().await;
        let idx = locked
            .store
            .group_chats
            .iter()
            .position(|g| g.id == group_id)
            .ok_or_else(|| "未找到对应的群聊".to_string())?;
        if locked.store.group_chats[idx].messages.iter().any(|m| {
            matches!(
                m.status,
                GroupReplyStatus::Queued
                    | GroupReplyStatus::Sending
                    | GroupReplyStatus::Streaming
                    | GroupReplyStatus::WaitingApproval
            )
        }) {
            return Err("有成员正在回复或等待审批，请等待完成后再开启新话题".to_string());
        }
        let before_group = locked.store.group_chats[idx].clone();
        let prev_msgs = std::mem::take(&mut locked.store.group_chats[idx].messages);
        let prev_cards = std::mem::take(&mut locked.store.group_chats[idx].task_cards);
        let prev_bindings = std::mem::take(&mut locked.store.group_chats[idx].thread_bindings);
        let prev_ctx = locked.store.group_chats[idx].shared_context.clone();
        if !keep_shared_context {
            locked.store.group_chats[idx].shared_context.clear();
        }
        // Same clear tombstone as clear_group_messages: a new topic
        // must not let another device's older copy union-merge the
        // previous topic's messages/task cards back in. Bindings
        // and shared-context semantics are unchanged.
        Self::bump_group_clear_watermark(&mut locked.store.group_chats[idx], now_ms());
        Self::prune_group_below_clear_watermark(&mut locked.store.group_chats[idx]);
        let metadata_changed = Self::stamp_group_metadata_if_changed(
            &mut locked.store.group_chats[idx],
            &before_group,
            now_ms(),
        );
        if let Err(err) = locked.persist_metadata() {
            let g = &mut locked.store.group_chats[idx];
            g.metadata_updated_at_ms = before_group.metadata_updated_at_ms;
            g.messages_cleared_at_ms = before_group.messages_cleared_at_ms;
            g.messages = prev_msgs;
            g.task_cards = prev_cards;
            g.thread_bindings = prev_bindings;
            g.shared_context = prev_ctx;
            return Err(err);
        }
        if metadata_changed {
            self.mark_store_dirty();
        }
        if let Ok(mut map) = self.group_webview_interactions.lock() {
            for m in &prev_msgs {
                if let Some(tx) = map.remove(&m.id) {
                    let _ = tx.send(("deny".to_string(), None));
                }
            }
        }
        self.cancel_group_cue_watchers_for_group(&group_id);
        self.cancel_group_dot_watchers_for_group(&group_id);
        locked
            .group_context_synced
            .retain(|(gid, _), _| gid != &group_id);
        locked
            .group_member_context_ids
            .retain(|(gid, _), _| gid != &group_id);
        locked
            .group_channel_last_account
            .retain(|(gid, _), _| gid != &group_id);
        Ok(Self::snapshot_from_locked(&locked))
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn collect_group_eligible_members_locked(
        locked: &InnerState,
        g_idx: usize,
    ) -> Vec<(AccountKey, String)> {
        let mut eligible_members = Vec::new();
        for member in &locked.store.group_chats[g_idx].members {
            if member.provider_id.is_external() {
                if let Some(ext) = locked
                    .store
                    .external_agents
                    .iter()
                    .find(|e| &e.account_key() == member)
                {
                    eligible_members.push((member.clone(), ext.name.clone()));
                }
            } else if let Some(acc) = Self::find_group_member_account_locked(locked, member) {
                let base_key = base_account_key(member);
                if acc.auth_state != AuthState::LoggedOut
                    && !acc.identity_mismatch
                    && resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
                    && !locked.account_page_errors.contains_key(&base_key)
                {
                    let label = Self::resolve_member_alias_locked(locked, member)
                        .unwrap_or_else(|| acc.alias.clone());
                    eligible_members.push((member.clone(), label));
                }
            }
        }
        eligible_members
    }

    /// Members a broadcast would silently skip, with the reason. Mirror of
    /// collect_group_eligible_members_locked: every group member is either
    /// eligible or appears here exactly once.
    pub(super) fn collect_group_excluded_members_locked(
        locked: &InnerState,
        g_idx: usize,
    ) -> Vec<(AccountKey, String, String)> {
        let mut excluded = Vec::new();
        let mut seen: Vec<AccountKey> = Vec::new();
        for member in &locked.store.group_chats[g_idx].members {
            if seen.contains(member) {
                continue;
            }
            seen.push(member.clone());
            let reason = if member.provider_id.is_external() {
                if locked
                    .store
                    .external_agents
                    .iter()
                    .any(|e| &e.account_key() == member)
                {
                    continue;
                }
                "API/CLI 成员不存在或已被移除".to_string()
            } else if let Some(acc) = Self::find_group_member_account_locked(locked, member) {
                if acc.identity_mismatch {
                    "账号身份不匹配（串号），请先处理身份绑定".to_string()
                } else if acc.auth_state == AuthState::LoggedOut {
                    "账号未登录（已登出）".to_string()
                } else if !resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled) {
                    "该渠道当前未启用".to_string()
                } else if let Some(page_error) =
                    locked.account_page_errors.get(&base_account_key(member))
                {
                    format!("账号页面异常：{page_error}")
                } else {
                    continue;
                }
            } else {
                "成员账号不存在或已被移除".to_string()
            };
            let label = Self::resolve_member_alias_locked(locked, member)
                .unwrap_or_else(|| member.uuid.chars().take(6).collect());
            excluded.push((member.clone(), label, reason));
        }
        excluded
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn channel_display_label_locked(
        _locked: &InnerState,
        channel_pid: &ProviderId,
    ) -> String {
        if channel_pid.is_api() {
            return "OpenAI API".to_string();
        }
        if channel_pid.is_cli() {
            return "本地 CLI".to_string();
        }
        resolve_provider(channel_pid)
            .map(|s| s.info.short_name)
            .unwrap_or_else(|| channel_pid.as_str().to_string())
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn select_auto_channel_account_locked(
        locked: &InnerState,
        group_id: &str,
        channel_pid: &ProviderId,
        eligible_members: &[(AccountKey, String)],
        excluded: &[AccountKey],
        now: u64,
    ) -> Result<(AccountKey, String), String> {
        let channel_label = Self::channel_display_label_locked(locked, channel_pid);
        let channel_members: Vec<(AccountKey, String)> = eligible_members
            .iter()
            .filter(|(k, _)| &k.provider_id == channel_pid && !excluded.contains(k))
            .cloned()
            .collect();

        if channel_members.is_empty() {
            return Err(format!(
                "渠道「{channel_label}」下暂无可用且未登录失效的成员"
            ));
        }

        let group_messages = locked
            .store
            .group_chats
            .iter()
            .find(|g| g.id == group_id)
            .map(|g| g.messages.as_slice())
            .unwrap_or(&[]);

        #[derive(Clone)]
        struct Candidate {
            key: AccountKey,
            alias: String,
            quota: AccountQuotaEval,
            is_busy: bool,
            in_cooldown: bool,
            last_assigned: u64,
        }

        let mut usable: Vec<Candidate> = Vec::new();
        for (key, alias) in channel_members {
            let latest_msg = group_messages
                .iter()
                .rev()
                .find(|m| m.role == "assistant" && m.sender.as_ref() == Some(&key));
            if let Some(m) = latest_msg.filter(|m| m.status == GroupReplyStatus::NeedsAuth) {
                let cleared =
                    Self::find_group_member_account_locked(locked, &key).is_some_and(|acc| {
                        Self::needs_auth_exclusion_cleared(
                            &acc.auth_state,
                            acc.auth_updated_at_ms,
                            acc.last_session_verified_at_ms,
                            m.created_at_ms,
                        )
                    });
                if !cleared {
                    continue;
                }
            }

            let quota = if key.provider_id.is_external() {
                AccountQuotaEval {
                    depleted: false,
                    sticky_ok: true,
                    tier: 3,
                    effective_used_pct: 50,
                }
            } else if let Some(acc) = Self::find_group_member_account_locked(locked, &key) {
                evaluate_account_quota(acc)
            } else {
                continue;
            };

            if quota.depleted {
                continue;
            }

            #[cfg(desktop)]
            let in_flight = locked
                .in_flight_group_members
                .get(&key)
                .copied()
                .unwrap_or(0)
                > 0;
            #[cfg(not(desktop))]
            let in_flight = false;

            let msg_busy = group_messages.iter().any(|m| {
                m.sender.as_ref() == Some(&key)
                    && matches!(
                        m.status,
                        GroupReplyStatus::Queued
                            | GroupReplyStatus::Sending
                            | GroupReplyStatus::Streaming
                    )
            });
            let is_busy = in_flight || msg_busy;
            let in_cooldown = locked
                .account_cooldown_until_ms
                .get(&key)
                .is_some_and(|&until| until > now);
            let last_assigned = locked
                .account_last_assigned_ms
                .get(&key)
                .copied()
                .unwrap_or(0);

            usable.push(Candidate {
                key,
                alias,
                quota,
                is_busy,
                in_cooldown,
                last_assigned,
            });
        }

        if usable.is_empty() {
            return Err(format!(
                "渠道「{channel_label}」下所有账号额度已耗尽或待授权，请切换其他渠道或处理授权"
            ));
        }

        if let Some(last_key) = locked
            .group_channel_last_account
            .get(&(group_id.to_string(), channel_pid.clone()))
        {
            if let Some(sticky) = usable.iter().find(|c| &c.key == last_key) {
                if !sticky.is_busy && !sticky.in_cooldown && sticky.quota.sticky_ok {
                    return Ok((sticky.key.clone(), sticky.alias.clone()));
                }
            }
        }

        usable.sort_by_key(|c| {
            (
                c.in_cooldown,
                c.is_busy,
                c.quota.tier,
                c.quota.effective_used_pct,
                c.last_assigned,
            )
        });
        let best = &usable[0];
        Ok((best.key.clone(), best.alias.clone()))
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn resolve_group_dispatch_targets_locked(
        locked: &mut InnerState,
        group_id: &str,
        trimmed_content: &str,
        eligible_members: &[(AccountKey, String)],
        target_members: Option<Vec<AccountKey>>,
        auto_channels: Option<Vec<String>>,
        now: u64,
    ) -> Result<Vec<(AccountKey, String, Option<ProviderId>)>, String> {
        let (mention_all, mentioned_keys) =
            Self::parse_at_mentions(trimmed_content, eligible_members);
        if mention_all {
            return Ok(eligible_members
                .iter()
                .map(|(k, a)| (k.clone(), a.clone(), None))
                .collect());
        }

        let requested_keys: Vec<AccountKey> = target_members
            .unwrap_or_default()
            .into_iter()
            .filter_map(|k| Self::normalize_group_member_key(&k))
            .collect();

        let has_inline_mentions = !mentioned_keys.is_empty();
        let explicit_targets: Vec<(AccountKey, String)> = if has_inline_mentions {
            mentioned_keys
                .into_iter()
                .filter_map(|mk| eligible_members.iter().find(|(ek, _)| ek == &mk).cloned())
                .collect()
        } else if !requested_keys.is_empty() {
            let mut seen = Vec::new();
            requested_keys
                .iter()
                .filter_map(|rk| {
                    if seen.contains(&rk) {
                        return None;
                    }
                    let found = eligible_members.iter().find(|(ek, _)| ek == rk).cloned()?;
                    seen.push(rk);
                    Some(found)
                })
                .collect()
        } else {
            Vec::new()
        };

        if has_inline_mentions && explicit_targets.is_empty() {
            return Err("指定的 @成员当前未登录或不可用，请重新选择".to_string());
        }

        let mut parsed_channels: Vec<ProviderId> = Vec::new();
        for raw_ch in auto_channels.unwrap_or_default() {
            if let Some(pid) = ProviderId::parse(&raw_ch) {
                if !parsed_channels.contains(&pid) {
                    parsed_channels.push(pid);
                }
            }
        }

        let explicit_providers: std::collections::HashSet<ProviderId> = explicit_targets
            .iter()
            .map(|(k, _)| k.provider_id.clone())
            .collect();

        let mut auto_targets: Vec<(AccountKey, String, Option<ProviderId>)> = Vec::new();
        let mut excluded: Vec<AccountKey> =
            explicit_targets.iter().map(|(k, _)| k.clone()).collect();
        for channel_pid in parsed_channels {
            if explicit_providers.contains(&channel_pid) {
                continue;
            }
            let (picked_key, picked_alias) = Self::select_auto_channel_account_locked(
                locked,
                group_id,
                &channel_pid,
                eligible_members,
                &excluded,
                now,
            )?;
            locked
                .account_last_assigned_ms
                .insert(picked_key.clone(), now);
            excluded.push(picked_key.clone());
            auto_targets.push((picked_key, picked_alias, Some(channel_pid)));
        }

        if explicit_targets.is_empty() && auto_targets.is_empty() {
            if !requested_keys.is_empty() {
                return Err("指定的 @成员当前未登录或不可用，请重新选择".to_string());
            }
            let group = locked.store.group_chats.iter().find(|g| g.id == group_id);
            if let Some(group) = group.filter(|g| {
                matches!(
                    g.workflow_mode,
                    GroupWorkflowMode::Commander | GroupWorkflowMode::A2aRelay
                )
            }) {
                let preferred = (group.workflow_mode == GroupWorkflowMode::Commander)
                    .then_some(group.commander.as_ref())
                    .flatten();
                return Ok(preferred
                    .and_then(|key| eligible_members.iter().find(|(member, _)| member == key))
                    .or_else(|| eligible_members.first())
                    .map(|(member, alias)| vec![(member.clone(), alias.clone(), None)])
                    .unwrap_or_default());
            }
            return Ok(eligible_members
                .iter()
                .map(|(k, a)| (k.clone(), a.clone(), None))
                .collect());
        }

        let mut combined: Vec<(AccountKey, String, Option<ProviderId>)> = explicit_targets
            .into_iter()
            .map(|(k, a)| (k, a, None))
            .collect();
        combined.extend(auto_targets);
        Ok(combined)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_group_message(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: String,
        content: String,
        target_members: Option<Vec<AccountKey>>,
        auto_channels: Option<Vec<String>>,
        attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
        reply_to_id: Option<String>,
        template_id: Option<String>,
    ) -> Result<ManagerSnapshot, String> {
        self.send_group_message_inner(
            app,
            group_id,
            content,
            target_members,
            auto_channels,
            None,
            attachments,
            reply_to_id,
            template_id,
            None,
        )
        .await
        .map(|(snap, _)| snap)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_group_message_inner(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: String,
        content: String,
        target_members: Option<Vec<AccountKey>>,
        auto_channels: Option<Vec<String>>,
        sender_name_override: Option<String>,
        attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
        reply_to_id: Option<String>,
        template_id: Option<String>,
        linked_task_card_id: Option<String>,
    ) -> Result<(ManagerSnapshot, String), String> {
        let trimmed = content.trim().to_string();
        let atts = attachments.unwrap_or_default();
        if atts.len() > 6 {
            return Err("单次最多附加 6 个文件".to_string());
        }
        for att in &atts {
            if att.data_base64.trim().is_empty()
                && att
                    .local_path
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty())
            {
                continue;
            }
            if att.data_base64.len() > 70_000_000 {
                return Err(format!("文件「{}」体积超过 50MB 限制", att.name));
            }
        }
        if trimmed.is_empty() && atts.is_empty() {
            return Err("发送内容不能为空".to_string());
        }
        if trimmed.chars().count() > 60000 {
            return Err("单条群聊消息不能超过 60000 字".to_string());
        }
        let effective_raw_content = if trimmed.is_empty() {
            "请查看并处理我上传的附件。".to_string()
        } else {
            trimmed.clone()
        };
        let user_sender_label = sender_name_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("我")
            .to_string();

        let group_automation_allowed = crate::extensions::is_group_automation_available(app).await;
        let (snap, user_msg_id, workflow_mode, dispatch_jobs) = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再发消息".to_string());
            }
            let g_idx = locked
                .store
                .group_chats
                .iter()
                .position(|g| g.id == group_id)
                .ok_or_else(|| "未找到对应的群聊".to_string())?;

            let eligible_members = Self::collect_group_eligible_members_locked(&locked, g_idx);
            if eligible_members.is_empty() {
                return Err("没有可接收消息的可用成员（请检查成员登录或配置状态）".to_string());
            }

            let ts = now_ms();
            let req_template_id = template_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let active_template = if group_automation_allowed {
                if let Some(tid) = req_template_id {
                    let found = locked.store.group_chats[g_idx]
                        .relay_templates
                        .iter()
                        .find(|t| t.id == tid)
                        .cloned()
                        .ok_or_else(|| "未找到对应的接力模板".to_string())?;
                    Some(found)
                } else {
                    None
                }
            } else {
                None
            };
            let (mention_all, mentioned) = Self::parse_at_mentions(&trimmed, &eligible_members);
            let has_explicit_targets = target_members.as_ref().is_some_and(|v| !v.is_empty())
                || auto_channels.as_ref().is_some_and(|v| !v.is_empty())
                || mention_all
                || !mentioned.is_empty();
            let effective_target_members = if let Some(ref tpl) = active_template {
                let step0_member = tpl
                    .steps
                    .first()
                    .map(|st| st.member.clone())
                    .filter(|m| eligible_members.iter().any(|(em, _)| em == m))
                    .ok_or_else(|| {
                        "接力模板第 1 步成员当前不可用或已离开群聊，请检查登录状态或更新模板"
                            .to_string()
                    })?;
                Some(vec![step0_member])
            } else {
                target_members
            };
            let (resolved_targets, resolved_auto_channels) = if active_template.is_some() {
                (effective_target_members, None)
            } else {
                (effective_target_members, auto_channels)
            };
            let target_accounts = Self::resolve_group_dispatch_targets_locked(
                &mut locked,
                &group_id,
                &trimmed,
                &eligible_members,
                resolved_targets,
                resolved_auto_channels,
                ts,
            )?;

            let user_media = if atts.is_empty() {
                Vec::new()
            } else {
                Self::cache_user_upload_attachments(&locked.app_data_dir, &atts)?
            };
            let mut workflow_mode = if active_template.is_some() || linked_task_card_id.is_some() {
                GroupWorkflowMode::A2aRelay
            } else {
                locked.store.group_chats[g_idx].workflow_mode
            };
            let valid_reply_to_id = reply_to_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter(|rid| {
                    locked.store.group_chats[g_idx]
                        .messages
                        .iter()
                        .any(|m| m.id == *rid && !m.content.trim().is_empty())
                })
                .map(ToString::to_string);
            // Directed quote (quoting a member's reply and dispatching only to
            // them) answers once and must not enter the A2A relay chain.
            if matches!(workflow_mode, GroupWorkflowMode::A2aRelay)
                && active_template.is_none()
                && linked_task_card_id.is_none()
                && target_accounts.len() == 1
            {
                let quoted_sender_matches = valid_reply_to_id
                    .as_deref()
                    .and_then(|rid| {
                        locked.store.group_chats[g_idx]
                            .messages
                            .iter()
                            .find(|m| m.id == rid)
                    })
                    .and_then(|m| m.sender.as_ref())
                    .is_some_and(|sender| {
                        base_account_key(sender) == base_account_key(&target_accounts[0].0)
                    });
                if quoted_sender_matches {
                    workflow_mode = GroupWorkflowMode::Parallel;
                }
            }
            let user_id = Uuid::new_v4().hyphenated().to_string();
            // Broadcast dispatch (@所有人, or no explicit targets in a
            // parallel/review group) must not silently skip offline/errored
            // members: they get a visible 未派发 placeholder below.
            let is_broadcast = mention_all
                || (!has_explicit_targets
                    && matches!(
                        workflow_mode,
                        GroupWorkflowMode::Parallel | GroupWorkflowMode::Review
                    ));
            let excluded_members: Vec<(AccountKey, String, String)> = if is_broadcast {
                Self::collect_group_excluded_members_locked(&locked, g_idx)
                    .into_iter()
                    .filter(|(k, _, _)| !target_accounts.iter().any(|(tk, _, _)| tk == k))
                    .collect()
            } else {
                Vec::new()
            };
            let mut target_keys: Vec<AccountKey> =
                target_accounts.iter().map(|(k, _, _)| k.clone()).collect();
            target_keys.extend(excluded_members.iter().map(|(k, _, _)| k.clone()));
            let user_msg = GroupChatMessage {
                id: user_id.clone(),
                role: "user".to_string(),
                sender: None,
                sender_name: user_sender_label,
                content: trimmed.clone(),
                created_at_ms: ts,
                status: GroupReplyStatus::Done,
                targets: target_keys,
                error: None,
                stage_label: None,
                hop_depth: 0,
                auto_routed_channel: None,
                media: user_media,
                pending_approval: None,
                remote_id: None,
                remote_ids: Vec::new(),
                note_actions: Vec::new(),
                reply_to_id: valid_reply_to_id,
                task: None,
                extra: Default::default(),
            };
            let sync_user_msg = Self::sanitize_sync_message_for_event(&user_msg);
            locked.store.group_chats[g_idx].messages.push(user_msg);

            let total_targets = target_accounts.len();
            let starts_commander =
                workflow_mode == GroupWorkflowMode::Commander && !has_explicit_targets;
            let first_owner_pair = target_accounts
                .first()
                .map(|(k, alias, _)| (k.clone(), alias.clone()));
            let tpl_step0_hint = active_template.as_ref().and_then(|tpl| {
                let st = tpl.steps.first()?;
                let mut parts = Vec::new();
                parts.push(format!(
                    "按接力模板「{}」第 1/{} 步执行",
                    tpl.name,
                    tpl.steps.len()
                ));
                if !st.stage_prompt.trim().is_empty() {
                    parts.push(format!("要求：{}", st.stage_prompt.trim()));
                }
                if !st.expected_deliverable.trim().is_empty() {
                    parts.push(format!("期望交付物：{}", st.expected_deliverable.trim()));
                }
                Some(parts.join("\n"))
            });
            let mut jobs = Vec::with_capacity(total_targets);
            for (offset, (member_key, alias, auto_ch)) in target_accounts.into_iter().enumerate() {
                let stage_label =
                    if workflow_mode == GroupWorkflowMode::Review && total_targets >= 2 {
                        if offset == 0 {
                            Some("方案初稿".to_string())
                        } else if offset + 1 == total_targets && total_targets >= 3 {
                            Some("综合定稿".to_string())
                        } else {
                            Some("交叉评审".to_string())
                        }
                    } else if starts_commander {
                        Some("指挥拆解".to_string())
                    } else if let Some(ref tpl) = active_template {
                        Some(format!("模板·{} 1/{}", tpl.name, tpl.steps.len()))
                    } else {
                        None
                    };
                let reply_msg_id = Uuid::new_v4().hyphenated().to_string();
                let mut task_obj = GroupReplyTask::new(
                    &user_id,
                    &effective_raw_content,
                    match workflow_mode {
                        GroupWorkflowMode::Commander if starts_commander => {
                            GroupTaskKind::CommanderPlan
                        }
                        GroupWorkflowMode::A2aRelay => GroupTaskKind::A2aRelay,
                        _ => GroupTaskKind::Reply,
                    },
                );
                if workflow_mode == GroupWorkflowMode::A2aRelay && offset == 0 {
                    task_obj.instruction = tpl_step0_hint.clone();
                }
                task_obj.task_card_id = linked_task_card_id.clone();
                locked.store.group_chats[g_idx]
                    .messages
                    .push(GroupChatMessage {
                        id: reply_msg_id.clone(),
                        role: "assistant".to_string(),
                        sender: Some(member_key.clone()),
                        sender_name: alias,
                        content: String::new(),
                        created_at_ms: ts + (offset as u64) + 1,
                        status: GroupReplyStatus::Queued,
                        targets: Vec::new(),
                        error: None,
                        stage_label: stage_label.clone(),
                        hop_depth: 0,
                        auto_routed_channel: auto_ch.as_ref().map(|p| p.as_str().to_string()),
                        media: Vec::new(),
                        pending_approval: None,
                        remote_id: None,
                        remote_ids: Vec::new(),
                        note_actions: Vec::new(),
                        reply_to_id: None,
                        task: Some(Box::new(task_obj)),
                        extra: Default::default(),
                    });
                jobs.push((offset, member_key, reply_msg_id, stage_label, auto_ch));
            }
            let excluded_count = excluded_members.len();
            for (offset, (member_key, alias, reason)) in excluded_members.into_iter().enumerate() {
                locked.store.group_chats[g_idx]
                    .messages
                    .push(GroupChatMessage {
                        id: Uuid::new_v4().hyphenated().to_string(),
                        role: "assistant".to_string(),
                        sender: Some(member_key),
                        sender_name: alias,
                        content: format!("未派发：{reason}"),
                        created_at_ms: ts + (total_targets as u64) + (offset as u64) + 1,
                        status: GroupReplyStatus::Error,
                        targets: Vec::new(),
                        error: Some(reason),
                        stage_label: None,
                        hop_depth: 0,
                        auto_routed_channel: None,
                        media: Vec::new(),
                        pending_approval: None,
                        remote_id: None,
                        remote_ids: Vec::new(),
                        note_actions: Vec::new(),
                        reply_to_id: None,
                        task: Some(Box::new(GroupReplyTask::new(
                            &user_id,
                            &effective_raw_content,
                            GroupTaskKind::Reply,
                        ))),
                        extra: Default::default(),
                    });
            }

            let created_auto_card = group_automation_allowed
                && workflow_mode == GroupWorkflowMode::A2aRelay
                && linked_task_card_id.is_none()
                && sender_name_override.as_deref() != Some("进度提醒");
            if created_auto_card {
                if locked.store.group_chats[g_idx].task_cards.len() >= 100 {
                    locked.store.group_chats[g_idx].task_cards.remove(0);
                }
                let step_lbl = active_template
                    .as_ref()
                    .map(|tpl| format!("模板 1/{}", tpl.steps.len()))
                    .unwrap_or_else(|| "A2A 初始处理".to_string());
                locked.store.group_chats[g_idx]
                    .task_cards
                    .push(GroupTaskCard {
                        id: Uuid::new_v4().hyphenated().to_string(),
                        title: crate::extensions::clean_task_card_title(&effective_raw_content),
                        status: GroupTaskCardStatus::InProgress,
                        root_user_msg_id: Some(user_id.clone()),
                        current_owner: first_owner_pair.as_ref().map(|p| p.0.clone()),
                        current_owner_name: first_owner_pair
                            .as_ref()
                            .map(|p| p.1.clone())
                            .unwrap_or_default(),
                        step_label: step_lbl,
                        hop_count: 0,
                        template_id: active_template.as_ref().map(|t| t.id.clone()),
                        template_step_index: active_template.as_ref().map(|_| 0),
                        deliverables: Vec::new(),
                        last_error: None,
                        created_at_ms: ts,
                        updated_at_ms: ts,
                        last_nudged_at_ms: None,
                        escalated_at_ms: None,
                    });
            }

            if let Err(error) = locked.persist_metadata() {
                let messages = &mut locked.store.group_chats[g_idx].messages;
                messages.truncate(messages.len() - jobs.len() - excluded_count - 1);
                if created_auto_card {
                    locked.store.group_chats[g_idx].task_cards.pop();
                }
                return Err(error);
            }
            Self::spawn_self_hosted_event_push_with_media(
                app,
                &locked.store.settings.webdav,
                &self.self_hosted_rt,
                Some(locked.app_data_dir.clone()),
                "group_message_upsert",
                format!("{}:{}", group_id, sync_user_msg.id),
                crate::self_hosted_sync::SyncEventPayload::GroupMessageUpsert {
                    group_id: group_id.clone(),
                    message: sync_user_msg,
                },
            );
            (
                Self::snapshot_from_locked(&locked),
                user_id,
                workflow_mode,
                jobs,
            )
        };

        self.emit_snapshot(app, &snap);
        #[cfg(desktop)]
        crate::desktop_tools::reset_chat_desktop_session(&format!("group:{group_id}"));

        match workflow_mode {
            GroupWorkflowMode::Review if dispatch_jobs.len() >= 2 => {
                let mgr = Arc::clone(self);
                let app_handle = app.clone();
                let gid = group_id.clone();
                let uid = user_msg_id.clone();
                let raw_content = effective_raw_content.clone();
                tauri::async_runtime::spawn(async move {
                    mgr.run_group_review_pipeline(app_handle, gid, uid, raw_content, dispatch_jobs)
                        .await;
                });
            }
            GroupWorkflowMode::Commander
                if dispatch_jobs.len() == 1
                    && dispatch_jobs[0].3.as_deref() == Some("指挥拆解") =>
            {
                let (_, cmd_key, cmd_msg_id, _, auto_ch) =
                    dispatch_jobs.into_iter().next().unwrap();
                let mgr = Arc::clone(self);
                let app_handle = app.clone();
                let gid = group_id.clone();
                let uid = user_msg_id.clone();
                let raw_content = effective_raw_content.clone();
                tauri::async_runtime::spawn(async move {
                    mgr.run_group_commander_pipeline(
                        app_handle,
                        gid,
                        uid,
                        raw_content,
                        cmd_key,
                        cmd_msg_id,
                        auto_ch,
                        None,
                    )
                    .await;
                });
            }
            GroupWorkflowMode::A2aRelay => {
                for (order_idx, member_key, msg_id, _, _) in dispatch_jobs {
                    let mgr = Arc::clone(self);
                    let app_handle = app.clone();
                    let gid = group_id.clone();
                    let uid = user_msg_id.clone();
                    let raw_content = effective_raw_content.clone();
                    tauri::async_runtime::spawn(async move {
                        if order_idx > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                group_dispatch_stagger_ms(order_idx),
                            ))
                            .await;
                        }
                        mgr.run_group_a2a_chain(
                            app_handle,
                            gid,
                            member_key,
                            msg_id,
                            uid,
                            raw_content,
                            0,
                            None,
                        )
                        .await;
                    });
                }
            }
            _ => {
                for (order_idx, member_key, msg_id, stage_label, auto_ch) in dispatch_jobs {
                    let mgr = Arc::clone(self);
                    let app_handle = app.clone();
                    let gid = group_id.clone();
                    let uid = user_msg_id.clone();
                    let raw_content = effective_raw_content.clone();
                    tauri::async_runtime::spawn(async move {
                        if order_idx > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                group_dispatch_stagger_ms(order_idx),
                            ))
                            .await;
                        }
                        let _ = mgr
                            .run_group_member_turn_with_failover(
                                &app_handle,
                                &gid,
                                &member_key,
                                &msg_id,
                                &uid,
                                &raw_content,
                                stage_label.as_deref(),
                                None,
                                None,
                                0,
                                auto_ch.as_ref(),
                            )
                            .await;
                    });
                }
            }
        }

        Ok((snap, user_msg_id))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_group_member_turn_with_failover(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        member_key: &AccountKey,
        msg_id: &str,
        user_msg_id: &str,
        raw_user_content: &str,
        stage_instruction: Option<&str>,
        fallback_stage_instruction: Option<&str>,
        attachment: Option<&GroupAttachment>,
        hop_depth: u8,
        auto_channel: Option<&ProviderId>,
    ) -> Option<(AccountKey, String)> {
        let prepared = {
            let mut locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter_mut()
                .find(|group| group.id == group_id)?
                .messages
                .iter_mut()
                .find(|message| message.id == msg_id)?;
            let mut task = message.task.as_deref().cloned().unwrap_or_else(|| {
                GroupReplyTask::new(user_msg_id, raw_user_content, GroupTaskKind::Reply)
            });
            let previous = message.task.clone();
            task.instruction = stage_instruction.map(str::to_owned);
            task.fallback_instruction = fallback_stage_instruction.map(str::to_owned);
            task.attachment = attachment.cloned();
            if previous.as_deref() == Some(&task) {
                Ok(())
            } else {
                message.task = Some(Box::new(task));
                let result = locked.persist_message(msg_id);
                if result.is_err() {
                    if let Some(message) = locked
                        .store
                        .group_chats
                        .iter_mut()
                        .find(|group| group.id == group_id)
                        .and_then(|group| {
                            group
                                .messages
                                .iter_mut()
                                .find(|message| message.id == msg_id)
                        })
                    {
                        message.task = previous;
                    }
                }
                result
            }
        };
        if let Err(error) = prepared {
            self.update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                None,
                Some(Some(error)),
                false,
            )
            .await;
            return None;
        }

        if let Some(reply) = self
            .run_group_member_turn(
                app,
                group_id,
                member_key,
                msg_id,
                user_msg_id,
                raw_user_content,
                stage_instruction,
                fallback_stage_instruction,
                attachment,
                hop_depth,
            )
            .await
        {
            let mut locked = self.inner.lock().await;
            locked.group_channel_last_account.insert(
                (group_id.to_string(), member_key.provider_id.clone()),
                member_key.clone(),
            );
            locked.account_cooldown_until_ms.remove(member_key);
            return Some((member_key.clone(), reply));
        }

        let now = now_ms();
        let failover_snap = {
            let mut locked = self.inner.lock().await;
            locked
                .account_cooldown_until_ms
                .insert(member_key.clone(), now + AUTO_ROUTE_COOLDOWN_MS);
            if let Some(channel_pid) = auto_channel {
                let Some(g_idx) = locked
                    .store
                    .group_chats
                    .iter()
                    .position(|g| g.id == group_id)
                else {
                    return None;
                };
                let stop_ver = self.group_stop_version(group_id);
                // Failover is blocked while submission_unconfirmed is
                // set, for every provider (Gemini included once its
                // pre-send checkpoint lands): the original request may
                // already be running server-side, so handing the turn
                // to another account could ask twice.
                let can_failover = self.group_stop_version(group_id) == stop_ver
                    && locked.store.group_chats[g_idx]
                        .messages
                        .iter()
                        .find(|m| m.id == msg_id)
                        .is_some_and(|m| {
                            matches!(
                                m.status,
                                GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
                            ) && m.content.trim().is_empty()
                                && m.error.as_deref() != Some("已手动停止接力")
                                && !m
                                    .task
                                    .as_ref()
                                    .is_some_and(|task| task.submission_unconfirmed)
                        });
                if !can_failover {
                    return None;
                }
                let eligible_members = Self::collect_group_eligible_members_locked(&locked, g_idx);
                let excluded = [member_key.clone()];
                let Ok((next_key, next_alias)) = Self::select_auto_channel_account_locked(
                    &locked,
                    group_id,
                    channel_pid,
                    &eligible_members,
                    &excluded,
                    now,
                ) else {
                    return None;
                };

                locked
                    .account_last_assigned_ms
                    .insert(next_key.clone(), now);
                if let Some(m) = locked.store.group_chats[g_idx]
                    .messages
                    .iter_mut()
                    .find(|m| m.id == msg_id)
                {
                    m.sender = Some(next_key.clone());
                    m.sender_name = next_alias;
                    m.status = GroupReplyStatus::Queued;
                    m.error = None;
                    m.content.clear();
                }
                if let Some(um) = locked.store.group_chats[g_idx]
                    .messages
                    .iter_mut()
                    .find(|m| m.id == user_msg_id && m.role == "user")
                {
                    if let Some(slot) = um.targets.iter_mut().find(|t| *t == member_key) {
                        *slot = next_key.clone();
                    }
                }
                locked.persist_or_notify(MessageWrites::All);
                Some((next_key, Self::snapshot_from_locked(&locked)))
            } else {
                None
            }
        };

        if let Some((next_key, snap)) = failover_snap {
            self.emit_snapshot(app, &snap);
            if let Some(reply) = self
                .run_group_member_turn(
                    app,
                    group_id,
                    &next_key,
                    msg_id,
                    user_msg_id,
                    raw_user_content,
                    stage_instruction,
                    fallback_stage_instruction,
                    attachment,
                    hop_depth,
                )
                .await
            {
                let mut locked = self.inner.lock().await;
                locked.group_channel_last_account.insert(
                    (group_id.to_string(), next_key.provider_id.clone()),
                    next_key.clone(),
                );
                locked.account_cooldown_until_ms.remove(&next_key);
                return Some((next_key, reply));
            } else {
                let mut locked = self.inner.lock().await;
                locked
                    .account_cooldown_until_ms
                    .insert(next_key, now_ms() + AUTO_ROUTE_COOLDOWN_MS);
            }
        }

        None
    }

    /// Atomically persist the submission state (unconfirmed marker +
    /// submitted prompt + the sending provider's receipt) for one
    /// group reply task, rolling back in memory when the disk write
    /// fails. Extended with `gemini_receipt` (after `external_receipt`)
    /// instead of a dedicated Gemini helper: every call site lives in
    /// group_chat/group_execution, so all clear paths (definite
    /// rejection, abandon, WebView definite failure) clear the
    /// Gemini receipt together with the marker for free, and a
    /// Dot/Muse/Cue checkpoint cannot leave a stale Gemini receipt
    /// behind. Hark/Xiaodou keep their dedicated helpers.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn store_group_submission(
        &self,
        group_id: &str,
        msg_id: &str,
        receipt: Option<crate::protocol_dot::DotFollowupMeta>,
        muse_receipt: Option<crate::storage::MuseReceipt>,
        cue_receipt: Option<crate::storage::CueReceipt>,
        external_receipt: Option<crate::storage::ExternalReceipt>,
        gemini_receipt: Option<crate::storage::GeminiReceipt>,
        unconfirmed: bool,
        submitted_prompt: Option<&str>,
    ) -> Result<(), String> {
        let mut locked = self.inner.lock().await;
        let group_index = locked
            .store
            .group_chats
            .iter()
            .position(|group| group.id == group_id)
            .ok_or_else(|| "未找到原任务".to_string())?;
        let message_index = locked.store.group_chats[group_index]
            .messages
            .iter()
            .position(|message| message.id == msg_id)
            .ok_or_else(|| "未找到原任务".to_string())?;
        let task = locked.store.group_chats[group_index].messages[message_index]
            .task
            .as_mut()
            .ok_or_else(|| "未找到原任务".to_string())?;
        // While unconfirmed, never let a checkpoint destroy the stored
        // Dot receipt (room and/or ASB); see merge_dot_receipt. Same
        // protection for the Gemini receipt; see merge_gemini_receipt.
        let receipt = merge_dot_receipt(task.dot_receipt.clone(), receipt, unconfirmed);
        let gemini_receipt =
            merge_gemini_receipt(task.gemini_receipt.clone(), gemini_receipt, unconfirmed);
        // Hark/Xiaodou receipts are cleared as well: their
        // empty-shell receipts must not survive a clear (a task is
        // one member's turn, so a foreign receipt here is always a
        // stale shell).
        if task.submission_unconfirmed == unconfirmed
            && task.dot_receipt == receipt
            && task.muse_receipt == muse_receipt
            && task.hark_receipt.is_none()
            && task.xiaodou_receipt.is_none()
            && task.cue_receipt == cue_receipt
            && task.external_receipt == external_receipt
            && task.gemini_receipt == gemini_receipt
            && task.submitted_prompt.as_deref() == submitted_prompt
        {
            return Ok(());
        }
        // Stamp discipline: only an actual change writes stamps
        // (the no-op above returns first). The stamp is monotonic
        // against both previous stamps so same-ms writes and
        // clock rollback still order after any earlier clear;
        // clearing the marker (true -> false) records the same
        // stamp as the clear time.
        let stamp = Self::next_metadata_stamp(
            task.task_updated_at_ms.max(task.submission_cleared_at_ms),
            now_ms(),
        );
        let cleared_at_ms = if task.submission_unconfirmed && !unconfirmed {
            stamp
        } else {
            task.submission_cleared_at_ms
        };
        let previous = (
            std::mem::replace(&mut task.submission_unconfirmed, unconfirmed),
            std::mem::replace(&mut task.dot_receipt, receipt),
            std::mem::replace(&mut task.muse_receipt, muse_receipt),
            std::mem::replace(&mut task.hark_receipt, None),
            std::mem::replace(&mut task.xiaodou_receipt, None),
            std::mem::replace(&mut task.cue_receipt, cue_receipt),
            std::mem::replace(&mut task.external_receipt, external_receipt),
            std::mem::replace(&mut task.gemini_receipt, gemini_receipt),
            std::mem::replace(
                &mut task.submitted_prompt,
                submitted_prompt.map(str::to_owned),
            ),
            std::mem::replace(&mut task.task_updated_at_ms, stamp),
            std::mem::replace(&mut task.submission_cleared_at_ms, cleared_at_ms),
        );
        if let Err(error) = locked.persist_message(msg_id) {
            if let Some(task) = locked.store.group_chats[group_index].messages[message_index]
                .task
                .as_mut()
            {
                (
                    task.submission_unconfirmed,
                    task.dot_receipt,
                    task.muse_receipt,
                    task.hark_receipt,
                    task.xiaodou_receipt,
                    task.cue_receipt,
                    task.external_receipt,
                    task.gemini_receipt,
                    task.submitted_prompt,
                    task.task_updated_at_ms,
                    task.submission_cleared_at_ms,
                ) = previous;
            }
            return Err(error);
        }
        // Checkpoint landed: schedule a cloud push so other
        // devices see the receipt/marker without waiting for a
        // later write.
        self.mark_store_dirty();
        Ok(())
    }

    fn completed_group_reply_text(
        group: &GroupChatRecord,
        message: &GroupChatMessage,
    ) -> Option<String> {
        let mut replies = vec![message];
        let mut seen = HashSet::from([message.id.as_str()]);
        let mut next = 0;
        while let Some(reply) = replies.get(next).copied() {
            if matches!(
                reply.status,
                GroupReplyStatus::Queued
                    | GroupReplyStatus::Sending
                    | GroupReplyStatus::Streaming
                    | GroupReplyStatus::WaitingApproval
            ) {
                return None;
            }
            replies.extend(group.messages.iter().filter(|followup| {
                followup.role == "assistant"
                    && followup.reply_to_id.as_deref() == Some(reply.id.as_str())
                    && seen.insert(followup.id.as_str())
            }));
            next += 1;
        }
        Some(
            replies
                .into_iter()
                .filter(|reply| {
                    reply.status == GroupReplyStatus::Done && !reply.content.trim().is_empty()
                })
                .map(|reply| reply.content.as_str())
                .collect::<Vec<_>>()
                .join("\n\n"),
        )
    }

    /// True when the worker bubble itself or any of its follow-up
    /// bubbles (reply_to_id chain, same traversal as
    /// `completed_group_reply_text`) still carries an unconfirmed
    /// submission. Such a round must not be summarized or
    /// re-dispatched: the original request may already have run.
    fn group_reply_chain_has_unconfirmed(
        group: &GroupChatRecord,
        message: &GroupChatMessage,
    ) -> bool {
        let mut replies = vec![message];
        let mut seen = HashSet::from([message.id.as_str()]);
        let mut next = 0;
        while let Some(reply) = replies.get(next).copied() {
            if reply
                .task
                .as_ref()
                .is_some_and(|task| task.submission_unconfirmed)
            {
                return true;
            }
            replies.extend(group.messages.iter().filter(|followup| {
                followup.role == "assistant"
                    && followup.reply_to_id.as_deref() == Some(reply.id.as_str())
                    && seen.insert(followup.id.as_str())
            }));
            next += 1;
        }
        false
    }

    pub(super) fn commander_worker_results(
        group: &GroupChatRecord,
        user_msg_id: &str,
        round: u8,
    ) -> Result<Vec<(String, String, Result<String, String>)>, String> {
        let mut results = Vec::new();
        for message in &group.messages {
            let Some(task) = message.task.as_ref().filter(|task| {
                task.kind == GroupTaskKind::CommanderWorker
                    && task.user_msg_id == user_msg_id
                    && message.hop_depth == round
            }) else {
                continue;
            };
            // A worker whose submission is still unconfirmed may
            // already be running (and billing) server-side /
            // externally; treating it as an ordinary failure would
            // let the commander re-dispatch the same work. Block the
            // synthesis until the reply is pulled back read-only
            // (or, for external members with no sync channel, until
            // the user abandons it after manual verification).
            // Follow-up replies chained to the worker count too.
            // Ordinary failures (marker clear) still summarize as
            // failures below.
            if Self::group_reply_chain_has_unconfirmed(group, message) {
                return Err(Self::sync_not_ready_error(
                    "成员回复待确认，请先同步回复或核对后放弃等待，不要重新派单",
                ));
            }
            let text = Self::completed_group_reply_text(group, message)
                .ok_or_else(|| "本轮仍有成员在执行或待确认，请处理后再汇总".to_string())?;
            let result = if message.status == GroupReplyStatus::Done {
                Ok(text)
            } else {
                // The failure slot is forwarded into the commander
                // synthesis prompt: one sanitized line only, never
                // a raw error carrying a full URL (query tokens) or
                // a multi-line dump.
                Err(crate::protocol_client::sanitize_error_one_line(
                    message.error.as_deref().unwrap_or("成员尚未完成"),
                    200,
                ))
            };
            let (slot, label) = task.worker_label.clone().unwrap_or_else(|| {
                (
                    crate::group_orchestrator::slot_label(results.len()),
                    message.sender_name.clone(),
                )
            });
            results.push((slot, label, result));
        }
        if results.is_empty() {
            return Err("找不到这一轮的成员结果".to_string());
        }
        Ok(results)
    }

    pub(super) async fn continue_group_commander(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) -> Result<ManagerSnapshot, String> {
        let (task, member, text, round, snapshot) = {
            let locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再继续指挥".to_string());
            }
            let group = locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .ok_or_else(|| "未找到对应的群聊".to_string())?;
            let message = group
                .messages
                .iter()
                .find(|message| message.id == msg_id)
                .ok_or_else(|| "未找到原任务".to_string())?;
            let (task, member) = message
                .task
                .as_deref()
                .zip(message.sender.as_ref())
                .filter(|(task, _)| task.has_dispatch && message.status == GroupReplyStatus::Done)
                .ok_or_else(|| "该回复没有待执行的派单".to_string())?;
            let next_round = message.hop_depth + 1;
            let mut next_round_tasks = group
                .messages
                .iter()
                .filter(|other| other.hop_depth == next_round)
                .filter_map(|other| other.task.as_deref())
                .filter(|other_task| other_task.user_msg_id == task.user_msg_id);
            if next_round_tasks
                .clone()
                .any(|task| task.kind == GroupTaskKind::CommanderSummary)
            {
                return Err("下一轮已有汇总记录，请从该记录继续".to_string());
            }
            if next_round_tasks.any(|task| task.kind == GroupTaskKind::CommanderWorker) {
                // User-facing entry point: strip the sync-not-ready
                // contract prefix (the sync UI strips it itself).
                Self::commander_worker_results(group, &task.user_msg_id, next_round)
                    .map_err(Self::strip_sync_not_ready_prefix)?;
            }
            (
                task.clone(),
                member.clone(),
                message.content.clone(),
                message.hop_depth,
                Self::snapshot_from_locked(&locked),
            )
        };
        let manager = Arc::clone(self);
        let app = app.clone();
        let group_id = group_id.to_string();
        let msg_id = msg_id.to_string();
        tauri::async_runtime::spawn(async move {
            manager
                .run_group_commander_pipeline(
                    app,
                    group_id,
                    task.user_msg_id,
                    task.prompt,
                    member,
                    msg_id,
                    None,
                    Some((text, round)),
                )
                .await;
        });
        Ok(snapshot)
    }

    pub(super) async fn resume_group_workflow_after_recovery(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) {
        enum ResumeWorkflow {
            A2a {
                member: AccountKey,
                user_msg_id: String,
                prompt: String,
                hop_depth: u8,
                text: String,
            },
            Review {
                user_msg_id: String,
                prompt: String,
                completed: Vec<(String, String)>,
                remaining_jobs: Vec<(
                    usize,
                    AccountKey,
                    String,
                    Option<String>,
                    Option<ProviderId>,
                )>,
            },
            Commander,
        }
        let action = {
            let locked = self.inner.lock().await;
            locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    let message = group.messages.iter().find(|m| m.id == msg_id)?;
                    if message.status != GroupReplyStatus::Done {
                        return Some(ResumeWorkflow::Commander);
                    }
                    let task = message.task.as_ref()?;
                    if task.kind == GroupTaskKind::A2aRelay {
                        return Some(ResumeWorkflow::A2a {
                            member: message.sender.clone()?,
                            user_msg_id: task.user_msg_id.clone(),
                            prompt: task.prompt.clone(),
                            hop_depth: message.hop_depth,
                            text: message.content.clone(),
                        });
                    }
                    if task.kind == GroupTaskKind::Reply
                        && Self::is_group_review_stage(message.stage_label.as_deref())
                    {
                        let user_msg_id = task.user_msg_id.clone();
                        let prompt = task.prompt.clone();
                        let mut completed: Vec<(String, String)> = Vec::new();
                        let mut remaining_jobs = Vec::new();
                        for (idx, m) in group.messages.iter().enumerate() {
                            if m.role != "assistant" {
                                continue;
                            }
                            let Some(t) = m.task.as_ref() else {
                                continue;
                            };
                            if t.user_msg_id != user_msg_id
                                || t.kind != GroupTaskKind::Reply
                                || !Self::is_group_review_stage(m.stage_label.as_deref())
                            {
                                continue;
                            }
                            if m.status == GroupReplyStatus::Done {
                                let Some(ref mk) = m.sender else {
                                    continue;
                                };
                                let alias = Self::resolve_member_alias_locked(&locked, mk)
                                    .unwrap_or_else(|| mk.uuid.chars().take(6).collect());
                                completed.push((alias, m.content.clone()));
                            } else if m.status == GroupReplyStatus::Queued {
                                let Some(ref mk) = m.sender else {
                                    continue;
                                };
                                remaining_jobs.push((
                                    idx,
                                    mk.clone(),
                                    m.id.clone(),
                                    m.stage_label.clone(),
                                    m.auto_routed_channel.as_deref().and_then(ProviderId::parse),
                                ));
                            }
                        }
                        return Some(ResumeWorkflow::Review {
                            user_msg_id,
                            prompt,
                            completed,
                            remaining_jobs,
                        });
                    }
                    Some(ResumeWorkflow::Commander)
                })
        };
        match action {
            Some(ResumeWorkflow::A2a {
                member,
                user_msg_id,
                prompt,
                hop_depth,
                text,
            }) => {
                tauri::async_runtime::spawn(Arc::clone(self).run_group_a2a_chain(
                    app.clone(),
                    group_id.to_string(),
                    member,
                    msg_id.to_string(),
                    user_msg_id,
                    prompt,
                    hop_depth,
                    Some(text),
                ));
            }
            Some(ResumeWorkflow::Review {
                user_msg_id,
                prompt,
                completed,
                remaining_jobs,
            }) if !remaining_jobs.is_empty() => {
                tauri::async_runtime::spawn(Arc::clone(self).run_group_review_pipeline_from(
                    app.clone(),
                    group_id.to_string(),
                    user_msg_id,
                    prompt,
                    completed,
                    remaining_jobs,
                ));
            }
            _ => {
                let _ = self.continue_group_commander(app, group_id, msg_id).await;
            }
        }
    }

    /// Land a terminal Dot generation failure as the real-failure
    /// tier: clear the unconfirmed marker and every receipt (same
    /// store as the definite-rejection clear, stamps included) so
    /// the reply is manually retryable and auto-sync stops, keep
    /// any partial text as content under Error (never Done), and
    /// surface the plain reason. A task that changed under us
    /// (concurrent sync/retry) is left untouched. If the clear
    /// cannot persist, stay `sync_not_ready` so a later sync can
    /// re-hit the terminal signal and finish the clear.
    async fn fail_dot_unconfirmed_terminal(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
        task: &GroupReplyTask,
        reason: String,
        partial_text: &str,
    ) -> Result<Option<ManagerSnapshot>, String> {
        {
            let locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .and_then(|group| group.messages.iter().find(|message| message.id == msg_id));
            let still_ours = message.is_some_and(|message| {
                message.task.as_deref() == Some(task)
                    && matches!(
                        message.status,
                        GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
                    )
            });
            if !still_ours {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
        }
        self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None)
            .await
            .map_err(|_| Self::sync_not_ready_error("暂时无法核对原请求"))?;
        let partial = Self::clean_extracted_reply_text(partial_text);
        self.update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            (!partial.trim().is_empty()).then_some(partial),
            Some(Some(reason.clone())),
            true,
        )
        .await;
        Err(reason)
    }

    async fn recover_unconfirmed_group_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) -> Result<Option<ManagerSnapshot>, String> {
        let recovery = {
            let locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
            }
            locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
                .filter(|message| {
                    matches!(
                        message.status,
                        GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
                    )
                })
                .and_then(|message| {
                    let task = message
                        .task
                        .as_deref()
                        .filter(|task| task.submission_unconfirmed)?;
                    let member = message.sender.as_ref()?;
                    Some((task.clone(), member.clone(), locked.app_data_dir.clone()))
                })
        };
        let Some((task, member, app_data_dir)) = recovery else {
            return Ok(None);
        };
        // Dispatch by provider: each of the six protocol providers
        // recovers read-only via its own persisted receipt. This
        // entry point is reached unconditionally from retry, so a
        // non-Dot reply must never fall through to the Dot receipt
        // handling below (which misreported Muse/Hark/Xiaodou
        // replies as having no usable sync receipt). A provider sync
        // returning Ok(None) here means the unconfirmed reply has no
        // usable receipt: plain error, nothing may be resent.
        match unconfirmed_recover_route(&member.provider_id) {
            UnconfirmedRecoverRoute::Muse => {
                return match self
                    .sync_muse_group_message_reply(app, group_id, msg_id)
                    .await?
                {
                    Some(snapshot) => Ok(Some(snapshot)),
                    None => Err(
                        "原请求可能已提交，但没有可用的同步回执，请先在原会话确认执行结果"
                            .to_string(),
                    ),
                };
            }
            UnconfirmedRecoverRoute::HarkXiaodou => {
                return match self
                    .sync_hark_xiaodou_group_message_reply(app, group_id, msg_id)
                    .await?
                {
                    Some(snapshot) => Ok(Some(snapshot)),
                    None => Err(
                        "原请求可能已提交，但没有可用的同步回执，请先在原会话确认执行结果"
                            .to_string(),
                    ),
                };
            }
            UnconfirmedRecoverRoute::Cue => {
                return self
                    .sync_cue_group_message_reply(app, group_id, msg_id)
                    .await;
            }
            UnconfirmedRecoverRoute::Gemini => {
                // Gemini turns recover read-only via the persisted
                // receipt (retry pulls first, never resends); an
                // unconfirmed turn without a usable receipt errors
                // plainly inside the sync path instead of falling
                // through to the Dot-only error or a resend.
                return self
                    .sync_gemini_group_message_reply(app, group_id, msg_id)
                    .await;
            }
            UnconfirmedRecoverRoute::Unsupported => {
                // No receipt recovery for this provider; let the
                // caller's submission-unconfirmed guard report the
                // generic do-not-resend error instead of a Dot
                // receipt error.
                return Ok(None);
            }
            UnconfirmedRecoverRoute::Dot => {}
        }
        if member.provider_id.is_external() || task.external_receipt.is_some() {
            // External members (API/CLI/built-in brain) have no
            // read-only sync channel: never promise 同步回复, never
            // resend. The only path is manual verification, then
            // 放弃等待 (abandon) before a manual retry.
            return Err(
                "外部成员（API/CLI/内置大脑）没有同步通道，原请求可能已提交；请先核对执行结果，确认后点击「我已核对，放弃等待」再手动重试，不要直接重发".to_string(),
            );
        }
        // No usable receipt (neither room nor ASB): plain error, the
        // frontend must not auto-retry and nothing may be resent.
        let Some(receipt) = task
            .dot_receipt
            .as_ref()
            .filter(|receipt| receipt.asb.is_some() || !receipt.room_id.trim().is_empty())
        else {
            return Err(
                "原请求可能已提交，但没有可用的同步回执，请先在原会话确认执行结果".to_string(),
            );
        };
        let base_key = base_account_key(&member);
        let proxy = {
            let locked = self.inner.lock().await;
            let account = Self::find_group_member_account_locked(&locked, &member)
                .ok_or_else(|| "找不到原任务账号".to_string())?;
            Self::resolve_account_effective_proxy(&locked.store, account)?
        };
        let cookie = self
            .read_protocol_cookie_header_for_key(app, &base_key)
            .await
            .unwrap_or_default();
        let profile_dir = app_data_dir.join("profiles").join(&base_key.uuid);
        // Read-only recovery, never a resend. An ASB receipt is polled
        // first; only when it is not ready yet (still generating / empty /
        // temporarily unverifiable) and a room receipt also exists do we
        // fall back to the room poll. `sync_not_ready:` (see
        // SYNC_NOT_READY_PREFIX) means the frontend may auto-retry later;
        // a conclusive auth failure stays plain instead of promising a
        // later retry will work. An explicit terminal generation
        // failure on either view is the real-failure tier instead:
        // plain error, marker + receipt cleared, manually retryable
        // (see `dot_terminal_failure_decision` for the cross-view
        // precedence; a still-generating other view keeps it
        // not-ready so a long task is never killed early).
        let mut asb_snapshot = None;
        let mut asb_unverifiable = false;
        let mut asb_needs_auth = None;
        if receipt.asb.is_some() {
            match crate::protocol_dot::poll_asb_dot_messages(
                &profile_dir,
                proxy.as_ref(),
                &cookie,
                receipt,
            )
            .await
            {
                crate::protocol_client::ProtocolOutcome::Ok(snapshot) => {
                    asb_snapshot = Some(snapshot);
                }
                crate::protocol_client::ProtocolOutcome::NeedsAuth(reason) => {
                    asb_needs_auth = Some(reason);
                }
                _ => asb_unverifiable = true,
            }
        }
        let asb_completed = asb_snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.terminal_failure.is_none()
                && !snapshot.in_progress
                && !snapshot.text.trim().is_empty()
        });
        let response = if asb_completed {
            asb_snapshot.take().expect("checked completed")
        } else if !receipt.room_id.trim().is_empty() {
            let room_response = crate::protocol_dot::poll_room_dot_messages(
                &profile_dir,
                proxy.as_ref(),
                &cookie,
                receipt,
                true,
            )
            .await;
            match room_response {
                crate::protocol_client::ProtocolOutcome::Ok(room_snapshot) => {
                    if let Some((reason, partial)) = dot_terminal_failure_decision(
                        asb_snapshot.as_ref(),
                        Some(&room_snapshot),
                    ) {
                        return self
                            .fail_dot_unconfirmed_terminal(
                                app, group_id, msg_id, &task, reason, &partial,
                            )
                            .await;
                    }
                    room_snapshot
                }
                crate::protocol_client::ProtocolOutcome::NeedsAuth(reason) => {
                    // A known terminal failure is conclusive even
                    // when the room view now needs auth: land the
                    // failure instead of stranding the marker.
                    if let Some((reason, partial)) =
                        dot_terminal_failure_decision(asb_snapshot.as_ref(), None)
                    {
                        return self
                            .fail_dot_unconfirmed_terminal(
                                app, group_id, msg_id, &task, reason, &partial,
                            )
                            .await;
                    }
                    return Err(reason);
                }
                crate::protocol_client::ProtocolOutcome::FallbackWebView(_)
                | crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => {
                    if let Some((reason, partial)) =
                        dot_terminal_failure_decision(asb_snapshot.as_ref(), None)
                    {
                        return self
                            .fail_dot_unconfirmed_terminal(
                                app, group_id, msg_id, &task, reason, &partial,
                            )
                            .await;
                    }
                    return Err(Self::sync_not_ready_error("暂时无法核对原请求"));
                }
            }
        } else if let Some((reason, partial)) =
            dot_terminal_failure_decision(asb_snapshot.as_ref(), None)
        {
            return self
                .fail_dot_unconfirmed_terminal(app, group_id, msg_id, &task, reason, &partial)
                .await;
        } else if let Some(reason) = asb_needs_auth {
            return Err(reason);
        } else if asb_unverifiable {
            return Err(Self::sync_not_ready_error("暂时无法核对原请求"));
        } else {
            return Err(Self::sync_not_ready_error("原请求尚未返回完整结果"));
        };
        if response.terminal_failure.is_some() {
            // Terminal signal suppressed only because the other
            // view still reports generating: stay not-ready, and
            // never let the partial text solidify as Done below.
            return Err(Self::sync_not_ready_error("原请求尚未返回完整结果"));
        }
        // Partial-reply guard, before the Streaming flip below:
        // in_progress (complete=false), empty text, or a missing
        // dispatch block stays sync_not_ready for auto re-pull;
        // a terminal failure was already landed as the
        // real-failure tier above (or suppressed just above), so
        // an in_progress snapshot here is ordinary
        // still-generating.
        if !group_reply_solidifiable(
            !response.in_progress,
            task.await_dispatch,
            &response.text,
        ) || response.text.trim().is_empty()
        {
            return Err(Self::sync_not_ready_error("原请求尚未返回完整结果"));
        }
        let text = Self::clean_extracted_reply_text(&response.text);
        if text.trim().is_empty() {
            return Err(Self::sync_not_ready_error("原请求尚未返回完整结果"));
        }
        let hop_depth = {
            let mut locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter_mut()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter_mut()
                        .find(|message| message.id == msg_id)
                })
                .ok_or_else(|| "未找到原任务".to_string())?;
            if message.task.as_deref() != Some(&task)
                || !matches!(
                    message.status,
                    GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
                )
            {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            if response.messages.len() == 1 {
                message.remote_id = Some(response.messages[0].id.clone());
            }
            message.status = GroupReplyStatus::Streaming;
            message.hop_depth
        };
        self.update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Done,
            Some(text),
            Some(None),
            true,
        )
        .await;
        if !task.await_dispatch && !receipt.room_id.trim().is_empty() {
            let mut receipt = receipt.clone();
            receipt.initial_remote_ids = response
                .messages
                .into_iter()
                .map(|message| message.id)
                .collect();
            let profile_dir = app_data_dir.join("profiles").join(&base_key.uuid);
            self.spawn_group_dot_followup_watcher(
                app,
                group_id.to_string(),
                member,
                base_key.uuid,
                msg_id.to_string(),
                task.user_msg_id,
                task.prompt,
                profile_dir,
                proxy,
                cookie,
                hop_depth,
                receipt,
            );
        }
        self.resume_group_workflow_after_recovery(app, group_id, msg_id)
            .await;
        Ok(Some(self.get_snapshot().await))
    }

    /// Escape hatch for an unconfirmed submission that left no
    /// usable sync receipt (Dot, Muse, Hark, Xiaodou, Cue or Gemini;
    /// empty shells do not count, see
    /// `task_has_usable_sync_receipt`), or an external
    /// API/CLI/brain member (no sync channel at all, so its
    /// `external_receipt` never blocks abandoning): after explicit
    /// user confirmation, clear the unconfirmed marker and all
    /// receipts (the six provider receipts and the external
    /// receipt) so the message can be retried manually. Never
    /// resends anything by itself, and refuses whenever a usable
    /// sync receipt exists (those must go through the read-only
    /// sync path instead).
    pub async fn abandon_unconfirmed_group_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: String,
        msg_id: String,
        confirmed: bool,
    ) -> Result<ManagerSnapshot, String> {
        if !confirmed {
            return Err("请先确认放弃该待确认请求".to_string());
        }
        // Guard, clear and persist happen under one lock hold: a
        // concurrent sync or checkpoint cannot land a usable
        // receipt (or flip the status) between the guard check and
        // the clear, and a persist failure rolls the message back
        // to its exact prior task/error instead of leaving a
        // half-cleared marker behind.
        let snapshot = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再放弃".to_string());
            }
            let group_index = locked
                .store
                .group_chats
                .iter()
                .position(|group| group.id == group_id)
                .ok_or_else(|| "未找到原任务".to_string())?;
            let message_index = locked.store.group_chats[group_index]
                .messages
                .iter()
                .position(|message| message.id == msg_id)
                .ok_or_else(|| "未找到原任务".to_string())?;
            let message = &locked.store.group_chats[group_index].messages[message_index];
            Self::abandon_unconfirmed_guard(
                message.status,
                message.task.as_deref(),
                confirmed,
                crate::storage::now_ms(),
            )?;
            let previous_task = message.task.clone();
            let previous_error = message.error.clone();
            let message = &mut locked.store.group_chats[group_index].messages[message_index];
            if let Some(task) = message.task.as_mut() {
                Self::clear_abandoned_unconfirmed_task(task);
            }
            // Replace the stale unconfirmed-era error wording so the
            // bubble does not keep telling the user to sync a reply
            // they just abandoned; status stays Error/NeedsAuth so
            // manual retry remains available.
            message.error = Some("已放弃待确认请求，可手动重试".to_string());
            if let Err(error) = locked.persist_message(&msg_id) {
                let message = &mut locked.store.group_chats[group_index].messages[message_index];
                message.task = previous_task;
                message.error = previous_error;
                return Err(error);
            }
            Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snapshot);
        Ok(snapshot)
    }

    pub async fn retry_group_message(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: String,
        msg_id: String,
        resume_commander: bool,
    ) -> Result<ManagerSnapshot, String> {
        if resume_commander {
            return self.continue_group_commander(app, &group_id, &msg_id).await;
        }
        match self
            .recover_unconfirmed_group_reply(app, &group_id, &msg_id)
            .await
        {
            Ok(Some(snapshot)) => return Ok(snapshot),
            Ok(None) => {}
            // The retry entry point is not the sync UI, so it does not
            // strip the sync-not-ready prefix; do it here instead of
            // leaking the raw contract prefix into the notice.
            Err(error) => {
                return Err(Self::sync_not_ready_detail(&error)
                    .map(|detail| format!("{detail}，请点击「同步回复」确认，不要重发"))
                    .unwrap_or(error));
            }
        }
        let (snap, member_key, task, hop_depth, auto_ch, run_msg_id) = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再重试".to_string());
            }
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
                .ok_or_else(|| "未找到可重试的回复消息".to_string())?;

            let target_msg = &locked.store.group_chats[g_idx].messages[msg_idx];
            let summarize_again = target_msg.status == GroupReplyStatus::Done
                && target_msg
                    .task
                    .as_ref()
                    .is_some_and(|task| task.kind == GroupTaskKind::CommanderSummary);
            if !summarize_again
                && !matches!(
                    target_msg.status,
                    GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
                )
            {
                return Err("仅支持重试失败的任务或重新汇总".to_string());
            }
            if let Some(task) = target_msg
                .task
                .as_deref()
                .filter(|task| task.submission_unconfirmed)
            {
                let external = task.external_receipt.is_some()
                    || target_msg
                        .sender
                        .as_ref()
                        .is_some_and(|member| member.provider_id.is_external());
                return Err(if external {
                    "外部成员（API/CLI/内置大脑）没有同步通道，原请求可能已提交；请先核对执行结果，确认后点击「我已核对，放弃等待」再手动重试，不要直接重发".to_string()
                } else {
                    "原请求可能已提交，请点击「同步回复」拉取原回复，不要重发"
                        .to_string()
                });
            }
            let member_key = target_msg
                .sender
                .clone()
                .ok_or_else(|| "找不到该消息对应的成员".to_string())?;
            let hop_depth = target_msg.hop_depth;
            let auto_ch = target_msg
                .auto_routed_channel
                .as_deref()
                .and_then(ProviderId::parse);

            let member_available = if member_key.provider_id.is_external() {
                locked
                    .store
                    .external_agents
                    .iter()
                    .any(|e| e.account_key() == member_key)
            } else {
                Self::find_group_member_account_locked(&locked, &member_key).is_some_and(|acc| {
                    acc.auth_state != AuthState::LoggedOut
                        && resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
                })
            };
            if !member_available {
                return Err("该成员当前未登录或配置不可用，请先检查成员状态".to_string());
            }

            let group = &locked.store.group_chats[g_idx];
            let mut task = if let Some(task) = target_msg.task.as_deref() {
                task.clone()
            } else {
                if target_msg.stage_label.is_some() || hop_depth > 0 {
                    return Err("这条记录缺少原任务指令，请从原问题重新开始".to_string());
                }
                let parent = group.messages[..msg_idx]
                    .iter()
                    .rev()
                    .find(|message| message.role == "user")
                    .filter(|message| message.targets.contains(&member_key))
                    .ok_or_else(|| "找不到对应的原始提问消息，请重新发送".to_string())?;
                let prompt = if parent.content.trim().is_empty() {
                    "请查看并处理我上传的附件。"
                } else {
                    &parent.content
                };
                GroupReplyTask::new(&parent.id, prompt, GroupTaskKind::Reply)
            };
            let stage_label = target_msg.stage_label.as_deref();
            if task.instruction.is_none() && Self::is_group_review_stage(stage_label) {
                let mut earlier_stages = group.messages[..msg_idx]
                    .iter()
                    .filter(|message| {
                        Self::is_group_review_stage(message.stage_label.as_deref())
                            && message.task.as_ref().is_some_and(|earlier_task| {
                                earlier_task.user_msg_id == task.user_msg_id
                            })
                    })
                    .peekable();
                if stage_label != Some("方案初稿")
                    && !earlier_stages
                        .peek()
                        .is_some_and(|draft| draft.stage_label.as_deref() == Some("方案初稿"))
                {
                    return Err("请先完成前序评审阶段".to_string());
                }
                let mut completed = Vec::new();
                for earlier in earlier_stages {
                    let text = Self::completed_group_reply_text(group, earlier)
                        .filter(|text| earlier.status == GroupReplyStatus::Done && !text.is_empty())
                        .ok_or_else(|| "请先完成前序评审阶段".to_string())?;
                    completed.push((earlier.sender_name.clone(), text));
                }
                let (instruction, fallback, attachment) =
                    Self::build_group_review_stage(&member_key, stage_label, &completed);
                task.instruction = Some(instruction);
                task.fallback_instruction = fallback;
                task.attachment = attachment;
            }
            if summarize_again {
                if group.messages.iter().any(|message| {
                    message.hop_depth == hop_depth
                        && matches!(
                            message.status,
                            GroupReplyStatus::Queued
                                | GroupReplyStatus::Sending
                                | GroupReplyStatus::Streaming
                        )
                        && message.task.as_ref().is_some_and(|other| {
                            other.kind == GroupTaskKind::CommanderSummary
                                && other.user_msg_id == task.user_msg_id
                        })
                }) {
                    return Err("该轮已在重新汇总".to_string());
                }
                let results = Self::commander_worker_results(group, &task.user_msg_id, hop_depth)
                    .map_err(Self::strip_sync_not_ready_prefix)?;
                task.instruction = Some(
                    crate::group_orchestrator::build_commander_synthesis_instruction(
                        hop_depth,
                        hop_depth,
                        &task.prompt,
                        &results,
                        member_key.provider_id.is_hark(),
                    ),
                );
                task.await_dispatch = false;
                task.commander_round_limit = Some(hop_depth);
                task.has_dispatch = false;
            }

            let run_msg_id = if summarize_again {
                let mut message = target_msg.clone();
                message.id = Uuid::new_v4().hyphenated().to_string();
                message.created_at_ms = now_ms();
                message.content.clear();
                message.error = None;
                message.pending_approval = None;
                message.remote_id = None;
                message.media.clear();
                message.note_actions.clear();
                message.reply_to_id = Some(msg_id.clone());
                message.stage_label = Some(format!("重新汇总 · R{hop_depth}"));
                message.status = GroupReplyStatus::Queued;
                message.task = Some(Box::new(task.clone()));
                let summary_id = message.id.clone();
                locked.store.group_chats[g_idx].messages.push(message);
                if let Err(error) = locked.persist_metadata() {
                    locked.store.group_chats[g_idx].messages.pop();
                    return Err(error);
                }
                summary_id
            } else {
                let msg_mut = &mut locked.store.group_chats[g_idx].messages[msg_idx];
                let prev_status = msg_mut.status;
                let prev_content = std::mem::take(&mut msg_mut.content);
                let prev_error = msg_mut.error.take();
                let prev_approval = msg_mut.pending_approval.take();
                let prev_task = msg_mut.task.replace(Box::new(task.clone()));
                msg_mut.status = GroupReplyStatus::Queued;
                if let Err(err) = locked.persist() {
                    let msg_revert = &mut locked.store.group_chats[g_idx].messages[msg_idx];
                    msg_revert.status = prev_status;
                    msg_revert.content = prev_content;
                    msg_revert.error = prev_error;
                    msg_revert.pending_approval = prev_approval;
                    msg_revert.task = prev_task;
                    return Err(err);
                }
                if let Ok(mut map) = self.group_webview_interactions.lock() {
                    map.remove(&msg_id);
                }
                msg_id
            };

            (
                Self::snapshot_from_locked(&locked),
                member_key,
                task,
                hop_depth,
                auto_ch,
                run_msg_id,
            )
        };

        self.emit_snapshot(app, &snap);

        let mgr = Arc::clone(self);
        let app_handle = app.clone();
        let gid = group_id.clone();
        let mid = run_msg_id;
        tauri::async_runtime::spawn(async move {
            if task.kind == GroupTaskKind::CommanderPlan {
                mgr.run_group_commander_pipeline(
                    app_handle,
                    gid,
                    task.user_msg_id,
                    task.prompt,
                    member_key,
                    mid,
                    auto_ch,
                    None,
                )
                .await;
                return;
            }
            if task.kind == GroupTaskKind::A2aRelay {
                mgr.run_group_a2a_chain(
                    app_handle,
                    gid,
                    member_key,
                    mid,
                    task.user_msg_id,
                    task.prompt,
                    hop_depth,
                    None,
                )
                .await;
                return;
            }
            let reply = mgr
                .run_group_member_turn_with_failover(
                    &app_handle,
                    &gid,
                    &member_key,
                    &mid,
                    &task.user_msg_id,
                    &task.prompt,
                    task.instruction.as_deref(),
                    task.fallback_instruction.as_deref(),
                    task.attachment.as_ref(),
                    hop_depth,
                    auto_ch.as_ref(),
                )
                .await;
            if reply.is_some() && task.kind == GroupTaskKind::CommanderSummary {
                let _ = mgr.continue_group_commander(&app_handle, &gid, &mid).await;
            }
        });

        Ok(snap)
    }

    /// Read-only Muse reply sync via the persisted receipt
    /// (session id + node id -> /chat/history). Returns Ok(None) when
    /// the message is not a Muse reply with a receipt, so the caller
    /// falls back to the legacy desktop WebView sync. Works on mobile:
    /// no WebView involved. Never resends the original message.
    ///
    /// Error contract: see `SYNC_NOT_READY_PREFIX`.
    async fn sync_muse_group_message_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) -> Result<Option<ManagerSnapshot>, String> {
        let (member, task, receipt, previous_status, member_lock, proxy) = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
            }
            let Some(message) = locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter()
                        .find(|message| message.id == msg_id && message.role == "assistant")
                })
            else {
                return Err("未找到可同步的回复消息".to_string());
            };
            let Some(member) = message.sender.clone().filter(|m| m.provider_id.is_muse()) else {
                return Ok(None);
            };
            let Some(task) = message.task.as_deref().cloned() else {
                return Ok(None);
            };
            let Some(receipt) = task
                .muse_receipt
                .clone()
                .filter(|r| !r.session_id.trim().is_empty() && !r.node_id.trim().is_empty())
            else {
                return Ok(None);
            };
            if matches!(
                message.status,
                GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
            ) {
                return Err(Self::sync_not_ready_error("回复还在生成中，稍后自动同步"));
            }
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            let account = Self::find_group_member_account_locked(&locked, &member)
                .filter(|acc| {
                    acc.auth_state != AuthState::LoggedOut
                        && resolve_provider(&acc.provider_id).is_some_and(|spec| spec.info.enabled)
                })
                .ok_or_else(|| "该成员当前未登录或配置不可用，请先检查成员状态".to_string())?;
            let proxy = Self::resolve_account_effective_proxy(&locked.store, account)?;
            let previous_status = message.status;
            let member_lock = Arc::clone(
                locked
                    .group_member_locks
                    .entry(base_account_key(&member))
                    .or_default(),
            );
            (member, task, receipt, previous_status, member_lock, proxy)
        };

        let _member_guard = member_lock
            .try_lock()
            .map_err(|_| Self::sync_not_ready_error("该成员正在处理其他任务，稍后自动同步"))?;
        let base_key = base_account_key(&member);
        let cookie = self
            .read_protocol_cookie_header_for_key(app, &base_key)
            .await
            .unwrap_or_default();
        if cookie.trim().is_empty() {
            return Err("该成员当前未登录，请先登录后再同步回复".to_string());
        }

        let reply = match crate::protocol_muse::sync_muse_reply_from_history(
            proxy.as_ref(),
            &cookie,
            &receipt,
        )
        .await
        {
            crate::protocol_muse::MuseHistorySyncOutcome::Completed(reply) => reply,
            crate::protocol_muse::MuseHistorySyncOutcome::NotReady(reason) => {
                return Err(Self::sync_not_ready_error(reason));
            }
            crate::protocol_muse::MuseHistorySyncOutcome::Failed(reason) => {
                return Err(reason);
            }
        };
        // Partial-reply guard before the Streaming flip below.
        // `Completed` is the protocol completeness proof (no
        // separate complete flag on the reply; partial output
        // stays NotReady), so complete=true here; the dispatch
        // half still blocks solidifying a commander reply whose
        // dispatch block has not fully arrived.
        if !group_reply_solidifiable(true, task.await_dispatch, &reply.text) {
            return Err(Self::sync_not_ready_error("回复还在生成中，稍后自动同步"));
        }
        let (clean_text, cached_media) = self
            .process_reply_text_and_media(
                reply.text,
                reply.media,
                &member.provider_id,
                proxy.as_ref(),
                &cookie,
            )
            .await;
        if clean_text.trim().is_empty() && cached_media.is_empty() {
            return Err(Self::sync_not_ready_error("回复还在生成中，稍后自动同步"));
        }

        {
            let mut locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter_mut()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter_mut()
                        .find(|message| message.id == msg_id && message.role == "assistant")
                })
                .ok_or_else(|| "未找到可同步的回复消息".to_string())?;
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            if message.status != previous_status
                || message.sender.as_ref() != Some(&member)
                || message.task.as_deref() != Some(&task)
            {
                return Err("任务状态已更新，请刷新后再同步".to_string());
            }
            if previous_status != GroupReplyStatus::Done {
                message.status = GroupReplyStatus::Streaming;
            }
        }
        if !cached_media.is_empty() {
            self.update_group_message_media(app, group_id, msg_id, cached_media)
                .await;
        }
        // Done clears submission_unconfirmed + muse_receipt and persists
        // (with receipt rollback on persist failure).
        let updated = self
            .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(clean_text),
                Some(None),
                true,
            )
            .await;
        if !updated {
            return Err("同步回复落盘失败，请稍后重试同步".to_string());
        }
        drop(_member_guard);
        if previous_status != GroupReplyStatus::Done {
            self.resume_group_workflow_after_recovery(app, group_id, msg_id)
                .await;
        }
        Ok(Some(self.get_snapshot().await))
    }

    /// Read-only Hark/Xiaodou reply sync via the persisted receipt
    /// (Hark cid / Xiaodou local message id -> protocol history).
    /// Returns Ok(None) when the message is not a Hark/Xiaodou reply
    /// with a usable receipt, so the caller falls back to the legacy
    /// path (desktop WebView sync; explicit notice on mobile). Works
    /// on mobile: no WebView involved. Never resends the original
    /// message and never touches sync credentials.
    ///
    /// Error contract matches the Muse sync: `sync_not_ready:`
    /// prefix = reply not complete yet, frontend may auto-retry;
    /// plain error = real failure (not logged in, network, task gone).
    async fn sync_hark_xiaodou_group_message_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) -> Result<Option<ManagerSnapshot>, String> {
        let (member, task, receipt, previous_status, member_lock, proxy) = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
            }
            let Some(message) = locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter()
                        .find(|message| message.id == msg_id && message.role == "assistant")
                })
            else {
                return Err("未找到可同步的回复消息".to_string());
            };
            let Some(member) = message
                .sender
                .clone()
                .filter(|m| m.provider_id.is_hark() || m.provider_id.is_xiaodou())
            else {
                return Ok(None);
            };
            let Some(task) = message.task.as_deref().cloned() else {
                return Ok(None);
            };
            let receipt = if member.provider_id.is_hark() {
                task.hark_receipt
                    .clone()
                    .filter(|r| !r.cid.trim().is_empty())
                    .map(ReceiptSyncKind::Hark)
            } else {
                task.xiaodou_receipt
                    .clone()
                    .filter(|r| !r.local_msg_id.trim().is_empty())
                    .map(ReceiptSyncKind::Xiaodou)
            };
            let Some(receipt) = receipt else {
                return Ok(None);
            };
            if matches!(
                message.status,
                GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
            ) {
                return Err("sync_not_ready:回复还在生成中，稍后自动同步".to_string());
            }
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            let account = Self::find_group_member_account_locked(&locked, &member)
                .filter(|acc| {
                    acc.auth_state != AuthState::LoggedOut
                        && resolve_provider(&acc.provider_id).is_some_and(|spec| spec.info.enabled)
                })
                .ok_or_else(|| "该成员当前未登录或配置不可用，请先检查成员状态".to_string())?;
            let proxy = Self::resolve_account_effective_proxy(&locked.store, account)?;
            let previous_status = message.status;
            let member_lock = Arc::clone(
                locked
                    .group_member_locks
                    .entry(base_account_key(&member))
                    .or_default(),
            );
            (member, task, receipt, previous_status, member_lock, proxy)
        };

        let _member_guard = member_lock
            .try_lock()
            .map_err(|_| "sync_not_ready:该成员正在处理其他任务，稍后自动同步".to_string())?;
        let base_key = base_account_key(&member);
        let cookie = self
            .read_protocol_cookie_header_for_key(app, &base_key)
            .await
            .unwrap_or_default();
        if cookie.trim().is_empty() {
            return Err("该成员当前未登录，请先登录后再同步回复".to_string());
        }

        // Read-only protocol pull by receipt; mirrors the Muse call
        // shape (proxy, cookie, receipt) -> Completed/NotReady/Failed.
        let outcome = match &receipt {
            ReceiptSyncKind::Hark(receipt) => {
                match crate::protocol_hark::sync_hark_reply_from_history(
                    proxy.as_ref(),
                    &cookie,
                    receipt,
                    task.submitted_prompt.as_deref(),
                )
                .await
                {
                    crate::protocol_hark::HarkHistorySyncOutcome::Completed(reply) => {
                        ReceiptSyncOutcome::Completed(reply)
                    }
                    crate::protocol_hark::HarkHistorySyncOutcome::NotReady(reason) => {
                        ReceiptSyncOutcome::NotReady(reason)
                    }
                    crate::protocol_hark::HarkHistorySyncOutcome::Failed(reason) => {
                        ReceiptSyncOutcome::Failed(reason)
                    }
                }
            }
            ReceiptSyncKind::Xiaodou(receipt) => {
                match crate::protocol_xiaodou::sync_xiaodou_reply_from_history(
                    proxy.as_ref(),
                    &cookie,
                    receipt,
                )
                .await
                {
                    crate::protocol_xiaodou::XiaodouHistorySyncOutcome::Completed(reply) => {
                        ReceiptSyncOutcome::Completed(reply)
                    }
                    crate::protocol_xiaodou::XiaodouHistorySyncOutcome::NotReady(reason) => {
                        ReceiptSyncOutcome::NotReady(reason)
                    }
                    crate::protocol_xiaodou::XiaodouHistorySyncOutcome::Failed(reason) => {
                        ReceiptSyncOutcome::Failed(reason)
                    }
                }
            }
        };
        let reply = match outcome {
            ReceiptSyncOutcome::Completed(reply) => reply,
            ReceiptSyncOutcome::NotReady(reason) => {
                return Err(format!("sync_not_ready:{reason}"));
            }
            ReceiptSyncOutcome::Failed(reason) => {
                return Err(reason);
            }
        };
        // Partial-reply guard before the Streaming flip below.
        // `Completed` is the protocol completeness proof (no
        // separate complete flag on the reply; partial output
        // stays NotReady), so complete=true here; the dispatch
        // half still blocks solidifying a commander reply whose
        // dispatch block has not fully arrived.
        if !group_reply_solidifiable(true, task.await_dispatch, &reply.text) {
            return Err("sync_not_ready:回复还在生成中，稍后自动同步".to_string());
        }
        let (clean_text, cached_media) = self
            .process_reply_text_and_media(
                reply.text,
                reply.media,
                &member.provider_id,
                proxy.as_ref(),
                &cookie,
            )
            .await;
        if clean_text.trim().is_empty() && cached_media.is_empty() {
            return Err("sync_not_ready:回复还在生成中，稍后自动同步".to_string());
        }

        {
            let mut locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter_mut()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter_mut()
                        .find(|message| message.id == msg_id && message.role == "assistant")
                })
                .ok_or_else(|| "未找到可同步的回复消息".to_string())?;
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            if message.status != previous_status
                || message.sender.as_ref() != Some(&member)
                || message.task.as_deref() != Some(&task)
            {
                return Err("任务状态已更新，请刷新后再同步".to_string());
            }
            if previous_status != GroupReplyStatus::Done {
                message.status = GroupReplyStatus::Streaming;
            }
        }
        if !cached_media.is_empty() {
            self.update_group_message_media(app, group_id, msg_id, cached_media)
                .await;
        }
        // Done clears submission_unconfirmed + hark/xiaodou receipt and
        // persists (with receipt rollback on persist failure).
        let updated = self
            .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(clean_text),
                Some(None),
                true,
            )
            .await;
        if !updated {
            return Err("同步回复落盘失败，请稍后重试同步".to_string());
        }
        drop(_member_guard);
        if previous_status != GroupReplyStatus::Done {
            self.resume_group_workflow_after_recovery(app, group_id, msg_id)
                .await;
        }
        Ok(Some(self.get_snapshot().await))
    }

    /// Read-only Cue reply sync via the persisted receipt
    /// (session uid + client user_message id -> getSessionView).
    /// Returns Ok(None) when the message is not a Cue reply, or a Cue
    /// reply that is neither unconfirmed nor receipt-bearing (retry is
    /// genuinely available then). A Cue reply that is unconfirmed but
    /// has no receipt (submitted before receipts existed) gets a plain
    /// error instead of falling through to a misleading retry hint.
    /// Works on mobile: no WebView involved. Never resends.
    ///
    /// Error contract mirrors Muse: `sync_not_ready:` prefix = reply
    /// not complete yet, frontend may auto-retry.
    async fn sync_cue_group_message_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) -> Result<Option<ManagerSnapshot>, String> {
        let (member, task, receipt, previous_status, hop_depth, member_lock, proxy) = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
            }
            let Some(group) = locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
            else {
                return Err("未找到可同步的回复消息".to_string());
            };
            let Some(message) = group
                .messages
                .iter()
                .find(|message| message.id == msg_id && message.role == "assistant")
            else {
                return Err("未找到可同步的回复消息".to_string());
            };
            let Some(member) = message.sender.clone().filter(|m| m.provider_id.is_cue()) else {
                return Ok(None);
            };
            let Some(task) = message.task.as_deref().cloned() else {
                return Ok(None);
            };
            let receipt = task
                .cue_receipt
                .clone()
                .filter(|r| !r.session_uid.trim().is_empty() && !r.user_msg_id.trim().is_empty());
            let Some(receipt) = receipt else {
                if task.submission_unconfirmed {
                    return Err("原请求缺少 Cue 同步回执，请先在原会话确认执行结果".to_string());
                }
                return Ok(None);
            };
            if matches!(
                message.status,
                GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
            ) {
                return Err("sync_not_ready:回复还在生成中，稍后自动同步".to_string());
            }
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            let account = Self::find_group_member_account_locked(&locked, &member)
                .filter(|acc| {
                    acc.auth_state != AuthState::LoggedOut
                        && resolve_provider(&acc.provider_id).is_some_and(|spec| spec.info.enabled)
                })
                .ok_or_else(|| "该成员当前未登录或配置不可用，请先检查成员状态".to_string())?;
            let proxy = Self::resolve_account_effective_proxy(&locked.store, account)?;
            let previous_status = message.status;
            let hop_depth = message.hop_depth;
            let member_lock = Arc::clone(
                locked
                    .group_member_locks
                    .entry(base_account_key(&member))
                    .or_default(),
            );
            (
                member,
                task,
                receipt,
                previous_status,
                hop_depth,
                member_lock,
                proxy,
            )
        };

        let _member_guard = member_lock
            .try_lock()
            .map_err(|_| "sync_not_ready:该成员正在处理其他任务，稍后自动同步".to_string())?;
        let base_key = base_account_key(&member);
        let cookie = self
            .read_protocol_cookie_header_for_key(app, &base_key)
            .await
            .unwrap_or_default();
        if cookie.trim().is_empty() {
            return Err("该成员当前未登录，请先登录后再同步回复".to_string());
        }

        let reply = match crate::protocol_cue::sync_cue_reply_from_history(
            proxy.as_ref(),
            &cookie,
            &receipt,
        )
        .await
        {
            crate::protocol_cue::CueHistorySyncOutcome::Completed(reply) => reply,
            crate::protocol_cue::CueHistorySyncOutcome::NotReady(reason) => {
                return Err(format!("sync_not_ready:{reason}"));
            }
            crate::protocol_cue::CueHistorySyncOutcome::Failed(reason) => {
                return Err(reason);
            }
        };
        // Snapshot instant of the history union above: the follow-up
        // watcher below only needs segments appended after this
        // point, not a replay of everything since submission.
        let sync_fetched_at_ms = now_ms();
        // Partial-reply guard before the Streaming flip below.
        // `Completed` is the protocol completeness proof (no
        // separate complete flag on the reply; partial output
        // stays NotReady), so complete=true here; the dispatch
        // half still blocks solidifying a commander reply whose
        // dispatch block has not fully arrived.
        if !group_reply_solidifiable(true, task.await_dispatch, &reply.text) {
            return Err("sync_not_ready:回复还在生成中，稍后自动同步".to_string());
        }
        let (clean_text, cached_media) = self
            .process_reply_text_and_media(
                reply.text,
                reply.media,
                &member.provider_id,
                proxy.as_ref(),
                &cookie,
            )
            .await;
        if clean_text.trim().is_empty() && cached_media.is_empty() {
            return Err("sync_not_ready:回复还在生成中，稍后自动同步".to_string());
        }

        {
            let mut locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter_mut()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter_mut()
                        .find(|message| message.id == msg_id && message.role == "assistant")
                })
                .ok_or_else(|| "未找到可同步的回复消息".to_string())?;
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            if message.status != previous_status
                || message.sender.as_ref() != Some(&member)
                || message.task.as_deref() != Some(&task)
            {
                return Err("任务状态已更新，请刷新后再同步".to_string());
            }
            // Register every segment id (plus the user anchor) in the
            // known-id set only AFTER the write-back validation above
            // passes, but still BEFORE the placeholder turns Done,
            // mirroring the direct-chat dedup invariant: a later
            // history/listener import of the same session must skip
            // all segments, not just the one bound as remote_id.
            // Registering before validation polluted the direct-chat
            // known set on the failure path: the group placeholder
            // had moved on, yet direct import would skip the reply
            // everywhere.
            let mut known_ids = reply.assistant_remote_ids.clone();
            known_ids.push(receipt.user_msg_id.clone());
            self.register_cue_known_remote_ids(&base_key.uuid, &known_ids);
            // Bind the last segment id only if unbound; never flush an
            // existing binding (cloud-sync dedup relies on it).
            if message.remote_id.is_none() {
                message.remote_id = reply.assistant_remote_ids.last().cloned();
            }
            if previous_status != GroupReplyStatus::Done {
                message.status = GroupReplyStatus::Streaming;
            }
        }
        if !cached_media.is_empty() {
            self.update_group_message_media(app, group_id, msg_id, cached_media)
                .await;
        }
        // Done clears submission_unconfirmed + cue_receipt and persists
        // (with receipt rollback on persist failure).
        let updated = self
            .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(clean_text),
                Some(None),
                true,
            )
            .await;
        if !updated {
            // Roll the placeholder out of Streaming when the Done
            // write-back did not take: a message left in Streaming
            // is rejected by every later sync attempt
            // (sync_not_ready) and the auto-retry loop never
            // recovers. Only roll back our own Streaming marker --
            // an Error state set by the persist-failure path (which
            // already restored the receipt) or a manual stop must
            // stay as-is.
            if previous_status != GroupReplyStatus::Done {
                let mut locked = self.inner.lock().await;
                if let Some(message) = locked
                    .store
                    .group_chats
                    .iter_mut()
                    .find(|group| group.id == group_id)
                    .and_then(|group| {
                        group
                            .messages
                            .iter_mut()
                            .find(|message| message.id == msg_id && message.role == "assistant")
                    })
                {
                    if message.status == GroupReplyStatus::Streaming
                        && message.sender.as_ref() == Some(&member)
                    {
                        message.status = previous_status;
                    }
                }
            }
            return Err("同步回复落盘失败，请稍后重试同步".to_string());
        }
        // Watch for follow-up segments appended after this sync, with
        // the full segment set as the watcher's initial ids so it does
        // not re-push them as cue-grp- bubbles.
        self.spawn_group_cue_followup_watcher(
            app,
            group_id.to_string(),
            member.clone(),
            base_key.uuid.clone(),
            msg_id.to_string(),
            Some(format!("https://cue.im/chat/{}", receipt.session_uid)),
            reply.latest_event_id.clone(),
            reply.assistant_remote_ids.clone(),
            // Replay window starts at the history snapshot, not at
            // submission: with a delayed sync, everything since
            // submission includes later turns of the same session,
            // and watcher replay of those segments would surface
            // them as bubbles of THIS group turn. Segments already
            // in the snapshot are either in the reply above or
            // belong to another turn; only appends after the
            // snapshot are follow-ups. (The watcher keeps its 3s
            // grace before this instant for segments appended
            // while the two layouts were being fetched.)
            sync_fetched_at_ms,
            proxy.clone(),
            cookie.clone(),
            None,
            hop_depth,
        );
        drop(_member_guard);
        if previous_status != GroupReplyStatus::Done {
            self.resume_group_workflow_after_recovery(app, group_id, msg_id)
                .await;
        }
        Ok(Some(self.get_snapshot().await))
    }

    /// Read-only Gemini reply sync via the persisted receipt
    /// (cid/rid/rcid -> protocol history), mirroring the Cue sync.
    /// Returns Ok(None) only for a non-Gemini message or a confirmed
    /// Gemini message without a usable receipt (legacy path: desktop
    /// WebView sync / mobile notice). An unconfirmed Gemini turn
    /// without a usable receipt is a plain error with explicit
    /// wording and never points at retry: the original request may
    /// already be submitted, so resending could ask twice. Never
    /// resends the original message.
    async fn sync_gemini_group_message_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
    ) -> Result<Option<ManagerSnapshot>, String> {
        let (
            member,
            task,
            receipt,
            previous_status,
            member_lock,
            proxy,
            app_data_dir,
            bound_identity_email,
            bound_auth_user,
        ) = {
            let mut locked = self.inner.lock().await;
            if !locked.conflicts.is_empty() {
                return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
            }
            let Some(group) = locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
            else {
                return Err("未找到可同步的回复消息".to_string());
            };
            let Some(message) = group
                .messages
                .iter()
                .find(|message| message.id == msg_id && message.role == "assistant")
            else {
                return Err("未找到可同步的回复消息".to_string());
            };
            let Some(member) = message.sender.clone().filter(|m| m.provider_id.is_gemini()) else {
                return Ok(None);
            };
            let Some(task) = message.task.as_deref().cloned() else {
                return Ok(None);
            };
            let receipt = task
                .gemini_receipt
                .clone()
                .filter(Self::gemini_receipt_usable);
            let Some(receipt) = receipt else {
                if task.submission_unconfirmed {
                    return Err(
                        "原请求可能已提交，但没有可用的 Gemini 同步回执，请先在原会话确认执行结果，不要重发"
                            .to_string(),
                    );
                }
                return Ok(None);
            };
            if matches!(
                message.status,
                GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
            ) {
                return Err(Self::sync_not_ready_error("回复还在生成中，请稍后手动同步"));
            }
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            let account = Self::find_group_member_account_locked(&locked, &member)
                .filter(|acc| {
                    acc.auth_state != AuthState::LoggedOut
                        && resolve_provider(&acc.provider_id).is_some_and(|spec| spec.info.enabled)
                })
                .ok_or_else(|| "该成员当前未登录或配置不可用，请先检查成员状态".to_string())?;
            let proxy = Self::resolve_account_effective_proxy(&locked.store, account)?;
            let bound_identity_email = account.bound_identity_email.clone();
            let bound_auth_user = account.bound_auth_user;
            let previous_status = message.status;
            let member_lock = Arc::clone(
                locked
                    .group_member_locks
                    .entry(base_account_key(&member))
                    .or_default(),
            );
            (
                member,
                task,
                receipt,
                previous_status,
                member_lock,
                proxy,
                locked.app_data_dir.clone(),
                bound_identity_email,
                bound_auth_user,
            )
        };

        let _member_guard = member_lock
            .try_lock()
            .map_err(|_| Self::sync_not_ready_error("该成员正在处理其他任务，请稍后手动同步"))?;
        let base_key = base_account_key(&member);
        let cookie = self
            .read_protocol_cookie_header_for_key(app, &base_key)
            .await
            .unwrap_or_default();
        if cookie.trim().is_empty() {
            return Err("该成员当前未登录，请先登录后再同步回复".to_string());
        }
        let profile_dir = app_data_dir.join("profiles").join(&base_key.uuid);

        // Read-only protocol pull by receipt; never a resend. (The
        // protocol layer currently answers Failed with explicit
        // wording until the Gemini history interface is calibrated;
        // that surfaces plainly below, with no retry pointer.)
        let outcome = crate::protocol_gemini::sync_gemini_reply_from_history(
            &profile_dir,
            &base_key.uuid,
            proxy.as_ref(),
            &cookie,
            bound_identity_email.as_deref(),
            bound_auth_user,
            &receipt,
        )
        .await;
        // Same rotation write-back as the send path; never switch mode.
        self.apply_gemini_pending_set_cookies(app, &base_key).await;
        let reply = match outcome {
            crate::protocol_gemini::GeminiHistorySyncOutcome::Completed(reply) => reply,
            crate::protocol_gemini::GeminiHistorySyncOutcome::NotReady(reason) => {
                return Err(Self::sync_not_ready_error(reason));
            }
            crate::protocol_gemini::GeminiHistorySyncOutcome::Failed(reason) => {
                return Err(reason);
            }
        };
        // Partial-reply guard before the Streaming flip below.
        // `Completed` is the protocol completeness proof (no
        // separate complete flag on the reply; partial output
        // stays NotReady), so complete=true here; the dispatch
        // half still blocks solidifying a commander reply whose
        // dispatch block has not fully arrived. Gemini has no
        // auto-sync, so the copy points at manual sync.
        if !group_reply_solidifiable(true, task.await_dispatch, &reply.text) {
            return Err(Self::sync_not_ready_error("回复还在生成中，请稍后手动同步"));
        }
        let (clean_text, cached_media) = self
            .process_reply_text_and_media(
                reply.text,
                reply.media,
                &member.provider_id,
                proxy.as_ref(),
                &cookie,
            )
            .await;
        if clean_text.trim().is_empty() && cached_media.is_empty() {
            return Err(Self::sync_not_ready_error("回复还在生成中，请稍后手动同步"));
        }

        {
            let mut locked = self.inner.lock().await;
            let message = locked
                .store
                .group_chats
                .iter_mut()
                .find(|group| group.id == group_id)
                .and_then(|group| {
                    group
                        .messages
                        .iter_mut()
                        .find(|message| message.id == msg_id && message.role == "assistant")
                })
                .ok_or_else(|| "未找到可同步的回复消息".to_string())?;
            if message.status == GroupReplyStatus::Done && !message.content.trim().is_empty() {
                return Ok(Some(Self::snapshot_from_locked(&locked)));
            }
            if message.status != previous_status
                || message.sender.as_ref() != Some(&member)
                || message.task.as_deref() != Some(&task)
            {
                return Err("任务状态已更新，请刷新后再同步".to_string());
            }
            if previous_status != GroupReplyStatus::Done {
                message.status = GroupReplyStatus::Streaming;
            }
        }
        if !cached_media.is_empty() {
            self.update_group_message_media(app, group_id, msg_id, cached_media)
                .await;
        }
        // Done clears submission_unconfirmed + gemini_receipt and
        // persists (with receipt rollback on persist failure).
        let updated = self
            .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(clean_text),
                Some(None),
                true,
            )
            .await;
        if !updated {
            return Err("同步回复落盘失败，请稍后重试同步".to_string());
        }
        drop(_member_guard);
        if previous_status != GroupReplyStatus::Done {
            self.resume_group_workflow_after_recovery(app, group_id, msg_id)
                .await;
        }
        Ok(Some(self.get_snapshot().await))
    }

    pub async fn sync_group_message_reply(
        self: &Arc<Self>,
        app: &AppHandle,
        group_id: String,
        msg_id: String,
    ) -> Result<ManagerSnapshot, String> {
        let (is_dot_reply, dot_reply_running, external_unconfirmed) = {
            let locked = self.inner.lock().await;
            locked
                .store
                .group_chats
                .iter()
                .find(|group| group.id == group_id)
                .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
                .map(|message| {
                    (
                        message
                            .sender
                            .as_ref()
                            .is_some_and(|member| member.provider_id.is_dot()),
                        matches!(
                            message.status,
                            GroupReplyStatus::Queued
                                | GroupReplyStatus::Sending
                                | GroupReplyStatus::Streaming
                        ),
                        message.task.as_ref().is_some_and(|task| {
                            task.submission_unconfirmed
                                && (task.external_receipt.is_some()
                                    || message
                                        .sender
                                        .as_ref()
                                        .is_some_and(|member| member.provider_id.is_external()))
                        }),
                    )
                })
                .unwrap_or((false, false, false))
        };
        if external_unconfirmed {
            // No sync channel exists for external members; do not
            // fall through to protocol/WebView sync (or, on mobile,
            // the misleading "sync on desktop" notice).
            return Err(
                "外部成员（API/CLI/内置大脑）没有同步通道，原请求可能已提交；请先核对执行结果，确认后点击「我已核对，放弃等待」再手动重试，不要直接重发".to_string(),
            );
        }
        if is_dot_reply && dot_reply_running {
            return Err(Self::sync_not_ready_error("回复还在生成中，稍后自动同步"));
        }
        if is_dot_reply {
            return self
                .recover_unconfirmed_group_reply(app, &group_id, &msg_id)
                .await?
                .ok_or_else(|| "当前消息没有待同步的 Dot 请求".to_string());
        }
        // Muse replies with a persisted receipt sync read-only via the
        // protocol history path, on desktop and mobile alike. Only
        // receipt-less legacy messages fall through to WebView sync.
        if let Some(snapshot) = self
            .sync_muse_group_message_reply(app, &group_id, &msg_id)
            .await?
        {
            return Ok(snapshot);
        }
        // Same read-only protocol sync for Hark/Xiaodou replies that
        // carry a persisted receipt; receipt-less legacy messages keep
        // the existing fallback (desktop WebView, mobile notice).
        if let Some(snapshot) = self
            .sync_hark_xiaodou_group_message_reply(app, &group_id, &msg_id)
            .await?
        {
            return Ok(snapshot);
        }
        // Cue replies with a persisted receipt sync read-only via
        // getSessionView, on desktop and mobile alike.
        if let Some(snapshot) = self
            .sync_cue_group_message_reply(app, &group_id, &msg_id)
            .await?
        {
            return Ok(snapshot);
        }
        // Gemini replies with a persisted receipt sync read-only via
        // protocol history, on desktop and mobile alike. An
        // unconfirmed Gemini reply without a usable receipt errors
        // plainly inside that path (explicit wording, no retry
        // pointer) instead of reaching the WebView/mobile fallback.
        if let Some(snapshot) = self
            .sync_gemini_group_message_reply(app, &group_id, &msg_id)
            .await?
        {
            return Ok(snapshot);
        }
        #[cfg(not(desktop))]
        {
            let _ = (app, group_id, msg_id);
            Err(
        "该回复没有可用的协议同步回执，移动端无法从页面同步，请在桌面端点击「同步回复」或前往原会话查看"
          .to_string(),
      )
        }

        #[cfg(desktop)]
        {
            let (member_key, prompt, match_original, app_data_dir, previous_status, member_lock) = {
                let mut locked = self.inner.lock().await;
                if !locked.conflicts.is_empty() {
                    return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
                }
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
                    .ok_or_else(|| "未找到可同步的回复消息".to_string())?;

                let target_msg = &locked.store.group_chats[g_idx].messages[msg_idx];
                if matches!(
                    target_msg.status,
                    GroupReplyStatus::Queued
                        | GroupReplyStatus::Sending
                        | GroupReplyStatus::Streaming
                ) {
                    return Err(Self::sync_not_ready_error("回复还在生成中，请稍后手动同步"));
                }
                let member_key = target_msg
                    .sender
                    .clone()
                    .ok_or_else(|| "找不到该消息对应的成员".to_string())?;
                let match_original = target_msg
                    .task
                    .as_ref()
                    .is_some_and(|task| task.submission_unconfirmed);
                if member_key.provider_id.is_external() {
                    return Err(if match_original {
                        "外部成员（API/CLI/内置大脑）没有同步通道，原请求可能已提交；请先核对执行结果，确认后点击「我已核对，放弃等待」再手动重试，不要直接重发".to_string()
                    } else {
                        "API/CLI 成员不支持从页面同步，请使用重试".to_string()
                    });
                }
                if member_key.provider_id.is_cue() {
                    // Reaching here means the Cue sync above found no usable
                    // receipt. An unconfirmed reply has no retry button, so
                    // pointing at「重试」would be a dead end; a confirmed one
                    // can genuinely be retried.
                    return Err(if match_original {
                        "Cue 使用原生协议通道，该回复没有可用的同步回执，请前往原会话查看"
                            .to_string()
                    } else {
                        "Cue 使用原生协议通道，请直接点击「重试」".to_string()
                    });
                }
                let member_available = Self::find_group_member_account_locked(&locked, &member_key)
                    .is_some_and(|acc| {
                        acc.auth_state != AuthState::LoggedOut
                            && resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
                    });
                if !member_available {
                    return Err("该成员当前未登录或配置不可用，请先检查成员状态".to_string());
                }
                let prompt = if match_original {
                    target_msg
                        .task
                        .as_ref()
                        .and_then(|task| task.submitted_prompt.clone())
                        .ok_or_else(|| "原请求可能已提交，请先在原会话确认执行结果".to_string())?
                } else if let Some(task) = target_msg.task.as_ref() {
                    task.prompt.clone()
                } else if member_key.provider_id.is_muse() {
                    return Err("未能确认原请求，请前往原会话查看".to_string());
                } else {
                    locked.store.group_chats[g_idx].messages[..msg_idx]
                        .iter()
                        .rev()
                        .find(|m| m.role == "user" && !m.content.trim().is_empty())
                        .map(|m| m.content.clone())
                        .unwrap_or_default()
                };
                let previous_status = target_msg.status;
                let member_lock = Arc::clone(
                    locked
                        .group_member_locks
                        .entry(base_account_key(&member_key))
                        .or_default(),
                );
                (
                    member_key,
                    prompt,
                    match_original,
                    locked.app_data_dir.clone(),
                    previous_status,
                    member_lock,
                )
            };

            let _member_guard = member_lock
                .try_lock()
                .map_err(|_| Self::sync_not_ready_error("该成员正在处理其他任务，请稍后手动同步"))?;
            let (wv, _) = self
                .ensure_group_member_webview_ready(app, &member_key)
                .await?;
            Self::wake_and_settle_group_webview(&wv).await;

            let host = wv
                .url()
                .ok()
                .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                .unwrap_or_default();
            let adapter = site_adapters::resolve_adapter_for_provider_host(
                &app_data_dir,
                member_key.provider_id.as_str(),
                &host,
            );
            let is_hark = host.contains("hark.com");

            let sync_js = build_group_sync_latest_js(
                &adapter,
                &prompt,
                match_original || member_key.provider_id.is_muse(),
            );
            let res = Self::eval_json_callback(&wv, &sync_js)
                .await
                .ok_or_else(|| Self::sync_not_ready_error("读取该账号页面内容超时"))?;
            let raw_text = res
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut final_text = Self::clean_extracted_reply_text(&raw_text);
            if is_hark && !final_text.trim().is_empty() {
                final_text = self
                    .extract_hark_expanded_card_if_needed(&wv, &final_text)
                    .await;
                final_text = Self::clean_extracted_reply_text(&final_text);
            }
            if final_text.trim().is_empty() {
                let err_hint = res
                    .get("error")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("暂未从该账号原生页面读取到有效回复");
                return Err(match err_hint {
                    "原请求仍在生成，请稍后再同步" => {
                        Self::sync_not_ready_error("原请求仍在生成")
                    }
                    "原请求暂未返回可同步的回复"
                    | "未在当前页面检测到可同步的助手回复"
                    | "暂未从该账号原生页面读取到有效回复" => {
                        Self::sync_not_ready_error(err_hint)
                    }
                    // "未能确认原请求…" (the original prompt cannot be
                    // anchored on the page) and JS exceptions are real
                    // failures auto-sync cannot fix: keep them plain.
                    _ => err_hint.to_string(),
                });
            }

            {
                let mut locked = self.inner.lock().await;
                let g = locked
                    .store
                    .group_chats
                    .iter_mut()
                    .find(|g| g.id == group_id)
                    .ok_or_else(|| "未找到对应的群聊".to_string())?;
                let m = g
                    .messages
                    .iter_mut()
                    .find(|m| m.id == msg_id && m.role == "assistant")
                    .ok_or_else(|| "未找到可同步的回复消息".to_string())?;
                if m.status != previous_status
                    || m.sender.as_ref() != Some(&member_key)
                    || (match_original
                        && m.task
                            .as_ref()
                            .and_then(|task| task.submitted_prompt.as_deref())
                            != Some(&prompt))
                    || (!match_original
                        && member_key.provider_id.is_muse()
                        && m.task.as_ref().map(|task| &task.prompt) != Some(&prompt))
                {
                    return Err("任务状态已更新，请刷新后再同步".to_string());
                }
                if previous_status != GroupReplyStatus::Done {
                    m.status = GroupReplyStatus::Streaming;
                }
            }
            self.update_group_message_state(
                app,
                &group_id,
                &msg_id,
                GroupReplyStatus::Done,
                Some(final_text),
                Some(None),
                true,
            )
            .await;
            drop(_member_guard);
            if previous_status != GroupReplyStatus::Done {
                self.resume_group_workflow_after_recovery(app, &group_id, &msg_id)
                    .await;
            }
            Ok(self.get_snapshot().await)
        }
    }

    #[cfg(desktop)]
    pub(super) async fn eval_json_callback(
        webview: &tauri::Webview,
        js: &str,
    ) -> Option<serde_json::Value> {
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let tx_cell = Arc::new(std::sync::Mutex::new(Some(tx)));
        let tx_inner = Arc::clone(&tx_cell);
        webview
            .eval_with_callback(js, move |raw| {
                if let Some(sender) = tx_inner.lock().unwrap().take() {
                    let _ = sender.send(raw);
                }
            })
            .ok()?;
        let raw = tokio::time::timeout(std::time::Duration::from_millis(5000), rx)
            .await
            .ok()?
            .ok()?;
        if let Ok(inner_json) = serde_json::from_str::<String>(&raw) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&inner_json) {
                return Some(val);
            }
        }
        serde_json::from_str::<serde_json::Value>(&raw).ok()
    }

    pub(super) async fn update_group_message_approval_state(
        &self,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
        status: GroupReplyStatus,
        content_opt: Option<String>,
        error_opt: Option<Option<String>>,
        pending_approval: Option<Option<DirectApprovalRequest>>,
        persist: bool,
    ) -> bool {
        let (snap_opt, notify_info) = {
            let mut locked = self.inner.lock().await;
            let Some(group_index) = locked
                .store
                .group_chats
                .iter()
                .position(|group| group.id == group_id)
            else {
                return false;
            };
            let group = &locked.store.group_chats[group_index];
            let group_name = group.name.clone();
            let Some(message_index) = group
                .messages
                .iter()
                .position(|message| message.id == msg_id)
            else {
                return false;
            };
            let message = &group.messages[message_index];
            let has_dispatch = status == GroupReplyStatus::Done
                && message.task.as_ref().is_some_and(|task| {
                    matches!(
                        task.kind,
                        GroupTaskKind::CommanderPlan | GroupTaskKind::CommanderSummary
                    ) && message.hop_depth
                        < task
                            .commander_round_limit
                            .unwrap_or(group.max_relay_hops.clamp(1, MAX_GROUP_RELAY_HOPS))
                        && message.sender.as_ref().is_some_and(|commander| {
                            let workers = Self::commander_workers(&locked, group_index, commander);
                            matches!(
                                crate::group_orchestrator::parse_commander_plan(
                                    content_opt.as_deref().unwrap_or(&message.content),
                                    &workers,
                                    commander,
                                ),
                                crate::group_orchestrator::CommanderPlan::Dispatch { .. }
                            )
                        })
                });
            let m = &mut locked.store.group_chats[group_index].messages[message_index];
            if m.status == GroupReplyStatus::Error && m.error.as_deref() == Some("已手动停止接力")
            {
                return false;
            }
            let prev_status = m.status;
            let text_only = !persist
                && prev_status == GroupReplyStatus::Streaming
                && status == prev_status
                && !m.content.trim().is_empty()
                && content_opt
                    .as_ref()
                    .is_some_and(|text| !text.trim().is_empty())
                && error_opt.is_none()
                && pending_approval.is_none()
                && m.note_actions.is_empty();
            let mut changed = prev_status != status;
            m.status = status;
            if let Some(content) = content_opt {
                if m.content != content {
                    m.content = content;
                    changed = true;
                }
            }
            if let Some(err) = error_opt {
                if m.error != err {
                    m.error = err;
                    changed = true;
                }
            }
            if let Some(ap_opt) = pending_approval {
                if m.pending_approval != ap_opt {
                    m.pending_approval = ap_opt;
                    changed = true;
                }
            }
            let prev_receipts = if status == GroupReplyStatus::Done {
                m.task.as_ref().map(|task| {
                    (
                        task.dot_receipt.clone(),
                        task.muse_receipt.clone(),
                        task.hark_receipt.clone(),
                        task.xiaodou_receipt.clone(),
                        task.cue_receipt.clone(),
                        task.external_receipt.clone(),
                        task.gemini_receipt.clone(),
                        task.submitted_prompt.clone(),
                        task.task_updated_at_ms,
                        task.submission_cleared_at_ms,
                    )
                })
            } else {
                None
            };
            if status == GroupReplyStatus::Done {
                if let Some(task) = m.task.as_mut() {
                    // Same stamp discipline as the checkpoint
                    // stores: only an actual cleanup writes both
                    // stamps, monotonic against the previous
                    // pair, so a repeated Done cannot out-stamp a
                    // newer unconfirmed retry from another device.
                    if task.submission_unconfirmed
                        || task.dot_receipt.is_some()
                        || task.muse_receipt.is_some()
                        || task.hark_receipt.is_some()
                        || task.xiaodou_receipt.is_some()
                        || task.cue_receipt.is_some()
                        || task.external_receipt.is_some()
                        || task.gemini_receipt.is_some()
                        || task.submitted_prompt.is_some()
                    {
                        let stamp = Self::next_metadata_stamp(
                            task.task_updated_at_ms.max(task.submission_cleared_at_ms),
                            now_ms(),
                        );
                        task.task_updated_at_ms = stamp;
                        task.submission_cleared_at_ms = stamp;
                    }
                    task.submission_unconfirmed = false;
                    task.dot_receipt = None;
                    task.muse_receipt = None;
                    task.hark_receipt = None;
                    task.xiaodou_receipt = None;
                    task.cue_receipt = None;
                    task.external_receipt = None;
                    task.gemini_receipt = None;
                    task.submitted_prompt = None;
                    task.has_dispatch = has_dispatch;
                }
            }
            if !changed && !persist {
                return true;
            }
            if text_only
                && Self::emit_stream_text(app, &format!("group:{group_id}"), msg_id, &m.content)
            {
                return true;
            }
            let has_content = !m.content.trim().is_empty() || !m.media.is_empty();
            let notify_info = if prev_status != GroupReplyStatus::WaitingApproval
                && status == GroupReplyStatus::WaitingApproval
                && m.role == "assistant"
            {
                let body = m
                    .pending_approval
                    .as_ref()
                    .map(|a| a.summary.chars().take(120).collect::<String>())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        self.notification_text(
                            "需要授权或输入确认信息以继续",
                            "Approval or additional information is required.",
                        )
                        .to_string()
                    });
                let status = self.notification_text("（待确认）", " (approval required)");
                Some((format!("{group_name} · {}{status}", m.sender_name), body))
            } else if prev_status != GroupReplyStatus::Done
                && status == GroupReplyStatus::Done
                && m.role == "assistant"
                && has_content
            {
                let preview = Self::format_notification_preview(
                    &m.content,
                    !m.media.is_empty(),
                    self.ui_english.load(Ordering::Relaxed),
                );
                Some((format!("{group_name} · {}", m.sender_name), preview))
            } else {
                None
            };
            // Terminal states sync immediately: Done as before,
            // plus Error/NeedsAuth while the submission is still
            // unconfirmed, so other devices learn the marker +
            // receipt state instead of resurrecting a resend.
            // Streaming checkpoints never emit a group event.
            let group_sync_msg = if persist
                && (status == GroupReplyStatus::Done
                    || (matches!(
                        status,
                        GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
                    ) && m
                        .task
                        .as_ref()
                        .is_some_and(|task| task.submission_unconfirmed)))
            {
                Some(Self::sanitize_sync_message_for_event(m))
            } else {
                None
            };
            if persist {
                // A completed reply gets immediate persist retries:
                // a transient write failure must not demote a Done
                // reply that is already in hand.
                let mut persist_result = locked.persist_message(msg_id);
                if status == GroupReplyStatus::Done {
                    for _ in 0..2 {
                        if persist_result.is_ok() {
                            break;
                        }
                        persist_result = locked.persist_message(msg_id);
                    }
                }
                if let Err(error) = persist_result {
                    let message =
                        &mut locked.store.group_chats[group_index].messages[message_index];
                    let previous_unconfirmed = message
                        .task
                        .as_ref()
                        .is_some_and(|task| task.submission_unconfirmed);
                    let (kept_status, kept_unconfirmed) =
                        persist_failure_state(status, previous_unconfirmed);
                    message.status = kept_status;
                    if kept_status != GroupReplyStatus::Done {
                        message.error = Some(error.clone());
                    }
                    if let Some(task) = message.task.as_mut() {
                        task.submission_unconfirmed = kept_unconfirmed;
                        if let Some((
                            dot_receipt,
                            muse_receipt,
                            hark_receipt,
                            xiaodou_receipt,
                            cue_receipt,
                            external_receipt,
                            gemini_receipt,
                            submitted_prompt,
                            task_updated_at_ms,
                            submission_cleared_at_ms,
                        )) = prev_receipts
                        {
                            task.dot_receipt = dot_receipt;
                            task.muse_receipt = muse_receipt;
                            task.hark_receipt = hark_receipt;
                            task.xiaodou_receipt = xiaodou_receipt;
                            task.cue_receipt = cue_receipt;
                            task.external_receipt = external_receipt;
                            task.gemini_receipt = gemini_receipt;
                            task.submitted_prompt = submitted_prompt;
                            task.task_updated_at_ms = task_updated_at_ms;
                            task.submission_cleared_at_ms = submission_cleared_at_ms;
                        }
                    }
                    if kept_status == GroupReplyStatus::Done {
                        // Reply stays Done in memory with its content;
                        // only durability failed. Keep it pending so
                        // the desktop background flush retries the
                        // save, and say so plainly instead of marking
                        // the completed reply submission-unconfirmed.
                        #[cfg(desktop)]
                        {
                            locked.pending_persist = true;
                            locked.pending_persist_all = true;
                        }
                        locked.notice = Some(format!(
                            "回复已完成，但落盘失败：{error}；已保留完成状态并将重试保存"
                        ));
                    } else {
                        locked.notice = Some(error);
                    }
                    let snapshot = Self::snapshot_from_locked(&locked);
                    drop(locked);
                    self.emit_snapshot(app, &snapshot);
                    return false;
                }
                if let Some(sync_msg) = group_sync_msg {
                    self.mark_store_dirty();
                    Self::spawn_self_hosted_event_push_with_media(
                        app,
                        &locked.store.settings.webdav,
                        &self.self_hosted_rt,
                        Some(locked.app_data_dir.clone()),
                        "group_message_upsert",
                        format!("{}:{}", group_id, sync_msg.id),
                        crate::self_hosted_sync::SyncEventPayload::GroupMessageUpsert {
                            group_id: group_id.to_string(),
                            message: sync_msg,
                        },
                    );
                }
            }
            (Some(Self::snapshot_from_locked(&locked)), notify_info)
        };

        if let Some(snap) = snap_opt {
            self.emit_snapshot(app, &snap);
            if let Some((title, body)) = notify_info {
                self.notify_ai_reply(
                    app,
                    "group",
                    title,
                    body,
                    None,
                    None,
                    Some(group_id.to_string()),
                )
                .await;
            }
            true
        } else {
            false
        }
    }

    pub(super) async fn update_group_message_state(
        &self,
        app: &AppHandle,
        group_id: &str,
        msg_id: &str,
        status: GroupReplyStatus,
        content_opt: Option<String>,
        error_opt: Option<Option<String>>,
        persist: bool,
    ) -> bool {
        let clear_ap = if matches!(status, GroupReplyStatus::Done | GroupReplyStatus::Error) {
            Some(None)
        } else {
            None
        };
        self.update_group_message_approval_state(
            app,
            group_id,
            msg_id,
            status,
            content_opt,
            error_opt,
            clear_ap,
            persist,
        )
        .await
    }

    #[cfg(desktop)]
    pub(super) async fn ensure_group_member_webview_ready(
        self: &Arc<Self>,
        app: &AppHandle,
        key: &AccountKey,
    ) -> Result<(tauri::Webview, u64), String> {
        let (account, pending_view) = {
            let locked = self.inner.lock().await;
            let account = Self::find_group_member_account_locked(&locked, key)
                .ok_or_else(|| "账号不存在或已被移除".to_string())?;
            if account.auth_state == AuthState::LoggedOut {
                return Err(if key.provider_id.is_gemini() {
                    "Gemini 未登录，请先导入 Cookie 登录".to_string()
                } else {
                    "该账号当前处于未登录状态，请先前往登录".to_string()
                });
            }
            let pending_view = locked
                .warm_pool
                .get(key)
                .map(|entry| (entry.view_instance_id, entry.readiness.subscribe()));
            (account.clone(), pending_view)
        };

        let (view_id, mut readiness) = match pending_view {
            Some(view) => view,
            None => self
                .prewarm_desktop_account_with_limit(app, account, true)
                .await?
                .ok_or_else(|| "未能启动该成员页面，请前往该账号页确认状态".to_string())?,
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(50);
        loop {
            if readiness.borrow_and_update().clone()? {
                break;
            }
            tokio::time::timeout_at(deadline, readiness.changed())
                .await
                .map_err(|_| "成员页面加载超时，请切换至该账号页确认状态".to_string())?
                .map_err(|_| "该账号页面已关闭".to_string())?;
        }

        let mut locked = self.inner.lock().await;
        if Self::find_group_member_account_locked(&locked, key)
            .is_some_and(|account| account.auth_state == AuthState::LoggedOut)
        {
            return Err(if key.provider_id.is_gemini() {
                "Gemini 登录已失效，请重新导入 Cookie 登录".to_string()
            } else {
                "该账号未登录或会话已失效，请前往原生页面重新登录".to_string()
            });
        }
        let entry = locked
            .warm_pool
            .get_mut(key)
            .filter(|entry| entry.view_instance_id == view_id)
            .ok_or_else(|| "该账号页面已关闭".to_string())?;
        let webview = app
            .get_webview(&entry.webview_label)
            .ok_or_else(|| "该账号页面已关闭".to_string())?;
        entry.last_used_ms = now_ms();
        Ok((webview, view_id))
    }

    #[cfg(desktop)]
    pub(super) fn normalize_url_for_thread(url: &Url) -> String {
        let scheme = url.scheme().to_ascii_lowercase();
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let path = url.path().trim_end_matches('/');
        match url.query() {
            Some(q) if !q.is_empty() => format!("{scheme}://{host}{path}?{q}"),
            _ => format!("{scheme}://{host}{path}"),
        }
    }

    #[cfg(desktop)]
    pub(super) async fn wait_webview_settled(wv: &tauri::Webview, max_ticks: usize) {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        for _ in 0..max_ticks {
            #[cfg(target_os = "macos")]
            let loading = platform::is_macos_webview_loading(wv).await;
            #[cfg(not(target_os = "macos"))]
            let loading = false;
            if !loading {
                if let Some(val) =
                    Self::eval_json_callback(wv, "document.readyState === 'complete'").await
                {
                    if val.as_bool() == Some(true) {
                        return;
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
    }

    #[cfg(desktop)]
    pub(super) async fn prepare_group_member_thread(
        &self,
        group_id: &str,
        member_key: &AccountKey,
        wv: &tauri::Webview,
    ) {
        let Ok(cur_url) = wv.url() else {
            return;
        };
        let (app_data_dir, spec_opt, bound_url) = {
            let locked = self.inner.lock().await;
            let spec = resolve_provider(&member_key.provider_id);
            let group_opt = locked.store.group_chats.iter().find(|g| g.id == group_id);
            let bound = group_opt
                .and_then(|g| g.thread_bindings.iter().find(|tb| &tb.member == member_key))
                .map(|tb| tb.thread_url.clone())
                .or_else(|| {
                    if !member_key.provider_id.is_cue() {
                        return None;
                    }
                    let aid = group_opt
                        .and_then(|g| g.member_roles.iter().find(|mr| &mr.member == member_key))
                        .and_then(|mr| mr.cue_agent_uid.as_deref())?;
                    locked
                        .store
                        .accounts
                        .iter()
                        .find(|a| {
                            a.provider_id == member_key.provider_id && a.uuid == member_key.uuid
                        })
                        .and_then(|a| a.cue_agents.iter().find(|p| p.agent_uid == aid))
                        .map(|p| format!("https://cue.im/chat/{}", p.session_uid))
                });
            (locked.app_data_dir.clone(), spec, bound)
        };
        let Some(spec) = spec_opt else {
            return;
        };
        let cur_host = cur_url.host_str().unwrap_or("");
        let adapter = site_adapters::resolve_adapter_for_provider_host(
            &app_data_dir,
            member_key.provider_id.as_str(),
            cur_host,
        );
        if adapter.thread_url_patterns.is_empty() {
            return;
        }

        if let Some(bound_str) = bound_url {
            if let Ok(target_url) = Url::parse(&bound_str) {
                if matches!(
                    classify_top_level_url(&spec, &target_url, false),
                    NavigationDecision::AllowHttps
                ) && Self::normalize_url_for_thread(&target_url)
                    != Self::normalize_url_for_thread(&cur_url)
                {
                    if wv.navigate(target_url).is_ok() {
                        Self::wait_webview_settled(wv, 24).await;
                    }
                }
            }
            return;
        }

        let cur_str = cur_url.as_str();
        let on_existing_thread = adapter
            .thread_url_patterns
            .iter()
            .any(|p| !p.is_empty() && cur_str.contains(p));
        if !on_existing_thread {
            return;
        }

        if !adapter.new_chat_selectors.is_empty() {
            let click_js = build_new_chat_click_js(&adapter);
            if Self::eval_json_callback(wv, &click_js)
                .await
                .and_then(|v| v.get("clicked").and_then(|b| b.as_bool()))
                .unwrap_or(false)
            {
                Self::wait_webview_settled(wv, 14).await;
                return;
            }
        }

        if let Some(new_url) = adapter
            .new_chat_url
            .as_deref()
            .and_then(|s| Url::parse(s).ok())
        {
            if matches!(
                classify_top_level_url(&spec, &new_url, false),
                NavigationDecision::AllowHttps
            ) && Self::normalize_url_for_thread(&new_url)
                != Self::normalize_url_for_thread(&cur_url)
            {
                if wv.navigate(new_url).is_ok() {
                    Self::wait_webview_settled(wv, 20).await;
                }
            }
        }
    }

    pub(super) async fn save_group_thread_url_binding(
        &self,
        app: &AppHandle,
        group_id: &str,
        member_key: &AccountKey,
        thread_url: String,
    ) {
        let Ok(parsed_url) = Url::parse(&thread_url) else {
            return;
        };
        let snap_opt = {
            let mut locked = self.inner.lock().await;
            // Muse protocol sessions are identified by muse://session/<id>,
            // which is not an https navigation target. Whitelist that exact
            // scheme for binding storage only; it is never navigated to
            // (prepare_group_member_thread still requires AllowHttps).
            let is_muse_session_binding = member_key.provider_id.is_muse()
                && parsed_url.scheme() == "muse"
                && parsed_url.host_str() == Some("session")
                && parsed_url
                    .path_segments()
                    .is_some_and(|mut segs| segs.next().is_some_and(|id| !id.trim().is_empty()));
            let valid_url = is_muse_session_binding
                || resolve_provider(&member_key.provider_id).is_some_and(|spec| {
                    matches!(
                        classify_top_level_url(&spec, &parsed_url, false),
                        NavigationDecision::AllowHttps
                    )
                });
            if !valid_url {
                return;
            }
            let Some(g) = locked
                .store
                .group_chats
                .iter_mut()
                .find(|g| g.id == group_id)
            else {
                return;
            };
            let before_group = g.clone();
            if let Some(existing) = g
                .thread_bindings
                .iter_mut()
                .find(|tb| &tb.member == member_key)
            {
                if existing.thread_url == thread_url {
                    return;
                }
                existing.thread_url = thread_url;
                existing.updated_at_ms = now_ms();
            } else {
                g.thread_bindings.push(GroupThreadBinding {
                    member: member_key.clone(),
                    thread_url,
                    updated_at_ms: now_ms(),
                });
            }
            // The bound thread/session changed (or was first recorded): the
            // context-sync ledger describes the previous session, so drop it
            // and force a full context sync on the next turn instead of
            // assuming the new session already received shared context.
            let sync_key = (group_id.to_string(), member_key.clone());
            locked.group_context_synced.remove(&sync_key);
            locked.group_member_context_ids.remove(&sync_key);
            if let Some(g) = locked
                .store
                .group_chats
                .iter_mut()
                .find(|g| g.id == group_id)
            {
                if Self::stamp_group_metadata_if_changed(g, &before_group, now_ms()) {
                    self.mark_store_dirty();
                }
            }
            locked.persist_or_notify(MessageWrites::Unchanged);
            Some(Self::snapshot_from_locked(&locked))
        };

        if let Some(snap) = snap_opt {
            self.emit_snapshot(app, &snap);
        }
    }

    #[cfg(desktop)]
    pub(super) async fn persist_group_thread_binding(
        &self,
        app: &AppHandle,
        group_id: &str,
        member_key: &AccountKey,
        _pre_send_norm: Option<&str>,
        wv: &tauri::Webview,
        adapter: &SiteAdapterConfig,
    ) {
        if adapter.thread_url_patterns.is_empty() {
            return;
        }
        let Ok(cur_url) = wv.url() else {
            return;
        };
        let cur_str = cur_url.as_str().to_string();
        let matches_pat = adapter
            .thread_url_patterns
            .iter()
            .any(|p| !p.is_empty() && cur_str.contains(p));
        if !matches_pat {
            return;
        }

        self.save_group_thread_url_binding(app, group_id, member_key, cur_str)
            .await;
    }

    pub(super) async fn resolve_member_transport_locked(
        locked: &InnerState,
        key: &AccountKey,
    ) -> Result<ResolvedMemberTransport, String> {
        if key.provider_id.is_external() {
            let ext = locked
                .store
                .external_agents
                .iter()
                .find(|e| e.account_key() == *key)
                .cloned()
                .ok_or_else(|| "API/CLI 成员不存在或已被移除".to_string())?;
            return Ok(match ext.kind {
                ExternalAgentKind::OpenaiApi => ResolvedMemberTransport::OpenAiApi { agent: ext },
                ExternalAgentKind::LocalCli => ResolvedMemberTransport::LocalCli { agent: ext },
            });
        }
        Ok(ResolvedMemberTransport::WebView { key: key.clone() })
    }

    pub(super) fn format_safe_speaker_label(
        raw_speaker: &str,
        member: Option<&AccountKey>,
    ) -> String {
        let trimmed = raw_speaker.trim();
        if let Some((local, _)) = trimmed.split_once('@') {
            let clean_local = local.trim();
            if !clean_local.is_empty() {
                return clean_local.to_string();
            }
        } else if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        member
            .and_then(|mk| resolve_provider(&mk.provider_id).map(|s| s.info.short_name))
            .unwrap_or_else(|| "成员".to_string())
    }

    #[cfg(test)]
    pub(super) fn sanitize_history_assistant_text(raw: &str) -> Option<String> {
        Self::sanitize_history_assistant_text_with_limit(raw, 240)
    }

    pub(super) fn sanitize_history_assistant_text_with_limit(
        raw: &str,
        max_chars: usize,
    ) -> Option<String> {
        let mut s = raw.trim();
        if s.is_empty() {
            return None;
        }
        for prefix in [
            "我不和其他账号的助手一起协作分工，但",
            "我不和其他账号的助手一起协作分工,",
            "我不和其他账号的助手一起协作分工。",
            "群聊里替某个账号发言我做不了，不过",
            "群聊里替某个账号发言我做不了，",
            "群聊里替某个账号发言我做不了。",
        ] {
            if let Some(rest) = s.strip_prefix(prefix) {
                s = rest.trim();
            }
        }
        if s.is_empty() {
            return None;
        }
        if s.contains("不能当别的应用里的群聊指挥官") || s.contains("群聊指挥官或背后的模型")
        {
            return None;
        }
        if s.contains("2项预定任务") && s.contains("查看所有预定任务") {
            return None;
        }
        let lines: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        if lines.is_empty() {
            return None;
        }
        if lines.len() <= 3 && s.chars().count() <= 80 {
            let all_transient = lines.iter().all(|l| {
                matches!(
                    *l,
                    "Muse"
                        | "Hark"
                        | "空闲中"
                        | "已连接"
                        | "连接中"
                        | "正在连接"
                        | "仍在发送中"
                        | "发送中"
                        | "努力工作中"
                        | "工作中"
                        | "努力思考中"
                        | "正在思考"
                        | "思考中"
                        | "正在搜索"
                        | "正在搜索网页"
                        | "正在联网搜索"
                        | "搜索中"
                        | "检索中"
                        | "正在检索"
                        | "加载中"
                        | "待命中"
                        | "Researching channels"
                ) || l.starts_with("Searching for ")
                    || l.starts_with("Researching ")
            });
            if all_transient {
                return None;
            }
        }
        Some(crate::group_orchestrator::clip_with_marker(s, max_chars))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sanitize_shared_context_for_prompt(raw: &str) -> String {
        let mut out_lines: Vec<String> = Vec::new();
        let mut idx = 0usize;
        for line in raw.trim().lines() {
            let t = line.trim();
            if let Some(inner) = t
                .strip_prefix("[本轮结论汇总")
                .and_then(|s| s.strip_suffix(']'))
            {
                idx = 0;
                let topic = inner.trim_start_matches([' ', '·']).trim();
                out_lines.push(if topic.is_empty() {
                    "已有结论".to_string()
                } else {
                    format!("已有结论（议题：{topic}）")
                });
                continue;
            }
            if let Some(rest) = t.strip_prefix("- ") {
                if let Some(pos) = rest.find(": ") {
                    if rest[..pos].contains('@') {
                        idx += 1;
                        out_lines.push(format!("- 观点{idx}: {}", &rest[pos + 2..]));
                        continue;
                    }
                }
            }
            out_lines.push(line.to_string());
        }
        crate::group_orchestrator::clip_with_marker(&out_lines.join("\n"), 3000)
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn clean_extracted_reply_text(raw: &str) -> String {
        const SPEAKERS: [&str; 6] = ["Gemini", "ChatGPT", "Claude", "DeepSeek", "Grok", "Kimi"];
        const VERBS: [&str; 3] = ["说", "said", "says"];

        let mut s = raw.trim();
        loop {
            let mut stripped = None;
            'outer: for sp in SPEAKERS {
                if let Some(after_sp) = Self::starts_with_ignore_case(s, sp).map(|len| &s[len..]) {
                    let after_sp_ws = after_sp.trim_start_matches([' ', '\t']);
                    for verb in VERBS {
                        if let Some(v_len) = Self::starts_with_ignore_case(after_sp_ws, verb) {
                            let tail = &after_sp_ws[v_len..];
                            let tail_ws = tail.trim_start_matches([' ', '\t']);
                            if tail_ws.is_empty() {
                                return String::new();
                            }
                            if let Some(after_colon) = tail_ws
                                .strip_prefix(':')
                                .or_else(|| tail_ws.strip_prefix('：'))
                            {
                                stripped = Some(after_colon.trim_start());
                                break 'outer;
                            }
                            if tail_ws.starts_with('\n') || tail_ws.starts_with('\r') {
                                stripped = Some(tail_ws.trim_start());
                                break 'outer;
                            }
                        }
                    }
                }
            }
            match stripped {
                Some(next) => s = next,
                None => break,
            }
        }
        s.trim().to_string()
    }

    #[cfg_attr(not(desktop), allow(dead_code))]
    pub(super) fn adapt_question_for_hark(raw: &str) -> String {
        let mut s = raw.trim().to_string();
        for (pat, rep) in [
            ("群里的各位", "你"),
            ("群里各位", "你"),
            ("群里大家", "你"),
            ("各位好", "你好"),
            ("大家好", "你好"),
            ("请各位", "请你"),
            ("请大家", "请你"),
            ("各位成员", "你"),
            ("各位助手", "你"),
            ("你们分别", "请你"),
            ("你们各自", "请你"),
            ("你们几个", "你"),
            ("你们", "你"),
        ] {
            s = s.replace(pat, rep);
        }

        for action in [
            "觉得", "怎么", "看看", "看下", "看", "帮忙", "帮我", "帮", "来", "说说", "说下", "说",
            "回答", "回复", "回", "能否", "能", "可以", "一起", "各自", "都", "有", "给",
        ] {
            s = s.replace(&format!("各位{action}"), &format!("你{action}"));
            s = s.replace(&format!("大家{action}"), &format!("你{action}"));
        }

        for prefix in [
            "各位，",
            "各位,",
            "各位：",
            "各位:",
            "各位、",
            "各位 ",
            "大家，",
            "大家,",
            "大家：",
            "大家:",
            "大家、",
            "大家 ",
        ] {
            if let Some(rest) = s.strip_prefix(prefix) {
                let rest_trim = rest.trim();
                if !rest_trim.is_empty() {
                    s = rest_trim.to_string();
                    break;
                }
            }
        }

        let cleaned = s.trim().to_string();
        if cleaned.is_empty() {
            raw.trim().to_string()
        } else {
            cleaned
        }
    }

    pub(super) fn sanitize_shared_context_for_hark(raw: &str) -> String {
        let base = Self::sanitize_shared_context_for_prompt(raw);
        let mut out_lines: Vec<String> = Vec::new();
        for line in base.lines() {
            let t = line.trim();
            if t == "已有结论" {
                out_lines.push("背景要点：".to_string());
                continue;
            }
            if let Some(inner) = t
                .strip_prefix("已有结论（议题：")
                .and_then(|s| s.strip_suffix('）'))
            {
                out_lines.push(format!("背景要点（{inner}）："));
                continue;
            }
            if let Some(rest) = t.strip_prefix("- 观点") {
                if let Some(pos) = rest.find(": ") {
                    if rest[..pos].chars().all(|c| c.is_ascii_digit()) {
                        out_lines.push(format!("- {}", &rest[pos + 2..]));
                        continue;
                    }
                }
            }
            out_lines.push(line.to_string());
        }
        crate::group_orchestrator::clip_with_marker(&out_lines.join("\n"), 3000)
    }

    pub(super) async fn record_group_context_delivery(
        &self,
        group_id: &str,
        member_key: &AccountKey,
        msg_id: &str,
        view_instance_id: u64,
        fingerprint: u64,
        context_ids: Vec<String>,
    ) {
        let mut locked = self.inner.lock().await;
        let Some(group) = locked.store.group_chats.iter().find(|g| g.id == group_id) else {
            return;
        };
        if !group.messages.iter().any(|message| message.id == msg_id) {
            return;
        }
        let retained_ids: HashSet<String> = group
            .messages
            .iter()
            .map(|message| message.id.clone())
            .collect();
        let key = (group_id.to_string(), member_key.clone());
        let previous_sync = locked
            .group_context_synced
            .insert(key.clone(), (view_instance_id, fingerprint));
        let delivered = locked.group_member_context_ids.entry(key).or_default();
        if previous_sync.is_none_or(|(previous_view_id, _)| previous_view_id != view_instance_id) {
            delivered.clear();
        }
        delivered.extend(context_ids);
        delivered.retain(|id| retained_ids.contains(id));
        let bound_thread_url = locked
            .store
            .group_chats
            .iter()
            .find(|g| g.id == group_id)
            .and_then(|g| {
                g.thread_bindings
                    .iter()
                    .find(|tb| &tb.member == member_key)
                    .map(|tb| tb.thread_url.clone())
            })
            .unwrap_or_default();
        drop(locked);
        self.commit_group_section_pending(
            group_id,
            member_key,
            msg_id,
            view_instance_id,
            &bound_thread_url,
        );
    }

    pub(super) async fn build_turn_prompt_for_member(
        &self,
        group_id: &str,
        member_key: &AccountKey,
        view_instance_id: u64,
        msg_id: &str,
        user_msg_id: &str,
        raw_user_content: &str,
        stage_instruction: Option<&str>,
        hop_depth: u8,
    ) -> Option<(String, String, String, u64, Vec<String>)> {
        let locked = self.inner.lock().await;
        let group = locked.store.group_chats.iter().find(|g| g.id == group_id)?;

        // Fold the bound thread/session identity into the fingerprint: if
        // the actual session changed since the last recorded delivery
        // (e.g. a rebuilt Muse session), the fingerprint mismatch forces a
        // full context sync even when shared knowledge is unchanged. This
        // also covers delivery being recorded after the binding was saved.
        let fingerprint = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            Self::compute_group_knowledge_fingerprint(group, member_key).hash(&mut hasher);
            match group
                .thread_bindings
                .iter()
                .find(|tb| &tb.member == member_key)
            {
                Some(binding) => binding.thread_url.hash(&mut hasher),
                None => "no-thread-binding".hash(&mut hasher),
            }
            hasher.finish()
        };
        let synced_key = (group_id.to_string(), member_key.clone());
        let context_sync = locked
            .group_context_synced
            .get(&synced_key)
            .filter(|(synced_view_id, _)| *synced_view_id == view_instance_id);
        // External (API/CLI) members are stateless: each turn is a fresh
        // system+user call with no server-side thread (see
        // execute_external_member_turn), so fingerprint-skipping their
        // knowledge pack would silently drop shared context/roles/skills on
        // every later round. They therefore always get the full pack; the
        // identical system prefix is also what provider prompt caching wants.
        // Fingerprint gating applies to threaded members only.
        let needs_full_sync = member_key.provider_id.is_external()
            || context_sync
                .is_none_or(|(_, synced_fingerprint)| *synced_fingerprint != fingerprint);

        let member_pairs: Vec<(AccountKey, String)> = group
            .members
            .iter()
            .filter_map(|m| Self::resolve_member_alias_locked(&locked, m).map(|a| (m.clone(), a)))
            .collect();

        let is_hark = member_key.provider_id.is_hark();
        let stripped_question = Self::strip_routing_mentions(raw_user_content, &member_pairs);
        let clean_question = {
            #[cfg_attr(not(desktop), allow(unused_mut))]
            let mut q = if is_hark {
                Self::adapt_question_for_hark(&stripped_question)
            } else {
                stripped_question
            };
            #[cfg(desktop)]
            if let Some(note) = group
                .messages
                .iter()
                .find(|m| m.id == user_msg_id)
                .and_then(|m| {
                    Self::format_cached_attachment_paths(
                        &locked.app_data_dir,
                        &m.media,
                        locked.store.settings.computer_use.enabled,
                    )
                })
            {
                q = if q.trim().is_empty() {
                    note
                } else {
                    format!("{q}\n\n{note}")
                };
            }
            q
        };

        let member_role_rec = group.member_roles.iter().find(|r| &r.member == member_key);
        let my_role = member_role_rec
            .map(|r| r.role.trim())
            .filter(|r| !r.is_empty());
        let cue_agent_role_prompt = if member_key.provider_id.is_cue() {
            cue_role_uid_from_key(member_key)
                .or_else(|| member_role_rec.and_then(|r| r.cue_agent_uid.as_deref()))
                .and_then(|aid| {
                    Self::find_group_member_account_locked(&locked, member_key)
                        .and_then(|a| a.cue_agents.iter().find(|p| p.agent_uid == aid))
                })
                .and_then(|p| p.role_prompt.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        } else {
            None
        };

        let enabled_skills: Vec<&GroupSharedSkill> =
            group.shared_skills.iter().filter(|s| s.enabled).collect();
        let has_shared_ctx = !group.shared_context.trim().is_empty();
        let stage_clean = stage_instruction.map(str::trim).filter(|s| !s.is_empty());

        let format_skill_lines = |max_chars: usize| -> Vec<String> {
            let mut skill_lines = Vec::new();
            let mut total_chars = 0usize;
            for sk in &enabled_skills {
                let line = format!("- 《{}》：{}", sk.name.trim(), sk.content.trim());
                let count = line.chars().count();
                if total_chars + count > max_chars && !skill_lines.is_empty() {
                    break;
                }
                total_chars += count;
                skill_lines.push(line);
            }
            skill_lines
        };

        let is_webview_parallel = !member_key.provider_id.is_external()
            && group.workflow_mode == GroupWorkflowMode::Parallel
            && stage_clean.is_none();
        let note_section = if locked.store.settings.ai_note_access_enabled {
            Some(note_agent::build_note_index_prompt(&locked.store.notes))
        } else {
            None
        };
        let desktop_section = if !member_key.provider_id.is_external() {
            Self::build_context_desktop_prompt(&locked)
        } else {
            None
        };
        // Slimming: notebook/desktop sections are re-sent in full only when
        // this (group, member, view) has no confirmed delivery of the current
        // content, or the user explicitly asks about notes/desktop control.
        // External API/CLI members have no server thread to remember the
        // sections, so they always get them in full and never record delivery.
        // Requiring context_sync (the knowledge-sync record, same view) means
        // every existing reset path that clears that record (thread-binding
        // reset, clear messages, new topic, member removal, hung-webview
        // discard) also forces the sections to be re-sent.
        // System follow-up rounds (note read-back / desktop result) reuse the
        // original user text, so keyword forcing is disabled for them; the
        // hash check still re-sends if the catalog changed in between.
        let is_commander_stage =
            group.workflow_mode == GroupWorkflowMode::Commander && stage_clean.is_some();
        let include_note_section = !is_commander_stage || !(is_hark || hop_depth == 0);
        let is_system_followup = stage_clean.is_some_and(|stage| {
            stage.starts_with("[系统回传：已为你读取以下笔记全文]")
                || stage.starts_with("[本机桌面控制执行结果]")
        });
        let bound_thread_url = group
            .thread_bindings
            .iter()
            .find(|tb| &tb.member == member_key)
            .map(|tb| tb.thread_url.as_str())
            .unwrap_or_default();
        let delivered_sections = if context_sync.is_some() {
            self.group_section_delivered(group_id, member_key, view_instance_id, bound_thread_url)
        } else {
            None
        };
        let force_sections = member_key.provider_id.is_external();
        // 指挥官/接力阶段指令同样可能要求记笔记/控电脑，一并做意图检测。
        let intent_text = match stage_clean {
            Some(stage) if !is_system_followup => format!("{raw_user_content}\n{stage}"),
            _ => raw_user_content.to_string(),
        };
        let (note_section, pending_note_hash) = if include_note_section {
            Self::gate_prompt_section(
                note_section,
                delivered_sections.and_then(|sections| sections.note_hash),
                force_sections
                    || (!is_system_followup && Self::mentions_note_request(&intent_text)),
            )
        } else {
            (None, None)
        };
        let (desktop_section, pending_desktop_hash) = if include_note_section {
            Self::gate_prompt_section(
                desktop_section,
                delivered_sections.and_then(|sections| sections.desktop_hash),
                force_sections
                    || (!is_system_followup && Self::mentions_desktop_request(&intent_text)),
            )
        } else {
            (None, None)
        };
        if !force_sections {
            self.register_group_section_pending(
                group_id,
                member_key,
                msg_id,
                view_instance_id,
                pending_note_hash,
                pending_desktop_hash,
            );
        }

        let mut cutoff = group
            .messages
            .iter()
            .position(|m| m.id == msg_id)
            .unwrap_or(group.messages.len());
        if group.workflow_mode == GroupWorkflowMode::Review && stage_clean.is_some() {
            if let Some(user_pos) = group.messages.iter().position(|m| m.id == user_msg_id) {
                cutoff = cutoff.min(user_pos);
            }
        }

        let user_msg_opt = group.messages.iter().find(|m| m.id == user_msg_id);
        let quoted_msg_opt = user_msg_opt
            .and_then(|um| um.reply_to_id.as_deref())
            .and_then(|rid| group.messages[..cutoff].iter().find(|m| m.id == rid));
        let quoted_block = quoted_msg_opt.and_then(|qm| {
            let text = if qm.role == "user" {
                let stripped = Self::strip_routing_mentions(&qm.content, &member_pairs);
                let trimmed = stripped.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(crate::group_orchestrator::clip_with_marker(trimmed, 2000))
                }
            } else {
                Self::sanitize_history_assistant_text_with_limit(&qm.content, 2000)
            }?;
            let speaker = if qm.role == "user" {
                "用户".to_string()
            } else {
                let raw_speaker = qm
                    .sender
                    .as_ref()
                    .and_then(|sk| Self::resolve_member_alias_locked(&locked, sk))
                    .unwrap_or_else(|| qm.sender_name.clone());
                Self::format_safe_speaker_label(&raw_speaker, qm.sender.as_ref())
            };
            Some(if is_hark {
                format!("引用内容（{speaker}）：\n{text}")
            } else {
                format!("[引用消息（{speaker}）]\n{text}")
            })
        });

        let mut mentioned_blocks: Vec<String> = Vec::new();
        let mut mentioned_msg_ids: HashSet<String> = HashSet::new();
        if quoted_block.is_none() && group.cross_member_context && stage_clean.is_none() {
            let q_lower = clean_question.to_lowercase();
            let mut candidates: Vec<(&AccountKey, String)> = member_pairs
                .iter()
                .filter(|(mk, alias)| {
                    base_account_key(mk) != base_account_key(member_key)
                        && alias.trim().chars().count() >= 2
                })
                .map(|(mk, alias)| (mk, Self::format_safe_speaker_label(alias, Some(mk))))
                .collect();
            candidates.sort_by(|a, b| b.1.chars().count().cmp(&a.1.chars().count()));
            let mut seen_speakers: HashSet<AccountKey> = HashSet::new();
            for (mk, safe_alias) in candidates {
                if mentioned_blocks.len() >= 2 {
                    break;
                }
                let base_mk = base_account_key(mk);
                if seen_speakers.contains(&base_mk) {
                    continue;
                }
                let raw_alias_lower = member_pairs
                    .iter()
                    .find(|(k, _)| k == mk)
                    .map(|(_, a)| a.trim().to_lowercase())
                    .unwrap_or_default();
                let hit = q_lower.contains(&safe_alias.to_lowercase())
                    || (!raw_alias_lower.is_empty()
                        && raw_alias_lower.chars().count() >= 2
                        && q_lower.contains(&raw_alias_lower));
                if !hit {
                    continue;
                }
                if let Some(latest) = group.messages[..cutoff].iter().rev().find(|m| {
                    m.role == "assistant"
                        && m.id != msg_id
                        && m.status == GroupReplyStatus::Done
                        && m.sender.as_ref().is_some_and(|s| s == mk)
                        && !m.content.trim().is_empty()
                }) {
                    if let Some(full_text) =
                        Self::sanitize_history_assistant_text_with_limit(&latest.content, 2000)
                    {
                        seen_speakers.insert(base_mk);
                        mentioned_msg_ids.insert(latest.id.clone());
                        mentioned_blocks.push(if is_hark {
                            format!("{safe_alias} 刚才的回复：\n{full_text}")
                        } else {
                            format!("[提及成员「{safe_alias}」的最近回复]\n{full_text}")
                        });
                    }
                }
            }
        }

        let delivered = context_sync.and_then(|_| locked.group_member_context_ids.get(&synced_key));
        let was_delivered = |message: &GroupChatMessage| {
            !member_key.provider_id.is_external()
                && delivered.is_some_and(|ids| ids.contains(&message.id))
        };
        let mut context_ids = mentioned_msg_ids.iter().cloned().collect::<Vec<_>>();
        if quoted_block.is_some() {
            context_ids.extend(quoted_msg_opt.map(|message| message.id.clone()));
        }

        let my_work_note = group
            .member_roles
            .iter()
            .find(|mr| mr.member == *member_key)
            .map(|mr| mr.work_note.trim())
            .filter(|s| !s.is_empty());

        if is_webview_parallel {
            let mut sys_sections: Vec<String> = Vec::new();
            if needs_full_sync {
                if group.cross_member_context && group.members.len() > 1 {
                    let mut seen_peers: HashSet<AccountKey> = HashSet::new();
                    let mut peer_labels: Vec<String> = Vec::new();
                    let target_base = base_account_key(member_key);
                    for (mk, raw_alias) in &member_pairs {
                        let bm = base_account_key(mk);
                        if bm == target_base || !seen_peers.insert(bm) {
                            continue;
                        }
                        peer_labels.push(Self::format_safe_speaker_label(raw_alias, Some(mk)));
                        if peer_labels.len() >= 6 {
                            break;
                        }
                    }
                    if !peer_labels.is_empty() {
                        let topic = group.name.trim();
                        let peers_joined = peer_labels.join("、");
                        if is_hark {
                            sys_sections.push(format!(
                "当前为话题「{topic}」的多方讨论（其余参与方：{peers_joined}），请直接给出你的独立观点。"
              ));
                        } else {
                            sys_sections.push(format!(
                "[多方讨论背景] 讨论主题：{topic}；同组其他参与方：{peers_joined}（后续如有其他参与方回复会一并附带供参考）。"
              ));
                        }
                    }
                }
                if let Some(role) = my_role {
                    sys_sections.push(format!("请侧重从「{role}」视角回答。"));
                }
                if let Some(wn) = my_work_note {
                    sys_sections.push(format!("[个人长期工作笔记]\n{wn}"));
                }
                if let Some(ref cue_rp) = cue_agent_role_prompt {
                    sys_sections.push(format!("[角色设定]\n{cue_rp}"));
                }
                if has_shared_ctx {
                    let ctx_snip = if is_hark {
                        Self::sanitize_shared_context_for_hark(&group.shared_context)
                    } else {
                        Self::sanitize_shared_context_for_prompt(&group.shared_context)
                    };
                    sys_sections.push(format!("参考背景：\n{ctx_snip}"));
                }
                if !enabled_skills.is_empty() {
                    let skill_lines = format_skill_lines(4000);
                    if !skill_lines.is_empty() {
                        sys_sections.push(format!("回答要求：\n{}", skill_lines.join("\n")));
                    }
                }
            }
            if let Some(ref ns) = note_section {
                sys_sections.push(ns.clone());
            }
            if let Some(ref ds) = desktop_section {
                sys_sections.push(ds.clone());
            }

            let mut user_sections: Vec<String> = Vec::new();
            if let Some(ref qb) = quoted_block {
                user_sections.push(qb.clone());
            }
            // A quote-directed turn still carries the bounded incremental
            // history (6 x 400 chars) in addition to the quote block; the
            // quoted message itself is excluded to avoid duplication.
            if group.cross_member_context {
                if quoted_block.is_none() {
                    for mb in &mentioned_blocks {
                        user_sections.push(mb.clone());
                    }
                }
                let mut delta_rev = group.messages[..cutoff]
                    .iter()
                    .rev()
                    .filter(|m| {
                        m.id != user_msg_id
                            && m.id != msg_id
                            && quoted_msg_opt.is_none_or(|qm| qm.id != m.id)
                            && !mentioned_msg_ids.contains(&m.id)
                            && !was_delivered(m)
                            && m.role == "assistant"
                            && m.status == GroupReplyStatus::Done
                            && !m.content.trim().is_empty()
                            && m.sender.as_ref().is_some_and(|s| s != member_key)
                    })
                    .filter_map(|m| {
                        let snip =
                            Self::sanitize_history_assistant_text_with_limit(&m.content, 400)?;
                        let raw_speaker = m
                            .sender
                            .as_ref()
                            .and_then(|sk| Self::resolve_member_alias_locked(&locked, sk))
                            .unwrap_or_else(|| m.sender_name.clone());
                        let label =
                            Self::format_safe_speaker_label(&raw_speaker, m.sender.as_ref());
                        Some((&m.id, format!("- {label}: {snip}")))
                    })
                    .take(7)
                    .collect::<Vec<_>>();
                let delta_has_more = delta_rev.len() > 6;
                delta_rev.truncate(6);
                let mut delta_lines = delta_rev
                    .into_iter()
                    .rev()
                    .map(|(id, line)| {
                        context_ids.push(id.clone());
                        line
                    })
                    .collect::<Vec<_>>();
                if delta_has_more {
                    delta_lines.insert(0, "（更早的群内回复已省略，仅显示最近 6 条）".to_string());
                }
                if !delta_lines.is_empty() {
                    let header = if is_hark {
                        "群内其他成员最近回复："
                    } else {
                        "[其他成员增量回复]"
                    };
                    user_sections.push(format!("{header}\n{}", delta_lines.join("\n")));
                }
            }

            if sys_sections.is_empty() && user_sections.is_empty() {
                return Some((
                    String::new(),
                    clean_question.clone(),
                    clean_question,
                    fingerprint,
                    context_ids,
                ));
            }

            user_sections.push(format!("问题：\n{clean_question}"));
            let system_section = sys_sections.join("\n\n");
            let user_section = user_sections.join("\n\n");
            let full_prompt = if system_section.is_empty() {
                user_section.clone()
            } else {
                format!("{system_section}\n\n{user_section}")
            };
            return Some((
                system_section,
                user_section,
                full_prompt,
                fingerprint,
                context_ids,
            ));
        }

        let include_general_history = group.cross_member_context || stage_clean.is_some();
        let (history_lines, history_has_more) = if include_general_history {
            let mut history_rev = group.messages[..cutoff]
                .iter()
                .rev()
                .filter(|m| {
                    m.id != user_msg_id
            && m.id != msg_id
            && quoted_msg_opt.is_none_or(|qm| qm.id != m.id)
            && !mentioned_msg_ids.contains(&m.id)
            // Stage turns (commander hop0 / review) used to bypass the
            // delivered-history filter, resending the same 6 history lines
            // to a member whose thread already received them in an earlier
            // round/stage. was_delivered is per (group, member, view) and
            // only recorded after confirmed delivery, and it is always
            // false for stateless external members and first-time members,
            // so filtering here cannot starve a member of unseen history.
            && !was_delivered(m)
            && m.status == GroupReplyStatus::Done
            && !m.content.trim().is_empty()
                })
                .filter_map(|m| {
                    if m.role == "user" {
                        let q = Self::strip_routing_mentions(&m.content, &member_pairs);
                        let snip = crate::group_orchestrator::clip_with_marker(&q, 200);
                        if snip.is_empty() {
                            None
                        } else {
                            Some((&m.id, format!("- 提问: {snip}")))
                        }
                    } else {
                        let snip =
                            Self::sanitize_history_assistant_text_with_limit(&m.content, 400)?;
                        let raw_speaker = m
                            .sender
                            .as_ref()
                            .and_then(|sk| Self::resolve_member_alias_locked(&locked, sk))
                            .unwrap_or_else(|| m.sender_name.clone());
                        let label =
                            Self::format_safe_speaker_label(&raw_speaker, m.sender.as_ref());
                        Some((&m.id, format!("- {label}: {snip}")))
                    }
                })
                .take(7)
                .collect::<Vec<_>>();
            let has_more = history_rev.len() > 6;
            history_rev.truncate(6);
            history_rev.reverse();
            (history_rev, has_more)
        } else {
            (Vec::new(), false)
        };

        let current_msg_task = group
            .messages
            .iter()
            .find(|m| m.id == msg_id)
            .and_then(|m| m.task.as_ref());
        let is_a2a_task = current_msg_task.is_some_and(|t| t.kind == GroupTaskKind::A2aRelay);
        let task_card_id_opt = current_msg_task.and_then(|t| t.task_card_id.as_deref());
        let tpl_min_hops = group
            .task_cards
            .iter()
            .find(|c| {
                task_card_id_opt.is_some_and(|cid| c.id == cid)
                    || c.root_user_msg_id.as_deref() == Some(user_msg_id)
            })
            .and_then(|c| c.template_id.as_deref())
            .and_then(|tid| group.relay_templates.iter().find(|t| t.id == tid))
            .map(|tpl| (tpl.steps.len().saturating_sub(1)) as u8)
            .unwrap_or(0);
        let effective_max_hops = group
            .max_relay_hops
            .clamp(1, MAX_GROUP_RELAY_HOPS)
            .max(tpl_min_hops)
            .min(MAX_GROUP_RELAY_HOPS);
        let is_a2a_active = (group.workflow_mode == GroupWorkflowMode::A2aRelay || is_a2a_task)
            && hop_depth < effective_max_hops;
        let mut sys_sections: Vec<String> = Vec::new();
        if needs_full_sync {
            if let Some(role) = my_role {
                if is_commander_stage && is_hark {
                    sys_sections.push(format!("请侧重从「{role}」视角处理。"));
                } else {
                    sys_sections.push(format!(
                        "[回答视角偏好]\n请重点从「{role}」视角进行分析与解答。"
                    ));
                }
            }
            if let Some(wn) = my_work_note {
                sys_sections.push(format!("[个人长期工作笔记]\n{wn}"));
            }
            if let Some(ref cue_rp) = cue_agent_role_prompt {
                sys_sections.push(format!("[角色设定]\n{cue_rp}"));
            }
            if has_shared_ctx {
                let ctx_snip = if is_hark {
                    Self::sanitize_shared_context_for_hark(&group.shared_context)
                } else {
                    Self::sanitize_shared_context_for_prompt(&group.shared_context)
                };
                if is_commander_stage && is_hark {
                    sys_sections.push(format!("参考背景：\n{ctx_snip}"));
                } else {
                    sys_sections.push(format!("[背景资料]\n{ctx_snip}"));
                }
            }
            if !enabled_skills.is_empty() {
                let skill_lines = format_skill_lines(4000);
                if !skill_lines.is_empty() {
                    if is_commander_stage && is_hark {
                        sys_sections.push(format!("输出要求：\n{}", skill_lines.join("\n")));
                    } else {
                        sys_sections.push(format!("[输出规范]\n{}", skill_lines.join("\n")));
                    }
                }
            }
        } else if has_shared_ctx
            || !enabled_skills.is_empty()
            || my_role.is_some()
            || my_work_note.is_some()
        {
            sys_sections.push("（请继续遵循本会话已提供的背景资料与输出规范）".to_string());
        }

        if !is_commander_stage {
            if let Some(stage_inst) = stage_clean {
                sys_sections.push(format!("[阶段要求]\n{stage_inst}"));
            }
        }
        if include_note_section {
            if let Some(ns) = note_section {
                sys_sections.push(ns);
            }
            if let Some(ds) = desktop_section {
                sys_sections.push(ds);
            }
        }

        let mut user_sections: Vec<String> = Vec::new();
        if let Some(ref qb) = quoted_block {
            user_sections.push(qb.clone());
        }
        {
            if quoted_block.is_none() {
                for mb in &mentioned_blocks {
                    user_sections.push(mb.clone());
                }
            }
            if !history_lines.is_empty() && (!is_commander_stage || hop_depth == 0) {
                let mut history_vec = history_lines
                    .into_iter()
                    .map(|(id, line)| {
                        context_ids.push(id.clone());
                        line
                    })
                    .collect::<Vec<_>>();
                if history_has_more {
                    history_vec.insert(0, "（更早的群内消息已省略，仅显示最近 6 条）".to_string());
                }
                let history = history_vec.join("\n");
                if is_commander_stage && is_hark {
                    user_sections.push(format!("此前讨论背景：\n{history}"));
                } else if is_hark {
                    user_sections.push(format!("此前讨论参考：\n{history}"));
                } else {
                    user_sections.push(format!("[上文纪要]\n{history}"));
                }
            }
        }

        if is_a2a_active {
            let other_names = group
                .members
                .iter()
                .filter(|m| *m != member_key)
                .filter_map(|m| {
                    Self::resolve_member_alias_locked(&locked, m).map(|a| {
                        format!(
                            "@「{}」",
                            Self::format_disambiguated_member_mention_token(m, &a, &member_pairs)
                        )
                    })
                })
                .collect::<Vec<_>>()
                .join("、");
            if !other_names.is_empty() {
                let instruction = format!(
          "如需接力或退回修改给其他成员，请在回答末尾原样附上完整 @标记（可选：{other_names}，同名成员需保留括号后缀）；若完成或交接且有产出文件/截图/链接，请另起一行标注 `交付物: 路径或链接`；重要：若仅为确认收到、等待结果或无新产出/新动作，严禁 @ 对方，也不要写「请回复@我」。"
        );
                user_sections.push(if is_hark {
                    instruction
                } else {
                    format!("[接力标记说明]\n{instruction}")
                });
            }
        }

        if is_commander_stage {
            if let Some(stage_inst) = stage_clean {
                user_sections.push(stage_inst.to_string());
            }
        } else {
            if sys_sections.is_empty() && user_sections.is_empty() {
                return Some((
                    String::new(),
                    clean_question.clone(),
                    clean_question,
                    fingerprint,
                    context_ids,
                ));
            }

            user_sections.push(format!(
                "[当前问题]\n{}\n（请直接回答「当前问题」，不要复述上方方括号标题）",
                clean_question
            ));
        }

        let system_section = sys_sections.join("\n\n");
        let user_section = user_sections.join("\n\n");
        let full_prompt = if system_section.is_empty() {
            user_section.clone()
        } else {
            format!("{system_section}\n\n{user_section}")
        };
        Some((
            system_section,
            user_section,
            full_prompt,
            fingerprint,
            context_ids,
        ))
    }
}

#[cfg(test)]
mod sync_not_ready_contract_tests {
    use super::*;

    #[test]
    fn sync_not_ready_prefix_round_trips() {
        let error = SessionManager::sync_not_ready_error("回复还在生成中，稍后自动同步");
        assert_eq!(error, "sync_not_ready:回复还在生成中，稍后自动同步");
        assert!(SessionManager::is_sync_not_ready_error(&error));
        assert_eq!(
            SessionManager::sync_not_ready_detail(&error),
            Some("回复还在生成中，稍后自动同步")
        );
        // Already-prefixed details are not double-prefixed.
        assert_eq!(SessionManager::sync_not_ready_error(&error), error);
        // Plain failures stay plain.
        assert!(!SessionManager::is_sync_not_ready_error("该成员当前未登录"));
        assert_eq!(
            SessionManager::sync_not_ready_detail("该成员当前未登录"),
            None
        );
    }

    fn dot_snapshot(
        text: &str,
        in_progress: bool,
        terminal_failure: Option<&str>,
    ) -> crate::protocol_dot::RoomReplySnapshot {
        crate::protocol_dot::RoomReplySnapshot {
            text: text.to_string(),
            in_progress,
            messages: Vec::new(),
            media: Vec::new(),
            terminal_failure: terminal_failure.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn dot_terminal_failure_decision_precedence() {
        let failed = dot_snapshot(
            "部分回复",
            false,
            Some("Dot 原请求生成失败（boom），可点击重试"),
        );
        // Terminal alone: real-failure tier, plain reason (no
        // sync_not_ready prefix, so auto-sync stops), partial kept.
        let (reason, partial) =
            super::dot_terminal_failure_decision(Some(&failed), None).expect("terminal");
        assert!(!SessionManager::is_sync_not_ready_error(&reason), "{reason}");
        assert!(reason.contains("可点击重试"), "{reason}");
        assert_eq!(partial, "部分回复");

        // Terminal wins over a completed-looking reply on the
        // other view (terminal beats complete/partial).
        let completed = dot_snapshot("看似完整的回复", false, None);
        assert!(super::dot_terminal_failure_decision(Some(&failed), Some(&completed)).is_some());
        assert!(super::dot_terminal_failure_decision(Some(&completed), Some(&failed)).is_some());

        // A still-generating other view wins over terminal: one
        // segment erroring mid-turn must not kill a long task;
        // this stays sync_not_ready upstream.
        let running = dot_snapshot("生成中", true, None);
        assert_eq!(
            super::dot_terminal_failure_decision(Some(&failed), Some(&running)),
            None
        );
        assert_eq!(
            super::dot_terminal_failure_decision(Some(&running), Some(&failed)),
            None
        );

        // No terminal signal anywhere: ordinary not-ready, never
        // a fabricated failure.
        assert_eq!(
            super::dot_terminal_failure_decision(Some(&running), Some(&completed)),
            None
        );
        assert_eq!(super::dot_terminal_failure_decision(None, None), None);

        // Both views terminal: fuller partial text is kept.
        let failed_room = dot_snapshot(
            "更完整的部分回复文本",
            false,
            Some("Dot 原请求生成失败（room boom），可点击重试"),
        );
        let (reason, partial) =
            super::dot_terminal_failure_decision(Some(&failed), Some(&failed_room))
                .expect("terminal");
        assert!(reason.contains("room boom"), "{reason}");
        assert_eq!(partial, "更完整的部分回复文本");
    }

    #[test]
    fn unconfirmed_recover_dispatches_by_provider() {
        let route = |id: &str| {
            super::unconfirmed_recover_route(&ProviderId::parse(id).expect("known provider"))
        };
        assert_eq!(route("muse"), super::UnconfirmedRecoverRoute::Muse);
        assert_eq!(route("hark"), super::UnconfirmedRecoverRoute::HarkXiaodou);
        assert_eq!(
            route("xiaodou"),
            super::UnconfirmedRecoverRoute::HarkXiaodou
        );
        assert_eq!(route("cue"), super::UnconfirmedRecoverRoute::Cue);
        assert_eq!(route("gemini"), super::UnconfirmedRecoverRoute::Gemini);
        assert_eq!(route("dot"), super::UnconfirmedRecoverRoute::Dot);
        // Non-receipt providers never fall into the Dot path.
        assert_eq!(route("api"), super::UnconfirmedRecoverRoute::Unsupported);
    }

    #[test]
    fn group_reply_solidifiable_requires_complete_and_dispatch() {
        // Incomplete (complete=false) never solidifies, however
        // finished the partial text looks.
        assert!(!super::group_reply_solidifiable(false, false, "完整回复"));
        assert!(!super::group_reply_solidifiable(
            false,
            true,
            "```dispatch\n{\"tasks\":[]}\n```"
        ));
        // Complete, no dispatch awaited: solidifiable (empty text
        // included -- media-only replies are judged by the
        // caller's empty-text-and-no-media guard, not here).
        assert!(super::group_reply_solidifiable(true, false, "完整回复"));
        assert!(super::group_reply_solidifiable(true, false, ""));
        // Complete but the awaited dispatch block has not fully
        // arrived: stays sync_not_ready for auto re-pull.
        assert!(!super::group_reply_solidifiable(
            true,
            true,
            "正在派单\u{2026}"
        ));
        assert!(!super::group_reply_solidifiable(true, true, ""));
        assert!(super::group_reply_solidifiable(
            true,
            true,
            "```dispatch\n{\"tasks\":[]}\n```"
        ));
    }

    #[test]
    fn done_persist_failure_keeps_done_without_unconfirmed_marker() {
        // Completed reply, persist failed: stays Done, never flagged
        // submission-unconfirmed (no fake 待确认), whatever the
        // marker was before completion cleared it.
        assert_eq!(
            super::persist_failure_state(GroupReplyStatus::Done, false),
            (GroupReplyStatus::Done, false)
        );
        assert_eq!(
            super::persist_failure_state(GroupReplyStatus::Done, true),
            (GroupReplyStatus::Done, false)
        );
        // Other statuses keep the previous Error behaviour and the
        // marker exactly as it was.
        assert_eq!(
            super::persist_failure_state(GroupReplyStatus::Streaming, true),
            (GroupReplyStatus::Error, true)
        );
        assert_eq!(
            super::persist_failure_state(GroupReplyStatus::Error, false),
            (GroupReplyStatus::Error, false)
        );
    }

    #[test]
    fn fresh_cookie_resend_blocked_only_when_submission_unconfirmed() {
        // Pre-submission NeedsAuth: stale-cookie recovery resend stays.
        assert!(SessionManager::fresh_cookie_resend_allowed(
            false, true, false
        ));
        // Submitted-but-unconfirmed: never resend the whole turn.
        assert!(!SessionManager::fresh_cookie_resend_allowed(
            false, true, true
        ));
        // Bounded at one resend, and only for NeedsAuth outcomes.
        assert!(!SessionManager::fresh_cookie_resend_allowed(
            true, true, false
        ));
        assert!(!SessionManager::fresh_cookie_resend_allowed(
            false, false, false
        ));
    }

    fn commander_group(workers_json: &str) -> GroupChatRecord {
        serde_json::from_str(&format!(
            r#"{{"id":"g1","name":"g","messages":[{workers_json}]}}"#
        ))
        .expect("group json")
    }

    fn worker_json(
        id: &str,
        status: &str,
        unconfirmed: bool,
        content: &str,
        error: &str,
    ) -> String {
        format!(
            r#"{{"id":"{id}","role":"assistant","senderName":"{id}","content":"{content}","status":"{status}","error":{error},"hopDepth":1,"task":{{"userMsgId":"u1","prompt":"p","kind":"commander_worker","submissionUnconfirmed":{unconfirmed},"workerLabel":["A","{id}"]}}}}"#
        )
    }

    #[test]
    fn commander_summary_blocked_by_unconfirmed_worker() {
        // Unconfirmed worker (Error) + finished worker: synthesis
        // must be blocked, not summarized as an ordinary failure
        // the commander could re-dispatch.
        let group = commander_group(&format!(
            "{},{}",
            worker_json("w1", "error", true, "", r#""待确认""#),
            worker_json("w2", "done", false, "结果", "null"),
        ));
        let error = SessionManager::commander_worker_results(&group, "u1", 1)
            .expect_err("unconfirmed worker blocks synthesis");
        assert!(SessionManager::is_sync_not_ready_error(&error), "{error}");
        assert!(error.contains("不要重新派单"), "{error}");
        assert!(error.contains("同步回复"), "{error}");
        // User-facing callers strip the contract prefix.
        let shown = SessionManager::strip_sync_not_ready_prefix(error);
        assert!(!shown.starts_with("sync_not_ready:"), "{shown}");
        assert!(shown.contains("不要重新派单"), "{shown}");
    }

    #[test]
    fn commander_failure_slot_is_one_sanitized_line() {
        // A raw transport error with a full parameterized URL must
        // not reach the synthesis prompt verbatim.
        let group = commander_group(&format!(
            "{},{}",
            worker_json(
                "w1",
                "error",
                false,
                "",
                r#""拉取失败 https://api.example.com/im?aid=1&token=secret123 第二行""#,
            ),
            worker_json("w2", "done", false, "结果", "null"),
        ));
        let results = SessionManager::commander_worker_results(&group, "u1", 1)
            .expect("ordinary failure summarizes");
        let slot = results[0].2.clone().expect_err("failure slot");
        assert!(!slot.contains("http"), "{slot}");
        assert!(!slot.contains("secret123"), "{slot}");
        assert!(!slot.contains('\n'), "{slot}");
        assert!(slot.contains("拉取失败"), "{slot}");
    }

    #[test]
    fn commander_summary_keeps_ordinary_failures() {
        // Marker-clear failure still summarizes as a failure result.
        let group = commander_group(&format!(
            "{},{}",
            worker_json("w1", "error", false, "", r#""成员失败""#),
            worker_json("w2", "done", false, "结果", "null"),
        ));
        let results = SessionManager::commander_worker_results(&group, "u1", 1)
            .expect("ordinary failure summarizes");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].2, Err("成员失败".to_string()));
        assert_eq!(results[1].2, Ok("结果".to_string()));
    }

    fn shell_task() -> GroupReplyTask {
        let mut task = GroupReplyTask::new("u1", "p", GroupTaskKind::Reply);
        task.submission_unconfirmed = true;
        task.submitted_prompt = Some("p".to_string());
        task.dot_receipt = Some(crate::protocol_dot::DotFollowupMeta {
            room_id: "  ".to_string(),
            sent_msg_id: Some("sent-1".to_string()),
            sent_req_id: "req-1".to_string(),
            dot_member_user_ids: Default::default(),
            baseline_msg_ids: Default::default(),
            initial_remote_ids: Vec::new(),
            asb: None,
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        task.muse_receipt = Some(crate::storage::MuseReceipt {
            session_id: "session-1".to_string(),
            node_id: String::new(),
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        task.hark_receipt = Some(crate::storage::HarkReceipt {
            cid: String::new(),
            response_message_id: Some("resp-1".to_string()),
            idempotency_key: Some("idem-1".to_string()),
            submitted_at_ms: 1,
            before_message_ids: Vec::new(),
            before_message_ids_complete: false,
            observed_message_ids: Vec::new(),
            submitted_prompt_fingerprint: None,
            extra: Default::default(),
        });
        task.xiaodou_receipt = Some(crate::storage::XiaodouReceipt {
            local_msg_id: " ".to_string(),
            conversation_id: Some("conv-1".to_string()),
            question_id: Some("q-1".to_string()),
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        task.cue_receipt = Some(crate::storage::CueReceipt {
            session_uid: "uid-1".to_string(),
            user_msg_id: String::new(),
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        task.gemini_receipt = Some(crate::storage::GeminiReceipt {
            cid: Some("  ".to_string()),
            rid: Some("rid-1".to_string()),
            rcid: Some("rcid-1".to_string()),
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        task.external_receipt = Some(crate::storage::ExternalReceipt {
            kind: "api".to_string(),
            request_id: Some("req-1".to_string()),
            idempotency_key: Some("idem-1".to_string()),
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        task
    }

    #[test]
    fn empty_shell_receipts_are_not_usable_and_do_not_block_abandon() {
        let task = shell_task();
        assert!(!SessionManager::task_has_usable_sync_receipt(&task));
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&task),
            true,
            1_000,
        )
        .is_ok());
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::NeedsAuth,
            Some(&task),
            true,
            1_000,
        )
        .is_ok());
    }

    #[test]
    fn each_usable_receipt_blocks_abandon() {
        let mut dot_room = shell_task();
        dot_room.dot_receipt.as_mut().expect("dot").room_id = "room-1".to_string();
        let mut dot_asb = shell_task();
        dot_asb.dot_receipt.as_mut().expect("dot").asb = Some(crate::protocol_dot::DotAsbReceipt {
            thread_id: "thread-1".to_string(),
            client_user_message_id: "client-1".to_string(),
            turn_id: None,
            submitted_at_ms: 1,
            extra: Default::default(),
        });
        let mut muse = shell_task();
        muse.muse_receipt.as_mut().expect("muse").node_id = "node-1".to_string();
        let mut hark = shell_task();
        hark.hark_receipt.as_mut().expect("hark").cid = "cid-1".to_string();
        let mut xiaodou = shell_task();
        xiaodou
            .xiaodou_receipt
            .as_mut()
            .expect("xiaodou")
            .local_msg_id = "local-1".to_string();
        let mut cue = shell_task();
        cue.cue_receipt.as_mut().expect("cue").user_msg_id = "user-1".to_string();
        let mut gemini = shell_task();
        gemini.gemini_receipt.as_mut().expect("gemini").cid = Some("cid-1".to_string());
        for task in [dot_room, dot_asb, muse, hark, xiaodou, cue, gemini] {
            assert!(SessionManager::task_has_usable_sync_receipt(&task));
            assert!(SessionManager::abandon_unconfirmed_guard(
                GroupReplyStatus::Error,
                Some(&task),
                true,
                1_000,
            )
            .is_err());
        }
    }

    #[test]
    fn hark_receipt_abandon_escape_requires_age_and_hark_only() {
        let mut task = shell_task();
        let hark = task.hark_receipt.as_mut().expect("hark");
        hark.cid = "cid-1".to_string();
        hark.submitted_at_ms = 1_000_000;
        let young = 1_000_000 + SessionManager::HARK_ABANDON_MIN_AGE_MS - 1;
        let old = 1_000_000 + SessionManager::HARK_ABANDON_MIN_AGE_MS;
        // Young usable Hark receipt: sync, never abandon.
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&task),
            true,
            young,
        )
        .is_err());
        // Old Hark-only receipt: abandon escape opens (confirm
        // modal still required by the caller).
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&task),
            true,
            old,
        )
        .is_ok());
        // Confirmation is still mandatory at any age.
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&task),
            false,
            old,
        )
        .is_err());
        // Another provider's usable receipt blocks even when the
        // Hark receipt is old.
        let mut mixed = task.clone();
        mixed.cue_receipt.as_mut().expect("cue").user_msg_id = "user-1".to_string();
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&mixed),
            true,
            old,
        )
        .is_err());
        // No submit stamp and no task stamp: escape stays shut.
        let mut unstamped = task.clone();
        unstamped.hark_receipt.as_mut().expect("hark").submitted_at_ms = 0;
        unstamped.task_updated_at_ms = 0;
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&unstamped),
            true,
            old,
        )
        .is_err());
        // Legacy receipt: an old task stamp lower-bounds the
        // submission age and opens the escape.
        unstamped.task_updated_at_ms = 1_000_000;
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&unstamped),
            true,
            old,
        )
        .is_ok());
    }

    #[test]
    fn abandon_guard_requires_confirmation_unconfirmed_and_failed_status() {
        let task = shell_task();
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&task),
            false,
            1_000,
        )
        .is_err());
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Done,
            Some(&task),
            true,
            1_000,
        )
        .is_err());
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Streaming,
            Some(&task),
            true,
            1_000,
        )
        .is_err());
        let mut confirmed_task = shell_task();
        confirmed_task.submission_unconfirmed = false;
        assert!(SessionManager::abandon_unconfirmed_guard(
            GroupReplyStatus::Error,
            Some(&confirmed_task),
            true,
            1_000,
        )
        .is_err());
        assert!(
            SessionManager::abandon_unconfirmed_guard(GroupReplyStatus::Error, None, true, 1_000)
                .is_err()
        );
    }

    #[test]
    fn abandon_clear_removes_marker_all_receipts_and_prompt() {
        let mut task = shell_task();
        // Even usable receipts are fully cleared by the clear step
        // itself (the guard is what refuses those beforehand).
        task.hark_receipt.as_mut().expect("hark").cid = "cid-1".to_string();
        task.cue_receipt.as_mut().expect("cue").user_msg_id = "user-1".to_string();
        task.gemini_receipt.as_mut().expect("gemini").cid = Some("cid-1".to_string());
        task.task_updated_at_ms = 500;
        SessionManager::clear_abandoned_unconfirmed_task_at(&mut task, 1_000);
        // The clear stamps a tombstone exceeding the receipt
        // stamp so a stale cloud copy cannot resurrect it.
        assert!(task.task_updated_at_ms >= 1_000);
        assert_eq!(task.submission_cleared_at_ms, task.task_updated_at_ms);
        assert!(!task.submission_unconfirmed);
        assert!(task.dot_receipt.is_none());
        assert!(task.muse_receipt.is_none());
        assert!(task.hark_receipt.is_none());
        assert!(task.xiaodou_receipt.is_none());
        assert!(task.cue_receipt.is_none());
        assert!(task.gemini_receipt.is_none());
        assert!(task.external_receipt.is_none());
        assert!(task.submitted_prompt.is_none());
    }
}

#[cfg(test)]
mod merge_dot_receipt_tests {
    use super::merge_dot_receipt;
    use crate::protocol_dot::{DotAsbReceipt, DotFollowupMeta};

    fn asb(turn_id: Option<&str>) -> DotAsbReceipt {
        DotAsbReceipt {
            thread_id: "thread-1".to_string(),
            client_user_message_id: "client-msg-1".to_string(),
            turn_id: turn_id.map(str::to_owned),
            submitted_at_ms: 1_700_000_000_000,
            extra: Default::default(),
        }
    }

    fn room_receipt() -> DotFollowupMeta {
        DotFollowupMeta {
            room_id: "room-1".to_string(),
            sent_msg_id: Some("sent-1".to_string()),
            sent_req_id: "req-1".to_string(),
            dot_member_user_ids: Default::default(),
            baseline_msg_ids: Default::default(),
            initial_remote_ids: Vec::new(),
            asb: None,
            submitted_at_ms: 0,
            extra: Default::default(),
        }
    }

    fn asb_receipt() -> DotFollowupMeta {
        DotFollowupMeta {
            room_id: String::new(),
            sent_msg_id: None,
            sent_req_id: String::new(),
            dot_member_user_ids: Default::default(),
            baseline_msg_ids: Default::default(),
            initial_remote_ids: Vec::new(),
            asb: Some(asb(Some("turn-1"))),
            submitted_at_ms: 0,
            extra: Default::default(),
        }
    }

    #[test]
    fn unconfirmed_none_incoming_keeps_existing() {
        let merged = merge_dot_receipt(Some(room_receipt()), None, true);
        assert_eq!(merged, Some(room_receipt()));
    }

    #[test]
    fn unconfirmed_asb_incoming_merges_into_existing_room() {
        let merged = merge_dot_receipt(Some(room_receipt()), Some(asb_receipt()), true)
            .expect("merged receipt");
        assert_eq!(merged.room_id, "room-1");
        assert_eq!(merged.sent_msg_id.as_deref(), Some("sent-1"));
        assert_eq!(
            merged
                .asb
                .as_ref()
                .and_then(|receipt| receipt.turn_id.as_deref()),
            Some("turn-1")
        );
    }

    #[test]
    fn unconfirmed_room_incoming_retains_existing_asb() {
        let merged = merge_dot_receipt(Some(asb_receipt()), Some(room_receipt()), true)
            .expect("merged receipt");
        assert_eq!(merged.room_id, "room-1");
        assert_eq!(merged.sent_msg_id.as_deref(), Some("sent-1"));
        assert_eq!(
            merged
                .asb
                .as_ref()
                .and_then(|receipt| receipt.turn_id.as_deref()),
            Some("turn-1")
        );
    }

    #[test]
    fn confirmed_store_clears_receipt() {
        assert_eq!(merge_dot_receipt(Some(room_receipt()), None, false), None);
        let mut both = room_receipt();
        both.asb = Some(asb(Some("turn-1")));
        assert_eq!(merge_dot_receipt(Some(both), None, false), None);
    }
}

#[cfg(test)]
mod commander_unconfirmed_gate_tests {
    use super::*;

    fn group_with_worker(worker_unconfirmed: bool, followup_unconfirmed: bool) -> GroupChatRecord {
        serde_json::from_value(serde_json::json!({
            "id": "g1",
            "name": "g",
            "messages": [
                {
                    "id": "w1",
                    "role": "assistant",
                    "senderName": "Worker",
                    "content": "done text",
                    "status": "error",
                    "error": "boom",
                    "hopDepth": 1,
                    "task": {
                        "userMsgId": "u1",
                        "prompt": "work",
                        "kind": "commander_worker",
                        "submissionUnconfirmed": worker_unconfirmed,
                        "externalReceipt": { "kind": "api", "idempotencyKey": "idem-1" },
                        "workerLabel": ["A", "Worker"]
                    }
                },
                {
                    "id": "w1-follow",
                    "role": "assistant",
                    "senderName": "Worker",
                    "content": "follow text",
                    "status": "done",
                    "hopDepth": 1,
                    "replyToId": "w1",
                    "task": {
                        "userMsgId": "u1",
                        "prompt": "work",
                        "kind": "commander_worker",
                        "submissionUnconfirmed": followup_unconfirmed
                    }
                }
            ]
        }))
        .expect("group fixture deserializes")
    }

    #[test]
    fn commander_gate_blocks_unconfirmed_worker() {
        let group = group_with_worker(true, false);
        let error = SessionManager::commander_worker_results(&group, "u1", 1)
            .expect_err("unconfirmed worker must block the round");
        assert!(error.contains("待确认"), "{error}");
        assert!(error.contains("不要重新派单"), "{error}");
    }

    #[test]
    fn commander_gate_blocks_unconfirmed_followup_bubble() {
        let group = group_with_worker(false, true);
        let error = SessionManager::commander_worker_results(&group, "u1", 1)
            .expect_err("unconfirmed follow-up bubble must block the round");
        assert!(error.contains("待确认"), "{error}");
        assert!(error.contains("不要重新派单"), "{error}");
    }

    #[test]
    fn commander_gate_allows_confirmed_worker() {
        let group = group_with_worker(false, false);
        let results = SessionManager::commander_worker_results(&group, "u1", 1)
            .expect("confirmed worker results");
        // Worker + its follow-up bubble are both collected as before;
        // the worker error is carried, not hidden.
        assert_eq!(results.len(), 2);
        assert!(results[0].2.is_err());
    }
}

#[cfg(test)]
mod merge_gemini_receipt_tests {
    use super::{merge_gemini_receipt, SessionManager};
    use crate::storage::GeminiReceipt;

    fn receipt(cid: Option<&str>, rid: Option<&str>, rcid: Option<&str>) -> GeminiReceipt {
        GeminiReceipt {
            cid: cid.map(str::to_owned),
            rid: rid.map(str::to_owned),
            rcid: rcid.map(str::to_owned),
            submitted_at_ms: 1_700_000_000_000,
            extra: Default::default(),
        }
    }

    #[test]
    fn usable_requires_non_blank_cid() {
        assert!(SessionManager::gemini_receipt_usable(&receipt(
            Some("c-1"),
            None,
            None
        )));
        assert!(!SessionManager::gemini_receipt_usable(&receipt(
            None, None, None
        )));
        assert!(!SessionManager::gemini_receipt_usable(&receipt(
            Some("  "),
            Some("r-1"),
            None
        )));
    }

    #[test]
    fn unconfirmed_none_incoming_keeps_existing() {
        let existing = receipt(Some("c-1"), Some("r-1"), None);
        assert_eq!(
            merge_gemini_receipt(Some(existing.clone()), None, true),
            Some(existing)
        );
    }

    #[test]
    fn unconfirmed_shell_incoming_keeps_stored_ids() {
        // A later empty-shell checkpoint must not wipe cid/rid/rcid
        // an earlier checkpoint already persisted.
        let merged = merge_gemini_receipt(
            Some(receipt(Some("c-1"), Some("r-1"), Some("rc-1"))),
            Some(receipt(None, None, None)),
            true,
        )
        .expect("merged receipt");
        assert_eq!(merged.cid.as_deref(), Some("c-1"));
        assert_eq!(merged.rid.as_deref(), Some("r-1"));
        assert_eq!(merged.rcid.as_deref(), Some("rc-1"));
    }

    #[test]
    fn unconfirmed_fuller_incoming_wins() {
        let merged = merge_gemini_receipt(
            Some(receipt(None, None, None)),
            Some(receipt(Some("c-2"), Some("r-2"), Some("rc-2"))),
            true,
        )
        .expect("merged receipt");
        assert_eq!(merged.cid.as_deref(), Some("c-2"));
        assert_eq!(merged.rid.as_deref(), Some("r-2"));
        assert_eq!(merged.rcid.as_deref(), Some("rc-2"));
    }

    #[test]
    fn confirmed_store_clears_receipt() {
        assert_eq!(
            merge_gemini_receipt(Some(receipt(Some("c-1"), None, None)), None, false),
            None
        );
    }
}
