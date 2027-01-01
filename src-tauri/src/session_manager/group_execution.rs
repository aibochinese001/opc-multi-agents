use super::*;

/// Whether an unconfirmed protocol reply can be pulled back
/// automatically, mirroring the frontend `AUTO_SYNC_PROVIDERS`
/// registry (`isUnconfirmedAutoSyncEligible`): Muse auto-syncs
/// without a receipt; Dot/Hark/Xiaodou/Cue only with a usable
/// receipt (the key ids their read-only sync pulls by, same
/// definition as `task_has_usable_sync_receipt`); Gemini never
/// auto-syncs (`autoSync: false`, no history pull-back, manual
/// sync deterministically fails), and unregistered providers have
/// no pull-back channel at all. Copy for a member without this
/// eligibility must not promise automatic sync (or a sync button
/// that cannot work).
fn unconfirmed_auto_pull_eligible(
  provider_id: &ProviderId,
  task: Option<&GroupReplyTask>,
) -> bool {
  if provider_id.is_muse() {
    return true;
  }
  let Some(task) = task else {
    return false;
  };
  if provider_id.is_dot() {
    task
      .dot_receipt
      .as_ref()
      .is_some_and(|receipt| receipt.asb.is_some() || !receipt.room_id.trim().is_empty())
  } else if provider_id.is_hark() {
    task
      .hark_receipt
      .as_ref()
      .is_some_and(|receipt| !receipt.cid.trim().is_empty())
  } else if provider_id.is_xiaodou() {
    task
      .xiaodou_receipt
      .as_ref()
      .is_some_and(|receipt| !receipt.local_msg_id.trim().is_empty())
  } else if provider_id.is_cue() {
    task.cue_receipt.as_ref().is_some_and(|receipt| {
      !receipt.session_uid.trim().is_empty() && !receipt.user_msg_id.trim().is_empty()
    })
  } else {
    false
  }
}

/// Guidance clause for an unconfirmed submission, by auto-pull
/// eligibility. Only eligible members get the sync/auto-sync
/// promise; Gemini is pointed at its original conversation (it
/// has no pull-back at all), and other ineligible members (no
/// usable receipt, so no sync button either) likewise check the
/// original conversation by hand. Never invites a resend.
fn unconfirmed_pull_guidance(provider_id: &ProviderId, auto_pull_eligible: bool) -> &'static str {
  if auto_pull_eligible {
    "请点击「同步回复」或等待自动同步，不要重发"
  } else if provider_id.is_gemini() {
    "Gemini 暂不支持自动补拉，请前往原会话查看，不要重发"
  } else {
    "请前往原会话查看，不要重发"
  }
}

impl SessionManager {
  /// Auto-pull eligibility of this message's unconfirmed task, for
  /// copy selection only (see `unconfirmed_auto_pull_eligible`).
  async fn group_unconfirmed_auto_pull_eligible(
    &self,
    group_id: &str,
    msg_id: &str,
    provider_id: &ProviderId,
  ) -> bool {
    if provider_id.is_muse() {
      return true;
    }
    let locked = self.inner.lock().await;
    let task = locked
      .store
      .group_chats
      .iter()
      .find(|group| group.id == group_id)
      .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
      .and_then(|message| message.task.as_deref());
    unconfirmed_auto_pull_eligible(provider_id, task)
  }

  /// Muse group send with in-flight/activity tracking and a
  /// receipt-carrying pre-send checkpoint.
  #[allow(clippy::too_many_arguments)]
  async fn send_muse_group_protocol_with_receipt_tracking(
    &self,
    key: &AccountKey,
    group_title: &str,
    bound_thread_url: Option<&str>,
    proxy_url: Option<&Url>,
    cookie_header: &str,
    prompt: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    checkpoint: Option<crate::protocol_muse::MuseSubmissionCheckpoint<'_>>,
  ) -> crate::protocol_client::ProtocolOutcome<crate::protocol_muse::MuseGroupReply> {
    let base_key = base_account_key(key);
    {
      let mut locked = self.inner.lock().await;
      *locked
        .in_flight_protocol_muse
        .entry(base_key.clone())
        .or_insert(0) += 1;
      locked.recent_muse_activity_ms.insert(base_key.clone(), now_ms());
    }
    let muse_auto = crate::protocol_muse::MuseInlineAutoApprove {
      enabled: &self.auto_approve,
      max_rounds: MAX_PROTOCOL_AUTO_APPROVALS,
      pick_decision: &pick_muse_auto_approve_decision,
    };
    let res = crate::protocol_muse::send_group_session_stream_reply_with_receipt(
      &key.uuid,
      group_title,
      bound_thread_url,
      proxy_url,
      cookie_header,
      prompt,
      attachments,
      progress_tx,
      Some(&muse_auto),
      checkpoint,
    )
    .await;
    let mut locked = self.inner.lock().await;
    if let Some(cnt) = locked.in_flight_protocol_muse.get_mut(&base_key) {
      *cnt = cnt.saturating_sub(1);
      if *cnt == 0 {
        locked.in_flight_protocol_muse.remove(&base_key);
      }
    }
    let now = now_ms();
    locked.recent_muse_activity_ms.insert(base_key, now);
    locked
      .recent_muse_activity_ms
      .retain(|_, ts| now.saturating_sub(*ts) <= 300_000);
    res
  }

  /// Persist the Xiaodou submission state (unconfirmed marker +
  /// receipt + submitted prompt) for one group reply task, rolling
  /// back in memory when the disk write fails. Xiaodou counterpart
  /// of `store_group_submission`; the external receipt is cleared
  /// (receipts are mutually exclusive), other providers' receipts
  /// are left untouched.
  async fn store_group_xiaodou_submission(
    &self,
    group_id: &str,
    msg_id: &str,
    receipt: Option<crate::storage::XiaodouReceipt>,
    unconfirmed: bool,
    submitted_prompt: Option<&str>,
  ) -> Result<(), String> {
    let mut locked = self.inner.lock().await;
    let group_index = locked.store.group_chats.iter().position(|group| group.id == group_id)
      .ok_or_else(|| "未找到原任务".to_string())?;
    let message_index = locked.store.group_chats[group_index].messages.iter()
      .position(|message| message.id == msg_id)
      .ok_or_else(|| "未找到原任务".to_string())?;
    let task = locked.store.group_chats[group_index].messages[message_index].task.as_mut()
      .ok_or_else(|| "未找到原任务".to_string())?;
    if task.submission_unconfirmed == unconfirmed && task.xiaodou_receipt == receipt
      && task.external_receipt.is_none()
      && task.submitted_prompt.as_deref() == submitted_prompt
    {
      return Ok(());
    }
    // Stamp discipline: only an actual change writes stamps (the
    // no-op above returns first). The stamp is monotonic against
    // both previous stamps so same-ms writes and clock rollback
    // still order after any earlier clear; clearing the marker
    // (true -> false) records the same stamp as the clear time.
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
      std::mem::replace(&mut task.xiaodou_receipt, receipt),
      std::mem::replace(&mut task.external_receipt, None),
      std::mem::replace(&mut task.submitted_prompt, submitted_prompt.map(str::to_owned)),
      std::mem::replace(&mut task.task_updated_at_ms, stamp),
      std::mem::replace(&mut task.submission_cleared_at_ms, cleared_at_ms),
    );
    if let Err(error) = locked.persist_message(msg_id) {
      if let Some(task) = locked.store.group_chats[group_index].messages[message_index].task.as_mut() {
        (
          task.submission_unconfirmed,
          task.xiaodou_receipt,
          task.external_receipt,
          task.submitted_prompt,
          task.task_updated_at_ms,
          task.submission_cleared_at_ms,
        ) = previous;
      }
      return Err(error);
    }
    // Checkpoint landed: schedule a cloud push so other devices
    // see the receipt/marker without waiting for a later write.
    self.mark_store_dirty();
    Ok(())
  }

  /// Persist a Hark group submission checkpoint: submission_unconfirmed
  /// together with the HarkReceipt (cid + responseMessageId +
  /// idempotency key), mirroring `store_group_submission` semantics
  /// (no-op when unchanged, full rollback on persist failure) so a
  /// reply lost to a poll timeout can be synced read-only by
  /// responseMessageId instead of resent. `unconfirmed: false`
  /// (definite server rejection) clears the receipt as well.
  async fn store_hark_group_submission(
    &self,
    group_id: &str,
    msg_id: &str,
    submission: crate::protocol_hark::HarkSubmission,
    prompt: &str,
  ) -> Result<(), String> {
    let unconfirmed = submission.unconfirmed;
    let hark_receipt = submission.receipt;
    let submitted_prompt = unconfirmed.then_some(prompt);
    let mut locked = self.inner.lock().await;
    let group_index = locked.store.group_chats.iter().position(|group| group.id == group_id)
      .ok_or_else(|| "未找到原任务".to_string())?;
    let message_index = locked.store.group_chats[group_index].messages.iter()
      .position(|message| message.id == msg_id)
      .ok_or_else(|| "未找到原任务".to_string())?;
    let task = locked.store.group_chats[group_index].messages[message_index].task.as_mut()
      .ok_or_else(|| "未找到原任务".to_string())?;
    if task.submission_unconfirmed == unconfirmed && task.dot_receipt.is_none()
      && task.muse_receipt.is_none() && task.hark_receipt == hark_receipt
      && task.xiaodou_receipt.is_none() && task.cue_receipt.is_none()
      && task.external_receipt.is_none() && task.gemini_receipt.is_none()
      && task.submitted_prompt.as_deref() == submitted_prompt
    {
      return Ok(());
    }
    // Stamp discipline as in `store_group_xiaodou_submission`:
    // actual changes only (no-op returned above), monotonic
    // against both previous stamps, clear records the same stamp.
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
      std::mem::replace(&mut task.dot_receipt, None),
      std::mem::replace(&mut task.muse_receipt, None),
      std::mem::replace(&mut task.hark_receipt, hark_receipt),
      std::mem::replace(&mut task.xiaodou_receipt, None),
      std::mem::replace(&mut task.cue_receipt, None),
      std::mem::replace(&mut task.external_receipt, None),
      // A Hark checkpoint must not leave a stale Gemini receipt
      // behind (one sending provider per task); Hark tasks never
      // carry one, so this is a no-op on the Hark path itself.
      std::mem::replace(&mut task.gemini_receipt, None),
      std::mem::replace(&mut task.submitted_prompt, submitted_prompt.map(str::to_owned)),
      std::mem::replace(&mut task.task_updated_at_ms, stamp),
      std::mem::replace(&mut task.submission_cleared_at_ms, cleared_at_ms),
    );
    if let Err(error) = locked.persist_message(msg_id) {
      if let Some(task) = locked.store.group_chats[group_index].messages[message_index].task.as_mut() {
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
    self.mark_store_dirty();
    Ok(())
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn try_protocol_member_turn(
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
  ) -> Option<Option<String>> {
    let base_key = base_account_key(member_key);
    enum SetupAbort {
      Fallback,
      MobileError(String),
    }
    let setup = {
      let locked = self.inner.lock().await;
      match Self::find_group_member_account_locked(&locked, member_key) {
        None => Err(if cfg!(not(desktop)) {
          SetupAbort::MobileError("未找到群聊成员账号".to_string())
        } else {
          SetupAbort::Fallback
        }),
        Some(acc) => {
          if !locked.store.settings.enable_protocol_transport
            && !acc.lightweight_chat
            && !member_key.provider_id.is_cue()
            && !member_key.provider_id.is_xiaodou()
            && !member_key.provider_id.is_muse()
            && !member_key.provider_id.is_gemini()
          {
            Err(if cfg!(not(desktop)) {
              SetupAbort::MobileError(
                "请先在设置中开启「协议直连」，移动端群聊仅支持协议直连".to_string(),
              )
            } else {
              SetupAbort::Fallback
            })
          } else {
            let Some(spec) = resolve_provider(&member_key.provider_id) else {
              return None;
            };
            match Self::resolve_account_effective_proxy(&locked.store, acc) {
              Err(err) => Err(if cfg!(not(desktop)) {
                SetupAbort::MobileError(format!("代理配置未就绪：{err}"))
              } else {
                SetupAbort::Fallback
              }),
              Ok(proxy) => {
                let group_opt = locked.store.group_chats.iter().find(|g| g.id == group_id);
                let group_name = group_opt
                  .map(|g| g.name.trim().to_string())
                  .filter(|s| !s.is_empty())
                  .unwrap_or_else(|| group_id.chars().take(8).collect());
                let bound = group_opt
                  .and_then(|g| g.thread_bindings.iter().find(|tb| &tb.member == member_key))
                  .map(|tb| tb.thread_url.clone())
                  .or_else(|| {
                    if !member_key.provider_id.is_cue() {
                      return None;
                    }
                    let aid = cue_role_uid_from_key(member_key).or_else(|| {
                      group_opt
                        .and_then(|g| g.member_roles.iter().find(|mr| &mr.member == member_key))
                        .and_then(|mr| mr.cue_agent_uid.as_deref())
                    })?;
                    acc
                      .cue_agents
                      .iter()
                      .find(|p| p.agent_uid == aid)
                      .map(|p| format!("https://cue.im/chat/{}", p.session_uid))
                  });
                Ok((
                  true,
                  proxy,
                  acc.timezone.clone(),
                  spec.info.entry_url,
                  bound,
                  group_name,
                  acc.bound_identity_email.clone(),
                  acc.bound_auth_user,
                  acc.auth_state.clone(),
                  acc.last_session_verified_at_ms,
                  acc.auth_updated_at_ms,
                  acc.identity_mismatch,
                ))
              }
            }
          }
        }
      }
    };
    let (
      enabled,
      proxy_url,
      timezone,
      entry_url,
      bound_thread_url,
      group_name,
      bound_identity_email,
      bound_auth_user,
      member_auth_state,
      member_last_verified_ms,
      member_auth_updated_ms,
      member_identity_mismatch,
    ) = match setup {
      Ok(val) => val,
      Err(SetupAbort::Fallback) => return None,
      Err(SetupAbort::MobileError(msg)) => {
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(msg)),
            true,
          )
          .await;
        return Some(None);
      }
    };
    if !enabled {
      return None;
    }
    if member_identity_mismatch {
      self
        .update_group_message_state(
          app,
          group_id,
          msg_id,
          GroupReplyStatus::Error,
          None,
          Some(Some(
            "账号身份不匹配（串号），已跳过该成员，请先在账号页处理身份绑定".to_string(),
          )),
          true,
        )
        .await;
      return Some(None);
    }
    let await_dispatch = member_key.provider_id.is_dot() && {
      let locked = self.inner.lock().await;
      locked.store.group_chats.iter().find(|group| group.id == group_id)
        .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
        .and_then(|message| message.task.as_ref())
        .is_some_and(|task| task.await_dispatch)
    };

    let inlined_stage = match attachment {
      Some(att) => {
        if let Some(fb) = fallback_stage_instruction.filter(|s| !s.trim().is_empty()) {
          Some(fb.to_string())
        } else {
          let clipped: String = att.content.trim().chars().take(6000).collect();
          let header = stage_instruction.unwrap_or("请完整阅读以下附加资料并给出回答：");
          Some(format!("{header}\n\n[{}]\n{clipped}", att.filename))
        }
      }
      None => stage_instruction.map(ToString::to_string),
    };

    let Some((_, _, base_prompt, fingerprint, context_ids)) = self
      .build_turn_prompt_for_member(
        group_id,
        member_key,
        0,
        msg_id,
        user_msg_id,
        raw_user_content,
        inlined_stage.as_deref(),
        hop_depth,
      )
      .await
    else {
      return None;
    };
    let followup_atts = crate::desktop_tools::take_group_followup_attachments(msg_id);
    let user_uploads: Vec<crate::protocol_client::DirectUploadAttachment> = if !followup_atts.is_empty() {
      followup_atts
    } else {
      let should_attach_uploads = self
        .should_attach_user_uploads_for_msg(group_id, msg_id, hop_depth, attachment.is_some())
        .await;
      if should_attach_uploads {
        self
          .load_user_turn_attachments(group_id, user_msg_id)
          .await
          .into_iter()
          .map(|(att, _)| att)
          .collect()
      } else {
        Vec::new()
      }
    };
    let doc_block_opt = if !user_uploads.is_empty() {
      crate::doc_extract::format_extracted_documents_block(&user_uploads)
    } else {
      None
    };
    let mut prompt_parts: Vec<String> = Vec::new();
    if !base_prompt.trim().is_empty() {
      prompt_parts.push(base_prompt.trim().to_string());
    }
    if let Some(ref doc_block) = doc_block_opt {
      prompt_parts.push(doc_block.clone());
    }
    if !user_uploads.is_empty()
      && !member_key.provider_id.is_hark()
      && !member_key.provider_id.is_muse()
    {
      let notes: Vec<String> = user_uploads
        .iter()
        .filter(|u| {
          !crate::doc_extract::is_document_attachment(u)
            && !u
              .extracted_text
              .as_deref()
              .is_some_and(|s| !s.trim().is_empty())
        })
        .map(|u| format!("[用户附件: {} ({}, {} bytes)]", u.name, u.mime_type, u.size))
        .collect();
      if !notes.is_empty() {
        prompt_parts.push(notes.join("\n"));
      }
    }
    let prompt = prompt_parts.join("\n\n");
    if prompt.trim().is_empty() && user_uploads.is_empty() {
      #[cfg(not(desktop))]
      {
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(
              "消息内容为空或附件未能读取，请重新选择附件后发送".to_string(),
            )),
            true,
          )
          .await;
        return Some(None);
      }
      #[cfg(desktop)]
      return None;
    }

    let Ok(url) = Url::parse(&entry_url) else {
      return None;
    };
    let _ = &url;

    let dot_profile_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.join("profiles").join(&base_key.uuid)
    };
    let cookie_res = self.read_protocol_cookie_header_for_key(app, &base_key).await;
    let has_dot_oauth =
      member_key.provider_id.is_dot() && crate::protocol_dot::has_oauth_credentials(&dot_profile_dir);
    let cookie_header = match cookie_res {
      Ok(h) => h,
      Err(read_err) => {
        if has_dot_oauth {
          String::new()
        } else if cfg!(not(desktop))
          || member_key.provider_id.is_cue()
          || member_key.provider_id.is_xiaodou()
          || member_key.provider_id.is_dot()
          || member_key.provider_id.is_gemini()
          || member_key.provider_id.is_muse()
        {
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(format!(
                "读取账号登录态失败（{read_err}），请点击重试"
              ))),
              true,
            )
            .await;
          return Some(None);
        } else {
          return None;
        }
      }
    };

    let missing_member_auth = if member_key.provider_id.is_dot() {
      !has_dot_oauth && !crate::protocol_dot::has_dot_auth_cookie(&cookie_header)
    } else {
      cookie_header.trim().is_empty()
        || !Self::header_has_key_cookie(&member_key.provider_id, &cookie_header)
    };
    if missing_member_auth {
      if cfg!(not(desktop))
        || member_key.provider_id.is_cue()
        || member_key.provider_id.is_xiaodou()
        || member_key.provider_id.is_dot()
        || member_key.provider_id.is_gemini()
        || member_key.provider_id.is_muse()
      {
        // Missing key cookie on a not-logged-out account is an
        // incomplete sync/read, not expiry: Error, never needs_auth,
        // and the green dot stays.
        if member_auth_state != AuthState::LoggedOut {
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(Self::missing_key_cookie_message(
                &member_key.provider_id,
              ))),
              true,
            )
            .await;
          return Some(None);
        }
        let msg = if member_key.provider_id.is_cue() {
          "未读取到 Cue 登录凭据，请重新授权"
        } else if member_key.provider_id.is_dot() {
          "请先在 Dot 账号页完成系统浏览器 OpenAI 授权"
        } else if member_key.provider_id.is_gemini() {
          "缺少 Gemini 登录 Cookie（需包含 __Secure-1PSID），请在账号页导入 Cookie"
        } else if member_key.provider_id.is_xiaodou() {
          "未读取到小豆登录 Cookie，请重新登录或导入 Cookie"
        } else if member_key.provider_id.is_muse() {
          "未读取到 Muse 登录 Cookie，请重新登录或同步登录态"
        } else if member_key.provider_id.is_hark() {
          "未读取到 Hark 登录 Cookie，请重新登录或同步登录态"
        } else {
          "未读取到账号登录 Cookie，请重新登录或同步登录态"
        };
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some(msg.to_string())),
            true,
          )
          .await;
        return Some(None);
      }
      return None;
    }

    self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Sending,
        None,
        None,
        false,
      )
      .await;

    let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mgr_prog = Arc::clone(self);
    let app_prog = app.clone();
    let gid_prog = group_id.to_string();
    let mid_prog = msg_id.to_string();
    let fwd_handle = tauri::async_runtime::spawn(async move {
      // Perf: coalesce streaming partials to one state update per 120ms
      // on every platform (mobile included; same throttle direct chat
      // already had). Each member runs its own forwarder, so members throttle independently.
      // The latest text is always flushed on the timer and once more when
      // the channel closes, before the caller writes the final state, so
      // nothing is lost or reordered.
      const THROTTLE_STREAMING: bool = true;
      let mut last_emit = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .unwrap_or_else(std::time::Instant::now);
      let mut latest_text: Option<String> = None;
      loop {
        let throttle_wait = std::time::Duration::from_millis(120)
          .saturating_sub(last_emit.elapsed());
        tokio::select! {
          partial = prog_rx.recv() => {
            match partial {
              Some(partial) => {
                if !THROTTLE_STREAMING {
                  let _ = mgr_prog
                    .update_group_message_state(
                      &app_prog,
                      &gid_prog,
                      &mid_prog,
                      GroupReplyStatus::Streaming,
                      Some(partial),
                      None,
                      false,
                    )
                    .await;
                  continue;
                }
                latest_text = Some(partial);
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
              None => break,
            }
          }
          _ = tokio::time::sleep(throttle_wait), if latest_text.is_some() => {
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

    let mut cookie_header = cookie_header;
    let mut retried_with_fresh_cookie = false;
    let turn_started_ms = now_ms();
    let mut cue_followup_meta: Option<(Option<String>, Option<String>, Vec<String>)> = None;
    let mut dot_followup_meta: Option<crate::protocol_dot::DotFollowupMeta> = None;
    let mut dot_complete = true;
    // Send-side completeness proofs (Muse/Cue/Hark), mirroring
    // dot_complete: default true, set only by their own branch on
    // Ok, reset on the fresh-cookie retry below. A false flag on
    // the final Ok means partial output while the original request
    // may still be generating — the unified guard in the Ok branch
    // holds it as a sync-able Error (marker/receipt retained, no
    // followup watcher, never resent) instead of Done.
    let mut muse_complete = true;
    let mut cue_complete = true;
    let mut hark_complete = true;
    let checkpoint = |unconfirmed: bool| -> futures_util::future::BoxFuture<'_, Result<(), String>> {
      Box::pin(self.store_group_submission(
        group_id,
        msg_id,
        None,
        None,
        None,
        None,
        None,
        unconfirmed,
        unconfirmed.then_some(prompt.as_str()),
      ))
    };
    let outcome = loop {
    let initial_outcome = if member_key.provider_id.is_hark() {
      // Persist submission_unconfirmed together with the Hark
      // receipt (cid + responseMessageId + idempotency key) at the
      // pre-send checkpoint, so a reply lost to a poll timeout can
      // be synced read-only by responseMessageId; checkpoint
      // failure aborts before the POST, as before.
      let hark_checkpoint = |submission: crate::protocol_hark::HarkSubmission|
       -> futures_util::future::BoxFuture<'_, Result<(), String>> {
        Box::pin(self.store_hark_group_submission(group_id, msg_id, submission, prompt.as_str()))
      };
      match crate::protocol_hark::send_and_poll_reply_with_receipt(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        &prompt,
        &user_uploads,
        bound_thread_url.as_deref(),
        Some(prog_tx.clone()),
        Some(&hark_checkpoint),
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(group_reply) => {
          hark_complete = group_reply.complete;
          crate::protocol_client::ProtocolOutcome::Ok(group_reply.reply)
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
    } else if member_key.provider_id.is_cue() {
      let _cue_guard = self.acquire_cue_ws_turn(&base_key.uuid).await;
      // Persist submission_unconfirmed together with the Cue
      // receipt (session uid + client user_message id) at the
      // pre-send checkpoint, so a reply lost to a stream timeout
      // can be synced read-only from getSessionView.
      let cue_checkpoint = |submission: crate::protocol_cue::CueSubmission|
       -> futures_util::future::BoxFuture<'_, Result<(), String>> {
        Box::pin(self.store_group_submission(
          group_id,
          msg_id,
          None,
          None,
          submission.receipt,
          None,
          None,
          submission.unconfirmed,
          submission.unconfirmed.then_some(prompt.as_str()),
        ))
      };
      match crate::protocol_cue::send_and_stream_reply_with_meta(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        &prompt,
        bound_thread_url.as_deref(),
        None,
        Some(prog_tx.clone()),
        Some(&cue_checkpoint),
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(res) => {
          cue_complete = res.complete;
          cue_followup_meta = Some((
            res.last_event_id,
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
    } else if member_key.provider_id.is_xiaodou() {
      // Persist submission_unconfirmed together with the Xiaodou
      // receipt (local message id + conversation id, question id
      // after the ACK) at the pre-send checkpoint, so a reply lost
      // to a stream timeout can be synced read-only from recent
      // history instead of resending.
      let xiaodou_checkpoint = |submission: crate::protocol_xiaodou::XiaodouSubmission|
       -> futures_util::future::BoxFuture<'_, Result<(), String>> {
        Box::pin(self.store_group_xiaodou_submission(
          group_id,
          msg_id,
          submission.receipt,
          submission.unconfirmed,
          submission.unconfirmed.then_some(prompt.as_str()),
        ))
      };
      crate::protocol_xiaodou::send_and_stream_reply_with_receipt(
        proxy_url.as_ref(),
        &cookie_header,
        &prompt,
        false,
        Some(prog_tx.clone()),
        Some(&xiaodou_checkpoint),
      )
      .await
    } else if member_key.provider_id.is_gemini() {
      // Persist submission_unconfirmed together with the Gemini
      // receipt (cid/rid/rcid) and the submitted prompt at the
      // pre-send checkpoint, atomically, so a reply lost to a
      // timeout / 5xx / stream break can be synced read-only from
      // protocol history instead of resent. Checkpoint persist
      // failure must abort before the POST (protocol layer honours
      // the checkpoint Err, as on the Cue/Hark paths): nothing is
      // sent when the marker could not be landed.
      let gemini_checkpoint = |submission: crate::protocol_gemini::GeminiSubmission|
       -> futures_util::future::BoxFuture<'_, Result<(), String>> {
        Box::pin(self.store_group_submission(
          group_id,
          msg_id,
          None,
          None,
          None,
          None,
          submission.receipt,
          submission.unconfirmed,
          submission.unconfirmed.then_some(prompt.as_str()),
        ))
      };
      let outcome =
        crate::protocol_gemini::send_and_stream_reply_with_receipt(
          &dot_profile_dir,
          &base_key.uuid,
          proxy_url.as_ref(),
          &cookie_header,
          &prompt,
          &user_uploads,
          bound_thread_url.as_deref(),
          Some(prog_tx.clone()),
          bound_identity_email.as_deref(),
          bound_auth_user,
          Some(&gemini_checkpoint),
        )
        .await;
      // Group chat: write back captured rotations, log only on
      // failure, never switch mode.
      self.apply_gemini_pending_set_cookies(app, &base_key).await;
      outcome
    } else if member_key.provider_id.is_dot() {
      self.cancel_dot_watcher(&format!("group:{group_id}:{msg_id}:{}", base_key.uuid));
      let dot_prompt = if await_dispatch {
        crate::group_orchestrator::dot_dispatch_instruction(&prompt)
      } else {
        prompt.clone()
      };
      let checkpoint = |receipt| -> futures_util::future::BoxFuture<'_, Result<(), String>> {
        Box::pin(self.store_group_submission(
          group_id, msg_id, receipt, None, None, None, None, true, None,
        ))
      };
      let result = crate::protocol_dot::send_and_stream_reply_with_meta(
        &dot_profile_dir,
        proxy_url.as_ref(),
        &cookie_header,
        &dot_prompt,
        bound_thread_url.as_deref(),
        Some(prog_tx.clone()),
        Some(&checkpoint),
        await_dispatch,
      ).await;
      match result {
        crate::protocol_client::ProtocolOutcome::Ok(res) => {
          dot_complete = res.complete;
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
      let muse_group_title = format!("智能组织引擎群聊 · {group_name} · {group_id}");
      // Persist submission_unconfirmed together with the Muse
      // receipt (session id + node id + submit time) at the pre-send
      // checkpoint, so an empty reply after a long-connection
      // timeout can be synced read-only from /chat/history.
      let muse_checkpoint = |submission: crate::protocol_muse::MuseSubmission|
       -> futures_util::future::BoxFuture<'_, Result<(), String>> {
        Box::pin(self.store_group_submission(
          group_id,
          msg_id,
          None,
          submission.receipt,
          None,
          None,
          None,
          submission.unconfirmed,
          submission.unconfirmed.then_some(prompt.as_str()),
        ))
      };
      match self
        .send_muse_group_protocol_with_receipt_tracking(
          &base_key,
          &muse_group_title,
          bound_thread_url.as_deref(),
          proxy_url.as_ref(),
          &cookie_header,
          &prompt,
          &user_uploads,
          Some(prog_tx.clone()),
          Some(&muse_checkpoint),
        )
        .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(group_reply) => {
          muse_complete = group_reply.complete;
          crate::protocol_client::ProtocolOutcome::Ok(group_reply.reply)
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
      &member_key.provider_id,
      proxy_url.as_ref(),
      &cookie_header,
      bound_thread_url.as_deref(),
      &self.auto_approve,
      true,
      initial_outcome,
      Some(prog_tx.clone()),
    )
    .await;
    // Freshness retry, exactly once: a NeedsAuth from a stale
    // protocol cookie snapshot (sync wrote a newer login after the
    // snapshot) must not surface as relogin. Drop caches, re-read;
    // only resend when the fresh header actually differs and still
    // carries the key cookie, so a conclusive expiry on the current
    // cookie is never resent and retry is bounded at one.
    //
    // 判定依据 is the persisted `submission_unconfirmed` marker: it
    // is set at the pre-send checkpoint and cleared only on a
    // definitive submission rejection (or completion), so a
    // NeedsAuth that arrives while it is still set (poll/stream
    // auth failure after the original request was submitted) must
    // never resend the whole turn — the marker and any receipt
    // stay put and the reply is pulled back via sync instead. A
    // pre-submission NeedsAuth leaves the marker clear and keeps
    // the stale-cookie recovery resend below.
    let outcome_is_needs_auth = matches!(
      outcome,
      crate::protocol_client::ProtocolOutcome::NeedsAuth(_)
    );
    let submission_unconfirmed = if outcome_is_needs_auth && !retried_with_fresh_cookie {
      self.group_submission_unconfirmed(group_id, msg_id).await
    } else {
      false
    };
    if !Self::fresh_cookie_resend_allowed(
      retried_with_fresh_cookie,
      outcome_is_needs_auth,
      submission_unconfirmed,
    ) {
      if submission_unconfirmed {
        eprintln!(
          "[protocol] {:?} {} -> NeedsAuth after submission; fresh-cookie resend blocked, keeping unconfirmed marker for sync",
          member_key.provider_id, member_key.uuid
        );
      }
      break outcome;
    }
    // Dot: once a receipt was checkpointed (or the submission is
    // marked unconfirmed) the request may already be submitted, so a
    // fresh-cookie whole-turn resend could duplicate it. Break and
    // let the unconfirmed handling below / read-only sync take over.
    if member_key.provider_id.is_dot() {
      let dot_submission_pending = {
        let locked = self.inner.lock().await;
        locked.store.group_chats.iter().find(|group| group.id == group_id)
          .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
          .and_then(|message| message.task.as_ref())
          .is_some_and(|task| task.dot_receipt.is_some() || task.submission_unconfirmed)
      };
      if dot_submission_pending {
        break outcome;
      }
    }
    retried_with_fresh_cookie = true;
    self.invalidate_protocol_caches_for_key(&base_key);
    match self.read_protocol_cookie_header_for_key(app, &base_key).await {
      Ok(fresh)
        if fresh != cookie_header
          && Self::header_has_key_cookie(&member_key.provider_id, &fresh) =>
      {
        cookie_header = fresh;
        cue_followup_meta = None;
        dot_followup_meta = None;
        dot_complete = true;
        muse_complete = true;
        cue_complete = true;
        hark_complete = true;
        continue;
      }
      _ => break outcome,
    }
    };
    drop(prog_tx);
    let _ = fwd_handle.await;

    match outcome {
      crate::protocol_client::ProtocolOutcome::Ok(reply) => {
        eprintln!(
          "[protocol] {:?} {} -> Ok (text_len={}, media={})",
          member_key.provider_id,
          member_key.uuid,
          reply.text.chars().count(),
          reply.media.len()
        );
        let reply_thread_url = reply.thread_url.clone();
        if let Some(new_thread_url) = reply.thread_url {
          self
            .save_group_thread_url_binding(app, group_id, member_key, new_thread_url)
            .await;
        }
        let dot_empty_text =
          member_key.provider_id.is_dot() && reply.text.trim().is_empty();
        let dispatch_complete = !await_dispatch
          || crate::group_orchestrator::has_complete_dispatch(&reply.text);
        self
          .record_group_context_delivery(group_id, member_key, msg_id, 0, fingerprint, context_ids)
          .await;
        if let Some((_, remote_aid, asst_rids)) = &cue_followup_meta {
          // Normal group path, mirroring direct chat and the Cue
          // sync-recovery path: register every segment id in the
          // known set AND persist the full set on the bubble before
          // the Done update below persists/pushes it, so a later
          // history/listener import for this account skips all
          // segments — after a restart or on another device too,
          // not just the one bound as `remote_id`.
          self.register_cue_known_remote_ids(&base_key.uuid, asst_rids);
          let mut locked = self.inner.lock().await;
          if let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
            if let Some(m) = g.messages.iter_mut().find(|m| m.id == msg_id) {
              m.absorb_remote_ids(asst_rids.iter().map(String::as_str));
              if let Some(remote_aid) = remote_aid {
                m.absorb_remote_ids([remote_aid.as_str()]);
                m.remote_id = Some(remote_aid.clone());
              }
            }
          }
        }
        if let Some(ref dmeta) = dot_followup_meta {
          if dmeta.initial_remote_ids.len() == 1 {
            let mut locked = self.inner.lock().await;
            if let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
              if let Some(m) = g.messages.iter_mut().find(|m| m.id == msg_id) {
                m.remote_id = Some(dmeta.initial_remote_ids[0].clone());
              }
            }
          }
        }
        let (clean_text, cached_media) = self
          .process_reply_text_and_media(
            reply.text,
            reply.media,
            &member_key.provider_id,
            proxy_url.as_ref(),
            &cookie_header,
          )
          .await;
        if !cached_media.is_empty() {
          self
            .update_group_message_media(app, group_id, msg_id, cached_media.clone())
            .await;
        }
        if let Some(guard_error) = Self::group_partial_guard_error(
          !muse_complete,
          !dot_complete,
          !cue_complete,
          !hark_complete,
          dot_empty_text,
          await_dispatch,
          dispatch_complete,
        ) {
          eprintln!(
            "[protocol] {:?} {} -> partial guard (muse_complete={} dot_complete={} cue_complete={} hark_complete={} dot_empty={} await_dispatch={} dispatch_complete={}); holding as sync-able Error, marker/receipt retained",
            member_key.provider_id,
            member_key.uuid,
            muse_complete,
            dot_complete,
            cue_complete,
            hark_complete,
            dot_empty_text,
            await_dispatch,
            dispatch_complete
          );
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              Some(Self::group_partial_guard_content(clean_text)),
              Some(Some(guard_error.to_string())),
              true,
            )
            .await;
          return Some(None);
        }
        let cue_followup_pending = member_key.provider_id.is_cue()
          && cue_followup_meta
            .as_ref()
            .is_some_and(|(_, remote_id, _)| remote_id.is_some());
        if clean_text.trim().is_empty() && cached_media.is_empty() && !cue_followup_pending {
          let empty_reply_error = if self.group_submission_unconfirmed(group_id, msg_id).await {
            // Gemini (and receipt-less members) have no auto/manual
            // pull-back: do not promise sync or automatic sync.
            let guidance = unconfirmed_pull_guidance(
              &member_key.provider_id,
              self
                .group_unconfirmed_auto_pull_eligible(group_id, msg_id, &member_key.provider_id)
                .await,
            );
            format!("成员返回了空回复，原请求可能已提交，{guidance}")
          } else {
            "成员返回了空回复，请点击重试".to_string()
          };
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              Some(clean_text),
              Some(Some(empty_reply_error)),
              true,
            )
            .await;
          return Some(None);
        }
        let updated_done = self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Done,
            Some(clean_text.clone()),
            Some(None),
            true,
          )
          .await;
        if !updated_done {
          return Some(None);
        }
        if member_key.provider_id.is_cue() {
          let (last_eid, _asst_rid, asst_rids) =
            cue_followup_meta.unwrap_or((None, None, Vec::new()));
          self.spawn_group_cue_followup_watcher(
            app,
            group_id.to_string(),
            member_key.clone(),
            base_key.uuid.clone(),
            msg_id.to_string(),
            reply_thread_url.or(bound_thread_url),
            last_eid,
            asst_rids,
            turn_started_ms,
            proxy_url.clone(),
            cookie_header.clone(),
            timezone.clone(),
            hop_depth,
          );
          let mgr_q = Arc::clone(self);
          let app_q = app.clone();
          let uuid_q = base_key.uuid.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_q
              .refresh_cue_account_status_with_notice(&app_q, &uuid_q, false)
              .await;
          });
        } else if member_key.provider_id.is_dot() && !await_dispatch {
          if let Some(dmeta) = dot_followup_meta {
            if crate::desktop_tools::parse_desktop_action_blocks(&clean_text).is_empty() {
              self.spawn_group_dot_followup_watcher(
                app,
                group_id.to_string(),
                member_key.clone(),
                base_key.uuid.clone(),
                msg_id.to_string(),
                user_msg_id.to_string(),
                raw_user_content.to_string(),
                dot_profile_dir.clone(),
                proxy_url.clone(),
                cookie_header.clone(),
                hop_depth,
                dmeta,
              );
            }
          }
        } else if member_key.provider_id.is_xiaodou() {
          let mgr_q = Arc::clone(self);
          let app_q = app.clone();
          let key_q = member_key.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_q.refresh_lightweight_account_status(&app_q, key_q, false).await;
          });
        }
        Some(Some(clean_text))
      }
      crate::protocol_client::ProtocolOutcome::NeedsAuth(reason) => {
        let mut submission_unconfirmed = self.group_submission_unconfirmed(group_id, msg_id).await;
        if member_key.provider_id.is_dot() {
          // Dot NeedsAuth cleanup. The old `!submission_unconfirmed`
          // guard deadlocked one path: the receipt checkpoint is
          // persisted BEFORE the submission POST, so a 401 rejecting
          // that POST arrives with the marker set, yet the message
          // was provably never submitted. Keeping marker+receipt
          // then strands the reply forever — read-only sync polls
          // for a message that does not exist and the abandon
          // escape hatch refuses usable receipts.
          // `dot_needs_auth_clearable` therefore also clears when
          // the reason proves a pre-processing rejection (anchored
          // HTTP 401 etc.), provided nothing proves submission:
          // no room sent_msg_id and no ASB turn_id. With either id,
          // or an ambiguous auth failure while unconfirmed, the
          // marker and receipt survive for pull-only sync.
          // Clearing never resends (the fresh-cookie resend above
          // already broke out while the marker was set); after
          // re-login the user retries manually.
          let dot_receipt_has_submitted_id = {
            let locked = self.inner.lock().await;
            locked.store.group_chats.iter().find(|group| group.id == group_id)
              .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
              .and_then(|message| message.task.as_ref())
              .is_some_and(|task| {
                task.dot_receipt.as_ref().is_some_and(|receipt| {
                  receipt.sent_msg_id.is_some()
                    || receipt.asb.as_ref().is_some_and(|asb| asb.turn_id.is_some())
                })
              })
          };
          if crate::protocol_dot::dot_needs_auth_clearable(
            &reason,
            submission_unconfirmed,
            dot_receipt_has_submitted_id,
          ) {
            let _ = self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None).await;
            submission_unconfirmed = false;
          }
        }
        if member_key.provider_id.is_cue() {
          // Cue NeedsAuth only occurs before the pre-send
          // checkpoint (cookie/session/WS setup), i.e. definitely
          // unsubmitted -- unless a receipt proves otherwise. Clear
          // a stale unconfirmed marker so retry is not deadlocked.
          let cue_submitted = {
            let locked = self.inner.lock().await;
            locked.store.group_chats.iter().find(|group| group.id == group_id)
              .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
              .and_then(|message| message.task.as_ref())
              .is_some_and(|task| task.cue_receipt.is_some())
          };
          if !cue_submitted {
            let _ = self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None).await;
            submission_unconfirmed = false;
          }
        }
        // Gemini: deliberately no clearing here. A NeedsAuth after
        // the pre-send checkpoint keeps submission_unconfirmed +
        // gemini_receipt for pull-only sync (the fresh-cookie gate
        // above already blocked a whole-turn resend while the marker
        // is set, provider-neutrally), and a pre-submission NeedsAuth
        // never set the marker, so the normal retry path stays open.
        // Clearing either way could only destroy the sync handle or
        // invite a duplicate ask.
        // Reverify before needs_auth for EVERY provider: drop
        // caches, re-read the cookie fresh, and run that provider's
        // real session check. No provider is conclusive on the send
        // outcome alone; a provider without a recheck, a missing key
        // cookie, or a 403/blocked recheck is inconclusive (Blocked)
        // and never lands as needs_auth.
        self.invalidate_protocol_caches_for_key(&base_key);
        let recheck = match self.read_protocol_cookie_header_for_key(app, &base_key).await {
          Ok(fresh)
            if Self::header_has_key_cookie(&member_key.provider_id, &fresh)
              || (member_key.provider_id.is_dot()
                && crate::protocol_dot::has_oauth_credentials(&dot_profile_dir)) =>
          {
            macro_rules! classify {
              ($outcome:expr) => {
                match $outcome {
                  crate::protocol_client::ProtocolOutcome::Ok(_) => AuthRecheck::VerifiedOk,
                  crate::protocol_client::ProtocolOutcome::NeedsAuth(_) => {
                    AuthRecheck::ConclusiveExpired
                  }
                  _ => AuthRecheck::Blocked,
                }
              };
            }
            if member_key.provider_id.is_muse() {
              classify!(crate::protocol_muse::auth_check(proxy_url.as_ref(), &fresh).await)
            } else if member_key.provider_id.is_hark() {
              classify!(crate::protocol_hark::check_session(proxy_url.as_ref(), &fresh).await)
            } else if member_key.provider_id.is_cue() {
              classify!(crate::protocol_cue::check_session(proxy_url.as_ref(), &fresh).await)
            } else if member_key.provider_id.is_dot() {
              classify!(
                crate::protocol_dot::check_session(&dot_profile_dir, proxy_url.as_ref(), &fresh)
                  .await
              )
            } else if member_key.provider_id.is_xiaodou() {
              classify!(
                crate::protocol_xiaodou::fetch_account_status(proxy_url.as_ref(), &fresh).await
              )
            } else if member_key.provider_id.is_gemini() {
              let outcome = crate::protocol_gemini::resolve_session_info_with_identity(
                &dot_profile_dir,
                &base_key.uuid,
                proxy_url.as_ref(),
                &fresh,
                true,
                bound_identity_email.as_deref(),
                bound_auth_user,
              )
              .await;
              self.apply_gemini_pending_set_cookies(app, &base_key).await;
              if let crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) = &outcome {
                if crate::protocol_gemini::is_gemini_identity_mismatch_msg(msg) {
                  self.flag_gemini_identity_mismatch(&base_key).await;
                }
              }
              classify!(outcome)
            } else {
              AuthRecheck::Blocked
            }
          }
          _ => AuthRecheck::Blocked,
        };
        if !Self::needs_auth_is_conclusive(
          &member_auth_state,
          member_last_verified_ms,
          member_auth_updated_ms,
          now_ms(),
          recheck,
        ) {
          // Retry is hidden while unconfirmed; point at sync only
          // when this member can actually pull the reply back
          // (Gemini / receipt-less members cannot: no auto-sync
          // promise, check the original conversation instead).
          let guidance = unconfirmed_pull_guidance(
            &member_key.provider_id,
            submission_unconfirmed
              && self
                .group_unconfirmed_auto_pull_eligible(group_id, msg_id, &member_key.provider_id)
                .await,
          );
          let msg = if submission_unconfirmed {
            if recheck == AuthRecheck::VerifiedOk {
              format!("协议通道校验未通过，但账号登录态复核正常（未判定过期）；原请求可能已提交，{guidance}")
            } else {
              format!("{reason}（复核未确认登录过期，未判定登出）；原请求可能已提交，{guidance}")
            }
          } else if recheck == AuthRecheck::VerifiedOk {
            "协议通道校验未通过，但账号登录态复核正常（未判定过期），请点击重试".to_string()
          } else {
            format!("{reason}（复核未确认登录过期，未判定登出），请稍后重试或切网页确认")
          };
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(msg)),
              true,
            )
            .await;
          return Some(None);
        }
        eprintln!(
          "[protocol] {:?} {} -> NeedsAuth: {}",
          member_key.provider_id, member_key.uuid, reason
        );
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some(reason)),
            true,
          )
          .await;
        Some(None)
      }
      crate::protocol_client::ProtocolOutcome::NeedsApproval {
        partial_text,
        thread_url,
        approval,
      } => {
        if let Some(new_thread_url) = thread_url {
          self
            .save_group_thread_url_binding(app, group_id, member_key, new_thread_url)
            .await;
        }
        let partial_opt = if partial_text.trim().is_empty() {
          None
        } else {
          Some(partial_text)
        };
        self
          .update_group_message_approval_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::WaitingApproval,
            partial_opt,
            Some(None),
            Some(Some(approval)),
            true,
          )
          .await;
        Some(None)
      }
      crate::protocol_client::ProtocolOutcome::FallbackWebView(reason) => {
        eprintln!(
          "[protocol] {:?} {} -> FallbackWebView: {}",
          member_key.provider_id, member_key.uuid, reason
        );
        if member_key.provider_id.is_gemini()
          && crate::protocol_gemini::is_gemini_identity_mismatch_msg(&reason)
        {
          self.flag_gemini_identity_mismatch(&base_key).await;
        }
        let (mut submission_unconfirmed, dot_receipt_has_id, cue_receipt_present) = {
          let locked = self.inner.lock().await;
          locked.store.group_chats.iter().find(|group| group.id == group_id)
            .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
            .and_then(|message| message.task.as_ref())
            .map(|task| (
              task.submission_unconfirmed,
              task.dot_receipt.as_ref().is_some_and(|receipt| {
                receipt.sent_msg_id.is_some()
                  || receipt.asb.as_ref().is_some_and(|asb| asb.turn_id.is_some())
              }),
              task.cue_receipt.is_some(),
            ))
            .unwrap_or((false, false, false))
        };
        // Definite = protocol layer proves nothing was submitted
        // (5xx / risk-control no longer qualify). A receipt carrying
        // a room sent_msg_id or an ASB turn_id is never cleared here.
        // Cue checkpoint (receipt + unconfirmed) is persisted
        // atomically before the frame is written, so an unconfirmed
        // Cue task WITHOUT a receipt failed before submission
        // (session/WS setup or checkpoint persist): definitely
        // unsubmitted, clear the stale marker instead of deadlock.
        if member_key.provider_id.is_cue() && submission_unconfirmed && !cue_receipt_present {
          let _ = self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None).await;
          submission_unconfirmed = false;
        }
        let definite_dot_unsubmitted = member_key.provider_id.is_dot()
          && !dot_receipt_has_id
          && crate::protocol_dot::dot_definite_unsubmitted(&reason);
        if definite_dot_unsubmitted {
          let _ = self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None).await;
          submission_unconfirmed = false;
        }
        // Gemini definite rejection (protocol layer proves nothing
        // was submitted): clear marker + receipt + submitted prompt
        // so the turn is plainly retryable. No receipt guard here,
        // unlike Dot's sent_msg_id/ASB guard: a Gemini cid/rid/rcid
        // may be the bound conversation's pre-existing ids, which do
        // not prove this turn was submitted. Unlike Cue, an
        // unconfirmed Gemini task without a usable receipt is NOT
        // auto-cleared either: the pre-send shell legitimately has
        // no cid yet for a new conversation, so absence proves
        // nothing -- only the definite whitelist clears.
        // `gemini_definite_unsubmitted` is the protocol layer's
        // narrow whitelist; timeout / 5xx / stream break / empty
        // reply stay ambiguous there. (The protocol gate may already
        // have fired an unconfirmed:false checkpoint on a definite
        // rejection; this clear is then an idempotent no-op.)
        let definite_gemini_unsubmitted = member_key.provider_id.is_gemini()
          && crate::protocol_gemini::gemini_definite_unsubmitted(&reason);
        if definite_gemini_unsubmitted {
          let _ = self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None).await;
          submission_unconfirmed = false;
        }
        let reason = if member_key.provider_id.is_cue()
          && submission_unconfirmed
          && reason == "Cue 未返回有效回复"
        {
          "Cue 未返回有效回复，请点击「同步回复」或稍后重试".to_string()
        } else if member_key.provider_id.is_gemini()
          && submission_unconfirmed
          && !reason.contains("同步回复")
        {
          // Ambiguous Gemini failure (timeout / 5xx / stream break /
          // empty reply): marker + receipt stay, status lands Error
          // below. Gemini has no history pull-back (autoSync off,
          // manual sync deterministically fails), so the wording
          // must not promise sync/auto-sync: check the original
          // conversation by hand, never resend the question.
          format!(
            "{reason}；原请求可能已提交，{}",
            unconfirmed_pull_guidance(&member_key.provider_id, false)
          )
        } else {
          reason
        };
        if submission_unconfirmed
          || cfg!(not(desktop))
          || member_key.provider_id.is_cue()
          || member_key.provider_id.is_xiaodou()
          || member_key.provider_id.is_dot()
          || member_key.provider_id.is_gemini()
          || (member_key.provider_id.is_muse() && !reason.contains("CVM"))
        {
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(reason)),
              true,
            )
            .await;
          return Some(None);
        }
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Queued,
            None,
            Some(None),
            false,
          )
          .await;
        None
      }
    }
  }

  #[cfg(desktop)]
  pub async fn run_protocol_smoke_test(&self, app: &AppHandle) {
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let only_cue = std::env::var("MAAM_PROTOCOL_SMOKE_TEST").as_deref() == Ok("cue");
    let targets = {
      let locked = self.inner.lock().await;
      let mut picked = Vec::new();
      let range = if only_cue { 1..2 } else { 0..5 };
      for idx_p in range {
        if let Some(acc) = locked.store.accounts.iter().find(|a| {
          a.auth_state == AuthState::Authenticated
            && match idx_p {
              0 => a.provider_id.is_hark(),
              1 => a.provider_id.is_cue(),
              2 => a.provider_id.is_xiaodou(),
              3 => a.provider_id.is_dot(),
              _ => a.provider_id.is_muse(),
            }
        }) {
          if let Some(spec) = resolve_provider(&acc.provider_id) {
            let proxy = Self::resolve_account_effective_proxy(&locked.store, acc).ok().flatten();
            picked.push((
              acc.provider_id.clone(),
              acc.uuid.clone(),
              acc.alias.clone(),
              acc.timezone.clone(),
              proxy,
              spec.info.entry_url,
            ));
          }
        }
      }
      picked
    };

    eprintln!("[smoke] found {} authenticated targets", targets.len());
    for (pid, uuid, alias, tz, proxy, entry_url) in targets {
      let Ok(url) = Url::parse(&entry_url) else { continue };
      #[cfg(not(target_os = "macos"))]
      let _ = &url;
      let cookie_header = {
        #[cfg(target_os = "macos")]
        {
          let Ok(u) = Uuid::parse_str(&uuid) else { continue };
          platform::read_macos_cookies_for_url(app, u, url)
            .await
            .map(|(h, _)| h)
            .unwrap_or_default()
        }
        #[cfg(not(target_os = "macos"))]
        {
          String::new()
        }
      };
      eprintln!(
        "[smoke] testing {:?} '{}' cookie_len={} proxy={:?}",
        pid,
        alias,
        cookie_header.len(),
        proxy.as_ref().map(|u| u.as_str())
      );
      if pid.is_hark() {
        let sess = crate::protocol_hark::check_session(proxy.as_ref(), &cookie_header).await;
        eprintln!("[smoke] hark check_session => {:?}", sess);
        let reply = crate::protocol_hark::send_and_poll_reply(
          proxy.as_ref(),
          &cookie_header,
          tz.as_deref(),
          "请只回复两个字母：OK",
          &[],
          None,
          None,
          None,
        )
        .await;
        eprintln!("[smoke] hark send_and_poll_reply => {:?}", reply);
      } else if pid.is_cue() {
        let cookie_all = {
          #[cfg(target_os = "macos")]
          {
            let Ok(u) = Uuid::parse_str(&uuid) else { continue };
            platform::read_macos_cookie_specs_for_hosts(
              app,
              u,
              vec!["cue.im".into(), "manus.im".into(), "api.manus.im".into()],
            )
            .await
            .map(|specs| {
              specs
                .into_iter()
                .filter(|c| !c.name.trim().is_empty())
                .map(|c| format!("{}={}", c.name.trim(), c.value))
                .collect::<Vec<_>>()
                .join("; ")
            })
            .unwrap_or_default()
          }
          #[cfg(not(target_os = "macos"))]
          {
            cookie_header.clone()
          }
        };
        let sess = crate::protocol_cue::check_session(proxy.as_ref(), &cookie_all).await;
        eprintln!("[smoke] cue check_session => {:?}", sess);
        let reply = crate::protocol_cue::send_and_stream_reply(
          proxy.as_ref(),
          &cookie_all,
          tz.as_deref(),
          "请只回复两个字母：OK",
          None,
          None,
        )
        .await;
        eprintln!("[smoke] cue send_and_stream_reply => {:?}", reply);
      } else if pid.is_xiaodou() {
        let key_xd = AccountKey {
          provider_id: pid.clone(),
          uuid: uuid.clone(),
        };
        let cookie_all = self
          .read_xiaodou_cookie_header_for_key(app, &key_xd)
          .await
          .unwrap_or(cookie_header);
        let st = crate::protocol_xiaodou::fetch_account_status(proxy.as_ref(), &cookie_all).await;
        eprintln!("[smoke] xiaodou status => {:?}", st);
        let reply = crate::protocol_xiaodou::send_and_stream_reply(
          proxy.as_ref(),
          &cookie_all,
          "请只回复两个字母：OK",
          false,
          None,
          None,
        )
        .await;
        eprintln!("[smoke] xiaodou send_and_stream_reply => {:?}", reply);
      } else if pid.is_dot() {
        let dot_pdir = {
          let locked = self.inner.lock().await;
          locked.app_data_dir.join("profiles").join(&uuid)
        };
        let sess = crate::protocol_dot::resolve_session_info(&dot_pdir, proxy.as_ref(), &cookie_header).await;
        eprintln!("[smoke] dot resolve_session_info => {:?}", sess);
        let reply = crate::protocol_dot::send_and_stream_reply_with_profile(
          &dot_pdir,
          proxy.as_ref(),
          &cookie_header,
          "请只回复两个字母：OK",
          None,
          None,
        )
        .await;
        eprintln!("[smoke] dot send_and_stream_reply => {:?}", reply);
      } else {
        let auth = crate::protocol_muse::auth_check(proxy.as_ref(), &cookie_header).await;
        eprintln!("[smoke] muse auth_check => {:?}", auth);
        let reply = crate::protocol_muse::send_and_stream_reply(
          proxy.as_ref(),
          &cookie_header,
          "请只回复两个字母：OK",
          &[],
          None,
        )
        .await;
        eprintln!("[smoke] muse send_and_stream_reply => {:?}", reply);
      }
    }
    eprintln!("[smoke] done, exiting");
    app.exit(0);
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn run_group_member_turn(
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
  ) -> Option<String> {
    // Desktop total-concurrency gate (GROUP_DESKTOP_MAX_CONCURRENT_TURNS):
    // wraps exactly one member turn
    // (protocol, WebView and external alike; follow-up turns recurse via
    // the inner fn and stay inside this permit). Callers never hold the
    // gate while waiting for another member: parallel dispatch spawns per
    // member, review runs serially, A2A hops and commander summary each
    // enter here only for their own turn after the previous permit was
    // released, so no hold-and-wait cycle exists. The per-account member
    // lock is taken inside (gate -> member lock); a lock holder either
    // already owns a permit or bypasses the gate (direct follow-ups), so
    // gate waiters can never block the lock holder. Mobile is ungated.
    #[cfg(desktop)]
    let _turn_permit = {
      let stop_ver = self.group_stop_version(group_id);
      let acquire = Arc::clone(&self.group_turn_gate).acquire_owned();
      tokio::pin!(acquire);
      loop {
        match tokio::time::timeout(std::time::Duration::from_millis(250), &mut acquire).await {
          Ok(Ok(permit)) => break permit,
          Ok(Err(_)) => return None,
          Err(_) => {
            // Still queued (message keeps its Queued status, shown as
            // 候场中). Bail out promptly when the user stops the group
            // instead of lingering in the queue.
            if self.group_stop_version(group_id) != stop_ver
              || self.group_message_stopped(group_id, msg_id).await
            {
              return None;
            }
          }
        }
      }
    };
    self
      .run_group_member_turn_inner(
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
        true,
      )
      .await
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn run_group_member_turn_inner(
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
    allow_read_followup: bool,
  ) -> Option<String> {
    // If the user stops the group while this turn is in flight, the reply
    // that eventually returns must be discarded: no note/desktop side
    // effects and no follow-up turns.
    let stop_ver_at_start = self.group_stop_version(group_id);
    let transport = {
      let mut locked = self.inner.lock().await;
      let message = locked.store.group_chats.iter_mut().find(|group| group.id == group_id)?
        .messages.iter_mut().find(|message| message.id == msg_id)?;
      if message.status == GroupReplyStatus::Error
        && message.error.as_deref() == Some("已手动停止接力")
      {
        return None;
      }
      if message.task.is_none() {
        let mut task = GroupReplyTask::new(user_msg_id, raw_user_content, GroupTaskKind::Reply);
        task.instruction = stage_instruction.map(str::to_owned);
        task.fallback_instruction = fallback_stage_instruction.map(str::to_owned);
        task.attachment = attachment.cloned();
        message.task = Some(Box::new(task));
      }
      Self::resolve_member_transport_locked(&locked, member_key).await
    };

    let transport = match transport {
      Ok(t) => t,
      Err(err) => {
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(err)),
            true,
          )
          .await;
        return None;
      }
    };

    let member_guard = if matches!(&transport, ResolvedMemberTransport::WebView { .. }) {
      let member_lock = {
        let mut locked = self.inner.lock().await;
        Arc::clone(locked.group_member_locks.entry(base_account_key(member_key)).or_default())
      };
      let guard = member_lock.lock_owned().await;
      let stopped_while_waiting = {
        let locked = self.inner.lock().await;
        let stopped = locked
          .store
          .group_chats
          .iter()
          .find(|group| group.id == group_id)
          .and_then(|group| group.messages.iter().find(|message| message.id == msg_id))
          .is_none_or(|message| {
            message.status == GroupReplyStatus::Error
              && message.error.as_deref() == Some("已手动停止接力")
          });
        stopped
      };
      if stopped_while_waiting {
        return None;
      }
      Some(guard)
    } else {
      None
    };
    let reply_opt = match transport {
      ResolvedMemberTransport::WebView { .. } => {
        let mut proto_done: Option<Option<String>> = None;
        if member_key.provider_id.is_hark()
          || member_key.provider_id.is_muse()
          || member_key.provider_id.is_cue()
          || member_key.provider_id.is_xiaodou()
          || member_key.provider_id.is_dot()
          || member_key.provider_id.is_gemini()
        {
          proto_done = self
            .try_protocol_member_turn(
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
            .await;
          if proto_done.is_none()
            && (member_key.provider_id.is_cue()
              || member_key.provider_id.is_xiaodou()
              || member_key.provider_id.is_gemini())
          {
            let msg = if member_key.provider_id.is_cue() {
              "Cue 原生协议调用未能启动，请检查账号凭据后重试"
            } else if member_key.provider_id.is_gemini() {
              "Gemini 原生协议调用未能启动，请检查 Cookie 后重试"
            } else {
              "小豆原生协议调用未能启动，请检查账号 Cookie 后重试"
            };
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                None,
                Some(Some(msg.to_string())),
                true,
              )
              .await;
            proto_done = Some(None);
          }
        }
        if let Some(res) = proto_done {
          res
        } else {
          #[cfg(desktop)]
          {
            {
              let mut locked = self.inner.lock().await;
              *locked
                .in_flight_group_members
                .entry(member_key.clone())
                .or_insert(0) += 1;
              Self::apply_desktop_layout_locked(app, &locked);
            }
            let reply = if let Ok(_permit) = Arc::clone(&self.group_worker_semaphore).acquire_owned().await {
              self
                .execute_webview_member_turn(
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
            } else {
              None
            };

            {
              let mut locked = self.inner.lock().await;
              if let Some(cnt) = locked.in_flight_group_members.get_mut(member_key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                  locked.in_flight_group_members.remove(member_key);
                }
              }
              if let Some(entry) = locked.warm_pool.get_mut(member_key) {
                entry.last_used_ms = now_ms();
              }
              Self::apply_desktop_layout_locked(app, &locked);
            }
            // Turn finished: suspend this member's page right away
            // (Windows) instead of leaving WebView2 running until the
            // idle reclaim pass. Next round resumes it via the
            // in-flight layout path.
            self
              .suspend_warm_entry_after_group_turn(app, member_key)
              .await;
            reply
          }
          #[cfg(not(desktop))]
          {
            let _ = (fallback_stage_instruction, attachment);
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                None,
                Some(Some("移动端群聊仅支持协议直连成员（Muse / Hark / Cue / 小豆 / Dot）或 OpenAI API 成员，当前账号暂不支持移动端后台网页发送".to_string())),
                true,
              )
              .await;
            None
          }
        }
      }
      ResolvedMemberTransport::OpenAiApi { agent }
      | ResolvedMemberTransport::LocalCli { agent } => {
        self
          .execute_external_member_turn(
            app,
            group_id,
            member_key,
            &agent,
            msg_id,
            user_msg_id,
            raw_user_content,
            stage_instruction,
            hop_depth,
          )
          .await
      }
    };
    drop(member_guard);

    if reply_opt.is_some()
      && (self.group_stop_version(group_id) != stop_ver_at_start
        || self.group_message_stopped(group_id, msg_id).await)
    {
      return None;
    }

    if let Some(ref reply_text) = reply_opt {
      if let Some(followup_prompt) = self
        .process_ai_note_actions_for_group(
          app,
          group_id,
          msg_id,
          reply_text,
          raw_user_content,
          allow_read_followup,
        )
        .await
      {
        if allow_read_followup {
          if let Some(followup_msg_id) = self
            .append_group_note_followup_message(app, group_id, msg_id, member_key, hop_depth)
            .await
          {
            let followup_res = Box::pin(self.run_group_member_turn_inner(
              app,
              group_id,
              member_key,
              &followup_msg_id,
              user_msg_id,
              raw_user_content,
              Some(followup_prompt.as_str()),
              None,
              None,
              hop_depth,
              false,
            ))
            .await;
            if followup_res.is_some() {
              return followup_res;
            }
          }
        }
      }
      // Re-check before desktop side effects: a stop during the note
      // follow-up above must not let the original reply act on the desktop.
      if self.group_stop_version(group_id) != stop_ver_at_start
        || self.group_message_stopped(group_id, msg_id).await
      {
        return None;
      }
      if !member_key.provider_id.is_external() {
        if let Some((followup_prompt, followup_atts, aborted)) = self
          .process_desktop_actions_for_group(app, group_id, member_key, msg_id, reply_text)
          .await
        {
          if aborted {
            let combined = format!("{reply_text}\n\n---\n{followup_prompt}");
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(combined),
                Some(None),
                true,
              )
              .await;
          } else if let Some(followup_msg_id) = self
            .append_group_desktop_followup_message(
              app,
              group_id,
              msg_id,
              member_key,
              hop_depth,
              "已执行桌面操作，等待继续…",
            )
            .await
          {
            crate::desktop_tools::push_group_followup_attachments(
              followup_msg_id.clone(),
              followup_atts,
            );
            let followup_res = Box::pin(self.run_group_member_turn_inner(
              app,
              group_id,
              member_key,
              &followup_msg_id,
              user_msg_id,
              raw_user_content,
              Some(followup_prompt.as_str()),
              None,
              None,
              hop_depth,
              allow_read_followup,
            ))
            .await;
            if followup_res.is_some() {
              return followup_res;
            }
          }
        }
      }
    }

    reply_opt
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn execute_external_member_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    agent: &ExternalAgentRecord,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    hop_depth: u8,
  ) -> Option<String> {
    if !self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Sending,
        None,
        Some(None),
        false,
      )
      .await
    {
      return None;
    }

    let Some((system_section, user_section, full_prompt, _, _)) = self
      .build_turn_prompt_for_member(
        group_id,
        member_key,
        0,
        msg_id,
        user_msg_id,
        raw_user_content,
        stage_instruction,
        hop_depth,
      )
      .await
    else {
      return None;
    };

    let should_attach_uploads = self
      .should_attach_user_uploads_for_msg(group_id, msg_id, hop_depth, false)
      .await;
    let user_uploads_with_paths = if should_attach_uploads {
      self.load_user_turn_attachments(group_id, user_msg_id).await
    } else {
      Vec::new()
    };

    if !self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Streaming,
        None,
        Some(None),
        false,
      )
      .await
    {
      return None;
    }

    // External members (OpenAI API / local CLI; the built-in brain
    // rides this same path, no brain-specific branch) are stateless:
    // the full system+user prompt is sent every round and fingerprint
    // skipping never applies to them. Persist the unconfirmed marker
    // + external receipt BEFORE the transport call, so a lost
    // response (timeout / crash / disconnect) is never blindly
    // resent -- the original request may already have executed and
    // been billed. The idempotency key is handed to the transport so
    // a provider that honours it can dedupe. submitted_prompt stays
    // None: external members have no read-only sync to recover from,
    // and the full system prompt must not be persisted. Done clears
    // marker + receipt (update_group_message_state); definite and
    // empty-reply outcomes clear them explicitly below; ambiguous
    // outcomes keep them.
    #[cfg(not(desktop))]
    if matches!(agent.kind, ExternalAgentKind::LocalCli) {
      // Definite and pre-submission: a mobile local-CLI turn cannot
      // even start, so never set the unconfirmed marker for it.
      self
        .update_group_message_state(
          app,
          group_id,
          msg_id,
          GroupReplyStatus::Error,
          None,
          Some(Some("移动端暂不支持本地 CLI 成员".to_string())),
          true,
        )
        .await;
      return None;
    }
    let request_id = Uuid::new_v4().hyphenated().to_string();
    let idempotency_key = Uuid::new_v4().hyphenated().to_string();
    let external_receipt = crate::storage::ExternalReceipt {
      kind: match agent.kind {
        ExternalAgentKind::OpenaiApi => "openai_api".to_string(),
        ExternalAgentKind::LocalCli => "local_cli".to_string(),
      },
      request_id: Some(request_id),
      idempotency_key: Some(idempotency_key.clone()),
      submitted_at_ms: now_ms(),
      extra: Default::default(),
    };
    if let Err(error) = self
      .store_group_submission(
        group_id,
        msg_id,
        None,
        None,
        None,
        Some(external_receipt),
        None,
        true,
        None,
      )
      .await
    {
      // Checkpoint persist failed: nothing was sent. Abort
      // deterministically instead of sending without a durable
      // marker. A pre-existing marker, if one survived the rollback,
      // still blocks any resend invitation.
      let still_unconfirmed = self.group_submission_unconfirmed(group_id, msg_id).await;
      let msg = if still_unconfirmed {
        format!(
          "提交前待确认标记落盘失败，已中止发送（本次未发出请求）：{error}；原待确认标记仍保留，请不要重发，核对后放弃等待"
        )
      } else {
        format!("提交前待确认标记落盘失败，已中止发送（未发出请求）：{error}，请点击重试")
      };
      self
        .update_group_message_state(
          app,
          group_id,
          msg_id,
          GroupReplyStatus::Error,
          None,
          Some(Some(msg)),
          true,
        )
        .await;
      return None;
    }

    let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mgr_prog = Arc::clone(self);
    let app_prog = app.clone();
    let gid_prog = group_id.to_string();
    let mid_prog = msg_id.to_string();
    let fwd_handle = tauri::async_runtime::spawn(async move {
      // Perf: coalesce streaming partials to one state update per 120ms
      // on every platform (mobile included; same throttle direct chat
      // already had). Each member runs its own forwarder, so members throttle independently.
      // The latest text is always flushed on the timer and once more when
      // the channel closes, before the caller writes the final state, so
      // nothing is lost or reordered.
      const THROTTLE_STREAMING: bool = true;
      let mut last_emit = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .unwrap_or_else(std::time::Instant::now);
      let mut latest_text: Option<String> = None;
      loop {
        let throttle_wait = std::time::Duration::from_millis(120)
          .saturating_sub(last_emit.elapsed());
        tokio::select! {
          partial = prog_rx.recv() => {
            match partial {
              Some(partial) => {
                if !THROTTLE_STREAMING {
                  let _ = mgr_prog
                    .update_group_message_state(
                      &app_prog,
                      &gid_prog,
                      &mid_prog,
                      GroupReplyStatus::Streaming,
                      Some(partial),
                      None,
                      false,
                    )
                    .await;
                  continue;
                }
                latest_text = Some(partial);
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
              None => break,
            }
          }
          _ = tokio::time::sleep(throttle_wait), if latest_text.is_some() => {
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

    #[cfg_attr(not(desktop), allow(unused_variables))]
    let (cu_settings, mcp_servers) = {
      let guard = self.inner.lock().await;
      (
        guard.store.settings.computer_use.clone(),
        guard.store.settings.mcp_servers.clone(),
      )
    };
    let result = match agent.kind {
      ExternalAgentKind::OpenaiApi => {
        let uploads_only: Vec<crate::protocol_client::DirectUploadAttachment> = user_uploads_with_paths
          .iter()
          .map(|(att, _)| att.clone())
          .collect();
        #[cfg(desktop)]
        {
          // Slim build: desktop-control and MCP tool loops removed.
          let include_desktop_tools = false;
          let has_enabled_mcp = false;
          let _ = (agent.enable_computer_use, cu_settings.enabled, &mcp_servers);
          if include_desktop_tools || has_enabled_mcp {
            let app_prog_ev = app.clone();
            let agent_name_ev = agent.name.clone();
            let prog_tx_loop = prog_tx.clone();
            let mgr_ap = Arc::clone(self);
            let app_ap = app.clone();
            let gid_ap = group_id.to_string();
            let mid_ap = msg_id.to_string();
            let loop_res = group_transport::execute_openai_computer_use_loop(
              agent,
              &system_section,
              &user_section,
              &uploads_only,
              &cu_settings,
              &mcp_servers,
              include_desktop_tools,
              move |step, max_steps, action, partial| {
                let _ = app_prog_ev.emit(
                  "desktop-control-progress",
                  crate::desktop_tools::DesktopControlProgress {
                    active: true,
                    step,
                    max_steps,
                    action,
                    target_name: agent_name_ev.clone(),
                  },
                );
                if !partial.trim().is_empty() {
                  let _ = prog_tx_loop.send(partial);
                }
              },
              move |req| {
                let mgr_in = Arc::clone(&mgr_ap);
                let app_in = app_ap.clone();
                let gid_in = gid_ap.clone();
                let mid_in = mid_ap.clone();
                Box::pin(async move {
                  let rx =
                    crate::desktop_tools::register_approval_waiter(req.approval_id.clone());
                  let _ = mgr_in
                    .update_group_message_approval_state(
                      &app_in,
                      &gid_in,
                      &mid_in,
                      GroupReplyStatus::WaitingApproval,
                      None,
                      Some(None),
                      Some(Some(req)),
                      true,
                    )
                    .await;
                  Ok(rx.await.unwrap_or_else(|_| "deny".to_string()))
                })
              },
            )
            .await;
            let _ = app.emit(
              "desktop-control-progress",
              crate::desktop_tools::DesktopControlProgress {
                active: false,
                step: 0,
                max_steps: 0,
                action: String::new(),
                target_name: String::new(),
              },
            );
            // Slim build: this tool loop is disabled by the constant
            // flags above. If it ever runs, a failure may already
            // have executed tools / billed, so fail safe as ambiguous
            // (marker retained, never blindly resent).
            loop_res.map_err(group_transport::ExternalTurnError::Ambiguous)
          } else {
            group_transport::execute_openai_api_turn_with_submission(
              agent,
              &system_section,
              &user_section,
              &uploads_only,
              Some(idempotency_key.as_str()),
              |partial| {
                let _ = prog_tx.send(partial);
              },
            )
            .await
          }
        }
        #[cfg(not(desktop))]
        {
          let _ = (&cu_settings, &mcp_servers);
          group_transport::execute_openai_api_turn_with_submission(
            agent,
            &system_section,
            &user_section,
            &uploads_only,
            Some(idempotency_key.as_str()),
            |partial| {
              let _ = prog_tx.send(partial);
            },
          )
          .await
        }
      }
      ExternalAgentKind::LocalCli => {
        #[cfg(desktop)]
        {
          let cli_prompt = if user_uploads_with_paths.is_empty() {
            full_prompt
          } else {
            let file_notes = user_uploads_with_paths
              .iter()
              .map(|(att, path)| {
                format!(
                  "[用户附加本地文件: {} ({}, {})]",
                  path.display(),
                  att.name,
                  att.mime_type
                )
              })
              .collect::<Vec<_>>()
              .join("\n");
            format!("{full_prompt}\n\n{file_notes}")
          };
          group_transport::execute_local_cli_turn_with_submission(
            agent,
            &cli_prompt,
            Some(idempotency_key.as_str()),
            |partial| {
              let _ = prog_tx.send(partial);
            },
          )
          .await
        }
        #[cfg(not(desktop))]
        {
          let _ = (&full_prompt, &user_uploads_with_paths);
          // Unreachable: mobile local CLI returns definite before
          // the checkpoint above; kept as a typed guard.
          Err(group_transport::ExternalTurnError::Definite(
            "移动端暂不支持本地 CLI 成员".to_string(),
          ))
        }
      }
    };

    drop(prog_tx);
    let _ = fwd_handle.await;

    match result {
      Ok(final_text) => {
        let dummy_pid = ProviderId::parse("api").unwrap_or_else(ProviderId::muse);
        let (clean_text, ext_media) = self
          .process_reply_text_and_media(final_text, Vec::new(), &dummy_pid, None, "")
          .await;
        if !ext_media.is_empty() {
          self
            .update_group_message_media(app, group_id, msg_id, ext_media.clone())
            .await;
        }
        if clean_text.trim().is_empty() && ext_media.is_empty() {
          // A received (empty) reply is a definite completion:
          // clear marker + receipt before surfacing Error so retry
          // and failover are not blocked by a stale unconfirmed
          // marker. If clearing fails the marker stays (fail-safe)
          // and the copy must not invite a resend.
          let empty_reply_msg = match self
            .store_group_submission(group_id, msg_id, None, None, None, None, None, false, None)
            .await
          {
            Ok(()) => "成员返回了空回复，请点击重试".to_string(),
            Err(error) => format!(
              "成员返回了空回复，但待确认标记清除失败（{error}）；原请求可能已执行/计费，请不要重发，核对后放弃等待"
            ),
          };
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              Some(clean_text),
              Some(Some(empty_reply_msg)),
              true,
            )
            .await;
          return None;
        }
        let updated_done = self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Done,
            Some(clean_text.clone()),
            Some(None),
            true,
          )
          .await;
        if updated_done {
          Some(clean_text)
        } else {
          None
        }
      }
      Err(group_transport::ExternalTurnError::Definite(err_msg)) => {
        // Definite = transport proves the request was not executed
        // or was conclusively rejected. Clear marker + receipt
        // BEFORE writing Error and returning, so the caller's
        // failover gate (which refuses unconfirmed tasks) and the
        // retry UI already see the cleared state. A clear failure
        // keeps the marker (fail-safe): no failover, and the copy
        // must not invite a resend.
        let err_msg = match self
          .store_group_submission(group_id, msg_id, None, None, None, None, None, false, None)
          .await
        {
          Ok(()) => err_msg,
          Err(error) => format!(
            "{err_msg}（待确认标记清除失败：{error}；标记仍保留，请不要重发，核对后放弃等待）"
          ),
        };
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(err_msg)),
            true,
          )
          .await;
        None
      }
      Err(group_transport::ExternalTurnError::Ambiguous(err_msg)) => {
        // Ambiguous = the response was lost after the request may
        // already have executed / been billed. Keep marker +
        // receipt (retry and failover stay blocked) and point at
        // manual verification, then abandon-wait -- never a resend.
        let err_msg = format!(
          "{err_msg}（原请求可能已执行/计费，请不要重发；请先核对服务商账单或本地 CLI 执行记录，确认后再放弃等待）"
        );
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(err_msg)),
            true,
          )
          .await;
        None
      }
    }
  }

  #[cfg(desktop)]
  pub(super) async fn wake_and_settle_group_webview(wv: &tauri::Webview) {
    let wake_js = r#"(() => {
      try {
        window.dispatchEvent(new Event('focus'));
        document.dispatchEvent(new Event('visibilitychange'));
        window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
        const txt = (document.body && document.body.innerText) || '';
        const connecting = /(?:正在连接|连接中|正在预热|预热中|正在启动|初始化中|Connecting|Reconnecting|Warming up|Starting|离线|重连中)/i.test(txt.slice(0, 900));
        return JSON.stringify({ connecting });
      } catch (_) {
        return JSON.stringify({ connecting: false });
      }
    })()"#;
    let first = Self::eval_json_callback(wv, wake_js).await;
    tokio::time::sleep(std::time::Duration::from_millis(380)).await;
    if first
      .and_then(|v| v.get("connecting").and_then(|b| b.as_bool()))
      .unwrap_or(false)
    {
      for _ in 0..18 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let still = Self::eval_json_callback(wv, wake_js)
          .await
          .and_then(|v| v.get("connecting").and_then(|b| b.as_bool()))
          .unwrap_or(false);
        if !still {
          break;
        }
      }
    }
  }

  #[cfg(desktop)]
  pub(super) async fn discard_hung_group_webview(&self, app: &AppHandle, group_id: &str, key: &AccountKey) {
    let mut locked = self.inner.lock().await;
    locked
      .group_context_synced
      .remove(&(group_id.to_string(), key.clone()));
    if locked.active_slot.as_ref().map(|s| &s.account_key) != Some(key) {
      if let Some(entry) = locked.warm_pool.remove(key) {
        Self::close_warm_entry(app, entry);
      }
    }
  }

  #[cfg(desktop)]
  pub(super) async fn try_attach_binary_files_in_webview(
    wv: &tauri::Webview,
    adapter: &SiteAdapterConfig,
    uploads: &[crate::protocol_client::DirectUploadAttachment],
  ) -> bool {
    if uploads.is_empty() {
      return true;
    }
    use base64::Engine as _;
    let mut ready_uploads: Vec<crate::protocol_client::DirectUploadAttachment> = Vec::new();
    for att in uploads {
      if !att.data_base64.trim().is_empty() {
        if att.data_base64.len() <= 70_000_000 {
          ready_uploads.push(att.clone());
        }
        continue;
      }
      if let Some(lp) = att.local_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(meta) = std::fs::metadata(lp) {
          if meta.is_file() && meta.len() <= 50 * 1024 * 1024 {
            if let Ok(bytes) = std::fs::read(lp) {
              let mut cloned = att.clone();
              cloned.data_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
              cloned.size = bytes.len();
              ready_uploads.push(cloned);
            }
          }
        }
      }
    }
    if ready_uploads.is_empty() {
      return false;
    }

    let total_b64: usize = ready_uploads.iter().map(|u| u.data_base64.len()).sum();
    if ready_uploads.len() > 1 && total_b64 <= 36_000_000 {
      let batch_js = build_group_attach_binary_files_js(adapter, &ready_uploads);
      let dispatched = Self::eval_json_callback(wv, &batch_js)
        .await
        .and_then(|v| v.get("dispatched").and_then(|b| b.as_bool()))
        .unwrap_or(false);
      if dispatched {
        let last_name = ready_uploads
          .last()
          .map(|u| u.name.as_str())
          .unwrap_or("");
        let check_js = build_group_check_attached_js(adapter, last_name);
        for _ in 0..12 {
          tokio::time::sleep(std::time::Duration::from_millis(450)).await;
          if Self::eval_json_callback(wv, &check_js)
            .await
            .and_then(|v| v.get("ready").and_then(|b| b.as_bool()))
            .unwrap_or(false)
          {
            break;
          }
        }
        return true;
      }
    }

    let mut any_ok = false;
    for att in &ready_uploads {
      let attach_js = build_group_attach_binary_file_js(adapter, att);
      let dispatched = Self::eval_json_callback(wv, &attach_js)
        .await
        .and_then(|v| v.get("dispatched").and_then(|b| b.as_bool()))
        .unwrap_or(false);
      if dispatched {
        any_ok = true;
        let check_js = build_group_check_attached_js(adapter, &att.name);
        for _ in 0..8 {
          tokio::time::sleep(std::time::Duration::from_millis(450)).await;
          if Self::eval_json_callback(wv, &check_js)
            .await
            .and_then(|v| v.get("ready").and_then(|b| b.as_bool()))
            .unwrap_or(false)
          {
            break;
          }
        }
      }
    }
    any_ok
  }

  #[cfg(desktop)]
  pub(super) async fn try_attach_file_in_webview(
    wv: &tauri::Webview,
    adapter: &SiteAdapterConfig,
    attachment: &GroupAttachment,
  ) -> bool {
    let attach_js = build_group_attach_file_js(adapter, attachment);
    let dispatched = Self::eval_json_callback(wv, &attach_js)
      .await
      .and_then(|v| v.get("dispatched").and_then(|b| b.as_bool()))
      .unwrap_or(false);
    if !dispatched {
      return false;
    }
    let check_js = build_group_check_attached_js(adapter, &attachment.filename);
    for _ in 0..6 {
      tokio::time::sleep(std::time::Duration::from_millis(400)).await;
      if Self::eval_json_callback(wv, &check_js)
        .await
        .and_then(|v| v.get("ready").and_then(|b| b.as_bool()))
        .unwrap_or(false)
      {
        return true;
      }
    }
    false
  }

  #[cfg(desktop)]
  pub(super) async fn extract_hark_expanded_card_if_needed(
    &self,
    wv: &tauri::Webview,
    preview_text: &str,
  ) -> String {
    let click_js = build_hark_click_preview_card_js(preview_text);
    let Some(click_res) = Self::eval_json_callback(wv, &click_js).await else {
      return preview_text.to_string();
    };
    if !click_res
      .get("clicked")
      .and_then(|v| v.as_bool())
      .unwrap_or(false)
    {
      return preview_text.to_string();
    }

    let intro_prefix = click_res
      .get("introPrefix")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let card_preview = click_res
      .get("cardPreview")
      .and_then(|v| v.as_str())
      .unwrap_or(preview_text)
      .trim()
      .to_string();

    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let read_js = build_hark_read_expanded_js(&card_preview);
    let mut best_expanded = String::new();
    let mut stable_hits = 0usize;
    for _ in 0..8 {
      if let Some(res) = Self::eval_json_callback(wv, &read_js).await {
        let cur = res
          .get("text")
          .and_then(|v| v.as_str())
          .map(Self::clean_extracted_reply_text)
          .unwrap_or_default();
        if cur.chars().count() > card_preview.chars().count() + 24 {
          if cur == best_expanded {
            stable_hits += 1;
            if stable_hits >= 1 {
              break;
            }
          } else {
            best_expanded = cur;
            stable_hits = 0;
          }
        }
      }
      tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }

    let _ = Self::eval_json_callback(wv, &build_hark_close_expanded_js()).await;
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;

    if best_expanded.chars().count() <= card_preview.chars().count() + 24 {
      return preview_text.to_string();
    }
    if intro_prefix.is_empty() {
      best_expanded
    } else if best_expanded.starts_with(&intro_prefix) {
      best_expanded
    } else {
      format!("{intro_prefix}\n\n{best_expanded}")
    }
  }

  /// A WebView poll reporting "done" with neither text nor media
  /// is not a completed reply: the original request may already
  /// have been submitted (the pre-send checkpoint set
  /// `submission_unconfirmed`), so the turn must end as Error with
  /// the marker retained for read-only sync, never as Done (which
  /// would clear the marker and every receipt). Partial text or
  /// any media still completes as Done.
  #[cfg_attr(not(desktop), allow(dead_code))]
  pub(super) fn webview_done_is_empty_reply(clean_text: &str, media_empty: bool) -> bool {
    clean_text.trim().is_empty() && media_empty
  }

  /// Unified send-side partial guard for group protocol turns.
  /// Each `*_incomplete` flag is set only by its own provider
  /// branch (Muse/Dot/Cue/Hark completeness proof); `dot_empty_text`
  /// preserves the legacy Dot empty-reply hold; an awaited dispatch
  /// that is not provably complete also holds. Returns the error
  /// wording when the turn must land as a sync-able Error with the
  /// submission marker/receipt retained (never Done, which is the
  /// only place they are cleared; no followup watcher; pull-only
  /// sync, never resent), or `None` when the reply is proven
  /// complete and the Done path proceeds unchanged.
  pub(super) fn group_partial_guard_error(
    muse_incomplete: bool,
    dot_incomplete: bool,
    cue_incomplete: bool,
    hark_incomplete: bool,
    dot_empty_text: bool,
    await_dispatch: bool,
    dispatch_complete: bool,
  ) -> Option<&'static str> {
    let incomplete = muse_incomplete
      || dot_incomplete
      || cue_incomplete
      || hark_incomplete
      || dot_empty_text
      || (await_dispatch && !dispatch_complete);
    if !incomplete {
      return None;
    }
    Some(if await_dispatch {
      "派单超时，请点击「同步回复」拉取原请求结果或等待自动同步"
    } else {
      "原请求尚未返回完整回复，请点击「同步回复」拉取原请求结果或等待自动同步"
    })
  }

  /// Guard content must stay non-empty (an empty Error bubble can
  /// be mistaken for a failover-able empty reply): keep the partial
  /// text visible, or fill an incomplete note when there is none.
  pub(super) fn group_partial_guard_content(clean_text: String) -> String {
    if clean_text.trim().is_empty() {
      "（原请求尚未返回完整回复，等待同步拉取）".to_string()
    } else {
      clean_text
    }
  }

  #[cfg(desktop)]
  #[allow(clippy::too_many_arguments)]
  pub(super) async fn execute_webview_member_turn(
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
  ) -> Option<String> {
    if !self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Sending,
        None,
        Some(None),
        false,
      )
      .await
    {
      return None;
    }

    let (wv, view_instance_id) =
      match self.ensure_group_member_webview_ready(app, member_key).await {
        Ok(pair) => pair,
        Err(err) => {
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              Some(String::new()),
              Some(Some(err)),
              true,
            )
            .await;
          return None;
        }
      };

    self
      .prepare_group_member_thread(group_id, member_key, &wv)
      .await;

    {
      Self::wake_and_settle_group_webview(&wv).await;

      let Some((_, _, prompt_text, mut fingerprint, mut context_ids)) = self
        .build_turn_prompt_for_member(
          group_id,
          member_key,
          view_instance_id,
          msg_id,
          user_msg_id,
          raw_user_content,
          stage_instruction,
          hop_depth,
        )
        .await
      else {
        return None;
      };

      let (adapter, pre_send_norm) = {
        let locked = self.inner.lock().await;
        let app_data_dir = locked.app_data_dir.clone();
        let url_opt = wv.url().ok();
        let host = url_opt
          .as_ref()
          .and_then(|u| u.host_str())
          .unwrap_or("")
          .to_string();
        let pre = url_opt.as_ref().map(Self::normalize_url_for_thread);
        (
          site_adapters::resolve_adapter_for_provider_host(
            &app_data_dir,
            member_key.provider_id.as_str(),
            &host,
          ),
          pre,
        )
      };

      let mut effective_prompt_text = prompt_text;
      if let Some(att) = attachment {
        let attached_ok = Self::try_attach_file_in_webview(&wv, &adapter, att).await;
        if !attached_ok {
          if let Some(fb_stage) = fallback_stage_instruction {
            if let Some((_, _, fb_prompt, fb_fingerprint, fb_context_ids)) = self
              .build_turn_prompt_for_member(
                group_id,
                member_key,
                view_instance_id,
                msg_id,
                user_msg_id,
                raw_user_content,
                Some(fb_stage),
                hop_depth,
              )
              .await
            {
              effective_prompt_text = fb_prompt;
              fingerprint = fb_fingerprint;
              context_ids = fb_context_ids;
            }
          }
        }
      } else if self
        .should_attach_user_uploads_for_msg(group_id, msg_id, hop_depth, false)
        .await
      {
        let uploads: Vec<crate::protocol_client::DirectUploadAttachment> = self
          .load_user_turn_attachments(group_id, user_msg_id)
          .await
          .into_iter()
          .map(|(att, _)| att)
          .collect();
        if !uploads.is_empty() {
          let _ = Self::try_attach_binary_files_in_webview(&wv, &adapter, &uploads).await;
        }
      }

      if let Err(error) = self.store_group_submission(
        group_id, msg_id, None, None, None, None, None, true, Some(&effective_prompt_text),
      ).await {
        self.update_group_message_state(
          app, group_id, msg_id, GroupReplyStatus::Error, None, Some(Some(error)), true,
        ).await;
        return None;
      }
      let send_js = build_group_send_js(&adapter, msg_id, &effective_prompt_text);
      let mut send_res_opt = None;
      for attempt in 0..24 {
        let Some(send_res) = Self::eval_json_callback(&wv, &send_js).await else {
          break;
        };
        let ok = send_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let status_str = send_res.get("status").and_then(|v| v.as_str()).unwrap_or("error");
        if ok || status_str != "no_composer" || attempt == 23 {
          send_res_opt = Some(send_res);
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
      }
      {
        let should_refocus_manager = {
          let locked = self.inner.lock().await;
          locked.active_slot.is_none() && self.main_window_focused.load(Ordering::Relaxed)
        };
        if should_refocus_manager {
          if let Some(mgr_wv) = app.get_webview("manager") {
            let _ = mgr_wv.set_focus();
          }
        }
      }
      if let Some(send_res) = send_res_opt.filter(|result| result.get("ok").and_then(|v| v.as_bool()) != Some(true)) {
        let status_str = send_res.get("status").and_then(|v| v.as_str()).unwrap_or("error");
        if matches!(status_str, "no_composer" | "logged_out" | "needs_auth" | "page_error") {
          let _ = self.store_group_submission(group_id, msg_id, None, None, None, None, None, false, None).await;
        }
        let err_msg = send_res
          .get("error")
          .and_then(|v| v.as_str())
          .filter(|error| !error.trim().is_empty())
          .unwrap_or("向该账号发送消息失败")
          .to_string();
        let final_status = if status_str == "logged_out" || status_str == "needs_auth" {
          self
            .apply_logged_out_state_with_context(app, member_key.clone(), view_instance_id, "group_execution", None)
            .await;
          // Muse/Hark verdict may be pending confirmation:
          // schedule its separated re-probe (no-op otherwise).
          self.schedule_muse_hark_auth_reprobe(app, member_key.clone());
          GroupReplyStatus::NeedsAuth
        } else if status_str == "page_error" {
          self
            .apply_page_error_state(app, member_key.clone(), view_instance_id, err_msg.clone())
            .await;
          GroupReplyStatus::Error
        } else {
          GroupReplyStatus::Error
        };
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            final_status,
            Some(String::new()),
            Some(Some(err_msg)),
            true,
          )
          .await;
        return None;
      }

      if !self
        .update_group_message_state(
          app,
          group_id,
          msg_id,
          GroupReplyStatus::Streaming,
          Some(String::new()),
          Some(None),
          false,
        )
        .await
      {
        return None;
      }

      let poll_js = build_group_poll_js(&adapter, msg_id);
      let mut last_pushed_text = String::new();
      let mut last_pushed_is_transient = false;
      let mut poll_eval_misses = 0usize;
      let mut delivered_context = Some(context_ids);
      for _ in 0..420 {
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        let res = match Self::eval_json_callback(&wv, &poll_js).await {
          Some(v) => {
            poll_eval_misses = 0;
            v
          }
          None => {
            poll_eval_misses += 1;
            if app.get_webview(wv.label()).is_some() && poll_eval_misses < 6 {
              continue;
            }
            self.discard_hung_group_webview(app, group_id, member_key).await;
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                Some(if last_pushed_is_transient {
                  String::new()
                } else {
                  last_pushed_text
                }),
                Some(Some("页面视图已关闭或刷新，连接中断".to_string())),
                true,
              )
              .await;
            return None;
          }
        };

        let state = res.get("state").and_then(|v| v.as_str()).unwrap_or("streaming");
        let is_transient = res.get("transient").and_then(|v| v.as_bool()).unwrap_or(false);
        let raw_text = res
          .get("text")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_string();
        let text = if is_transient {
          raw_text
        } else {
          Self::clean_extracted_reply_text(&raw_text)
        };
        let err_opt = res
          .get("error")
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty());
        if state == "done" || (!is_transient && !text.is_empty() && state == "streaming") {
          if let Some(context_ids) = delivered_context.take() {
            self
              .record_group_context_delivery(group_id, member_key, msg_id, view_instance_id, fingerprint, context_ids)
              .await;
          }
        }

        match state {
          "stalled_retry" => {
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                Some(String::new()),
                Some(Some("发送后页面仍在发送中，原请求可能已提交，请点击「同步回复」确认结果或前往该账号页面检查".to_string())),
                true,
              )
              .await;
            return None;
          }
          "done" => {
            let mut final_text = if !text.is_empty() {
              text
            } else if !last_pushed_is_transient {
              last_pushed_text
            } else {
              String::new()
            };
            if adapter.id == "hark" && !final_text.trim().is_empty() {
              final_text = self.extract_hark_expanded_card_if_needed(&wv, &final_text).await;
            }
            let collected_media: Vec<GroupMediaAttachment> = res
              .get("media")
              .and_then(|v| v.as_array())
              .map(|arr| {
                arr
                  .iter()
                  .filter_map(|item| {
                    let url = item.get("url")?.as_str()?.trim();
                    if url.is_empty() {
                      return None;
                    }
                    let mime_type = item
                      .get("mimeType")
                      .and_then(|v| v.as_str())
                      .map(ToString::to_string);
                    let name = item
                      .get("name")
                      .and_then(|v| v.as_str())
                      .map(ToString::to_string);
                    let raw_kind = item
                      .get("kind")
                      .and_then(|v| v.as_str())
                      .unwrap_or("file");
                    let kind = crate::protocol_client::classify_media_kind(
                      url,
                      mime_type.as_deref(),
                      name.as_deref(),
                    );
                    let final_kind = if raw_kind != "file" { raw_kind } else { kind };
                    Some(GroupMediaAttachment {
                      kind: final_kind.to_string(),
                      url: url.to_string(),
                      mime_type,
                      name,
                      local_path: None,
                      text_preview: None,
                      size_bytes: None,
                      sync_blob_sha256: None,
                      content_sha256: None,
                    })
                  })
                  .collect()
              })
              .unwrap_or_default();
            let base_key = base_account_key(member_key);
            let proxy_url = {
              let locked = self.inner.lock().await;
              Self::find_group_member_account_locked(&locked, member_key)
                .and_then(|acc| Self::resolve_account_effective_proxy(&locked.store, acc).ok().flatten())
            };
            let cookie_header = self
              .read_protocol_cookie_header_for_key(app, &base_key)
              .await
              .unwrap_or_default();
            let (clean_text, cached_media) = self
              .process_reply_text_and_media(
                final_text,
                collected_media,
                &base_key.provider_id,
                proxy_url.as_ref(),
                &cookie_header,
              )
              .await;
            if Self::webview_done_is_empty_reply(&clean_text, cached_media.is_empty()) {
              // Empty done: keep submission_unconfirmed (Error does
              // not clear it) so the reply can be pulled back via
              // sync instead of being lost as a blank Done.
              self
                .update_group_message_state(
                  app,
                  group_id,
                  msg_id,
                  GroupReplyStatus::Error,
                  Some(String::new()),
                  Some(Some("页面已完成但未抓取到回复内容，原请求可能已提交，请点击「同步回复」确认结果，不要重发".to_string())),
                  true,
                )
                .await;
              return None;
            }
            if !cached_media.is_empty() {
              self
                .update_group_message_media(app, group_id, msg_id, cached_media)
                .await;
            }
            let updated_done = self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(clean_text.clone()),
                Some(None),
                true,
              )
              .await;
            if !updated_done {
              return None;
            }
            let final_text = clean_text;
            self
              .persist_group_thread_binding(
                app,
                group_id,
                member_key,
                pre_send_norm.as_deref(),
                &wv,
                &adapter,
              )
              .await;
            return Some(final_text);
          }
          "waiting_approval" => {
            let ap_val = res.get("approval").cloned().unwrap_or(serde_json::Value::Null);
            let kind = ap_val
              .get("kind")
              .and_then(|v| v.as_str())
              .unwrap_or("webview_click")
              .to_string();
            let input_mode = ap_val
              .get("inputMode")
              .and_then(|v| v.as_str())
              .map(ToString::to_string);
            let input_placeholder = ap_val
              .get("inputPlaceholder")
              .and_then(|v| v.as_str())
              .map(ToString::to_string);
            let summary = ap_val
              .get("summary")
              .and_then(|v| v.as_str())
              .map(|s| s.trim().to_string())
              .filter(|s| !s.is_empty())
              .unwrap_or_else(|| "页面需要授权或输入确认信息以继续".to_string());
            let mut options: Vec<DirectApprovalOption> = ap_val
              .get("options")
              .and_then(|v| v.as_array())
              .map(|arr| {
                arr
                  .iter()
                  .filter_map(|o| {
                    Some(DirectApprovalOption {
                      label: o.get("label")?.as_str()?.to_string(),
                      decision: o.get("decision")?.as_str()?.to_string(),
                      destructive: o.get("destructive").and_then(|v| v.as_bool()).unwrap_or(false),
                    })
                  })
                  .collect()
              })
              .unwrap_or_default();
            if options.is_empty() {
              options.push(DirectApprovalOption {
                label: "继续".to_string(),
                decision: "click:allow".to_string(),
                destructive: false,
              });
            }
            let partial_opt = if !text.is_empty() {
              Some(text.clone())
            } else if !last_pushed_is_transient && !last_pushed_text.is_empty() {
              Some(last_pushed_text.clone())
            } else {
              None
            };
            let req = DirectApprovalRequest {
              provider: kind.clone(),
              approval_id: msg_id.to_string(),
              conversation_id: None,
              dispatch_id: None,
              display_hint: None,
              message_revision: None,
              allow_always_scope: None,
              input_mode,
              input_placeholder,
              summary,
              options,
            };
            let (tx, rx) = tokio::sync::oneshot::channel::<(String, Option<String>)>();
            if let Ok(mut map) = self.group_webview_interactions.lock() {
              map.insert(msg_id.to_string(), tx);
            }
            let updated_wait = self
              .update_group_message_approval_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::WaitingApproval,
                partial_opt,
                Some(None),
                Some(Some(req)),
                true,
              )
              .await;
            if !updated_wait {
              if let Ok(mut map) = self.group_webview_interactions.lock() {
                map.remove(msg_id);
              }
              return None;
            }
            let wait_res = tokio::time::timeout(std::time::Duration::from_secs(600), rx).await;
            if let Ok(mut map) = self.group_webview_interactions.lock() {
              map.remove(msg_id);
            }
            match wait_res {
              Ok(Ok((decision, input_text))) => {
                if kind == "webview_input" && decision == "deny" {
                  self
                    .update_group_message_state(
                      app,
                      group_id,
                      msg_id,
                      GroupReplyStatus::Error,
                      None,
                      Some(Some("已取消交互输入".to_string())),
                      true,
                    )
                    .await;
                  return None;
                }
                let act_js = build_webview_interaction_js(&kind, &decision, input_text.as_deref());
                let _ = Self::eval_json_callback(&wv, &act_js).await;
                self
                  .update_group_message_state(
                    app,
                    group_id,
                    msg_id,
                    GroupReplyStatus::Streaming,
                    None,
                    Some(None),
                    false,
                  )
                  .await;
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                continue;
              }
              _ => {
                self
                  .update_group_message_state(
                    app,
                    group_id,
                    msg_id,
                    GroupReplyStatus::Error,
                    None,
                    Some(Some("等待交互确认超时，请前往网页端处理，处理后点击「同步回复」拉取原回复".to_string())),
                    true,
                  )
                  .await;
                return None;
              }
            }
          }
          "needs_auth" => {
            let final_text = if !text.is_empty() {
              text
            } else if !last_pushed_is_transient {
              last_pushed_text
            } else {
              String::new()
            };
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::NeedsAuth,
                Some(final_text),
                Some(Some(
                  err_opt.unwrap_or_else(|| "检测到授权确认弹窗，请前往该账号页面点击允许".to_string()),
                )),
                true,
              )
              .await;
            return None;
          }
          "error" => {
            let final_text = if !text.is_empty() {
              text
            } else if !last_pushed_is_transient {
              last_pushed_text
            } else {
              String::new()
            };
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                Some(final_text),
                Some(Some(err_opt.unwrap_or_else(|| "生成回复失败".to_string()))),
                true,
              )
              .await;
            return None;
          }
          _ => {
            if !is_transient && !text.is_empty() && text != last_pushed_text {
              last_pushed_text = text.clone();
              last_pushed_is_transient = false;
              if !self
                .update_group_message_state(
                  app,
                  group_id,
                  msg_id,
                  GroupReplyStatus::Streaming,
                  Some(text),
                  None,
                  false,
                )
                .await
              {
                return None;
              }
            }
          }
        }
      }

      if !last_pushed_text.is_empty() && !last_pushed_is_transient {
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            Some(last_pushed_text),
            Some(Some("回复尚未完成，请同步原请求".to_string())),
            true,
          )
          .await;
        return None;
      }
    }

    self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Error,
        Some(String::new()),
        Some(Some("等待回复超时，请切换至该账号页面查看详情".to_string())),
        true,
      )
      .await;
    None
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub(super) fn select_a2a_relay_targets(
    reply_text: &str,
    speaker: &AccountKey,
    eligible_members: &[(AccountKey, String)],
    visited: &[AccountKey],
    max_per_hop: usize,
    allow_return: bool,
    max_revisits: u8,
  ) -> Vec<AccountKey> {
    let (mention_all, mentioned) = Self::parse_at_mentions(reply_text, eligible_members);
    let candidates: Vec<AccountKey> = if mention_all {
      eligible_members.iter().map(|(k, _)| k.clone()).collect()
    } else {
      mentioned
    };
    let revisit_cap = max_revisits.clamp(1, 10) as usize;
    candidates
      .into_iter()
      .filter(|k| {
        if k == speaker {
          return false;
        }
        if allow_return {
          visited.iter().filter(|v| *v == k).count() < revisit_cap
        } else {
          !visited.contains(k)
        }
      })
      .take(max_per_hop)
      .collect()
  }

  pub(super) fn resolve_template_step_on_explicit_handoff(
    steps: &[GroupRelayTemplateStep],
    cur_step_idx: u8,
    target: &AccountKey,
  ) -> Option<usize> {
    if steps.is_empty() {
      return None;
    }
    let cur_idx = cur_step_idx as usize;
    if steps.get(cur_idx + 1).is_some_and(|step| &step.member == target) {
      return Some(cur_idx + 1);
    }
    let rewind_end = cur_idx.min(steps.len() - 1);
    if let Some(prev_idx) = (0..=rewind_end).rev().find(|&idx| &steps[idx].member == target) {
      return Some(prev_idx);
    }
    ((cur_idx + 2)..steps.len()).find(|&idx| &steps[idx].member == target)
  }

  fn build_template_step_context(
    tpl: &GroupRelayTemplate,
    step_idx: usize,
    is_return: bool,
  ) -> (u8, String, String) {
    let step = &tpl.steps[step_idx];
    let total = tpl.steps.len();
    let step_no = step_idx + 1;
    let mut parts = Vec::new();
    let stage_label = if is_return {
      parts.push(format!(
        "【退回重做】按接力模板「{}」第 {}/{} 步处理",
        tpl.name, step_no, total
      ));
      format!("退回·{} {}/{}", tpl.name, step_no, total)
    } else {
      parts.push(format!(
        "按接力模板「{}」第 {}/{} 步执行",
        tpl.name, step_no, total
      ));
      format!("模板·{} {}/{}", tpl.name, step_no, total)
    };
    if !step.stage_prompt.trim().is_empty() {
      parts.push(format!("要求：{}", step.stage_prompt.trim()));
    }
    if !step.expected_deliverable.trim().is_empty() {
      parts.push(format!("期望交付物：{}", step.expected_deliverable.trim()));
    }
    if is_return {
      parts.push("完成后请 @ 下一步成员，或直接回复以按模板继续接力。".to_string());
    }
    (step_idx as u8, stage_label, parts.join("\n"))
  }

  pub(super) fn build_a2a_relay_prompt(
    speaker_alias: &str,
    reply_text: &str,
    deliverables: &[TaskDeliverable],
  ) -> String {
    let snippet: String = reply_text.trim().chars().take(2000).collect();
    let body = if snippet.is_empty() && !deliverables.is_empty() {
      "（上一跳仅产出交付物，无正文说明）".to_string()
    } else {
      snippet
    };
    let mut prompt = format!(
      "请接力回应上一跳「{speaker_alias}」的协作结果：\n{body}"
    );
    if !deliverables.is_empty() {
      let lines: Vec<String> = deliverables
        .iter()
        .take(8)
        .map(|d| {
          if d.label.trim().is_empty() || d.label.trim() == d.path_or_url.trim() {
            format!("- [{}] {}", d.kind, d.path_or_url)
          } else {
            format!("- [{}] {}: {}", d.kind, d.label, d.path_or_url)
          }
        })
        .collect();
      prompt.push_str("\n\n[上一跳交付物]\n");
      prompt.push_str(&lines.join("\n"));
    }
    prompt
  }

  pub async fn stop_group_relay(
    &self,
    app: &AppHandle,
    group_id: String,
  ) -> Result<ManagerSnapshot, String> {
    self.bump_group_stop_version(&group_id);
    let (snap, stopped_msg_ids, desktop_approval_ids) = {
      let mut locked = self.inner.lock().await;
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let prev_messages = locked.store.group_chats[g_idx].messages.clone();
      let prev_cards = locked.store.group_chats[g_idx].task_cards.clone();
      let ts = now_ms();
      let mut stopped_msg_ids: Vec<String> = Vec::new();
      let mut desktop_approval_ids: Vec<String> = Vec::new();
      for msg in &mut locked.store.group_chats[g_idx].messages {
        if msg.role == "assistant"
          && matches!(
            msg.status,
            GroupReplyStatus::Queued
              | GroupReplyStatus::Sending
              | GroupReplyStatus::Streaming
              | GroupReplyStatus::WaitingApproval
          )
        {
          stopped_msg_ids.push(msg.id.clone());
          if let Some(ref ap) = msg.pending_approval {
            if ap.provider == "desktop" {
              desktop_approval_ids.push(ap.approval_id.clone());
            }
          }
          msg.status = GroupReplyStatus::Error;
          msg.error = Some("已手动停止接力".to_string());
          msg.pending_approval = None;
        }
      }
      for card in &mut locked.store.group_chats[g_idx].task_cards {
        if card.status == GroupTaskCardStatus::InProgress {
          card.status = GroupTaskCardStatus::Blocked;
          card.last_error = Some("已手动停止接力".to_string());
          card.updated_at_ms = ts;
        }
      }
      if let Err(err) = locked.persist() {
        locked.store.group_chats[g_idx].messages = prev_messages;
        locked.store.group_chats[g_idx].task_cards = prev_cards;
        return Err(err);
      }
      self.mark_store_dirty();
      (Self::snapshot_from_locked(&locked), stopped_msg_ids, desktop_approval_ids)
    };
    if let Ok(mut map) = self.group_webview_interactions.lock() {
      for mid in &stopped_msg_ids {
        if let Some(tx) = map.remove(mid) {
          let _ = tx.send(("deny".to_string(), None));
        }
      }
    }
    #[cfg(desktop)]
    {
      for aid in &desktop_approval_ids {
        crate::desktop_tools::resolve_pending_desktop_approval(aid, "deny");
      }
      for mid in &stopped_msg_ids {
        let _ = crate::desktop_tools::take_group_followup_attachments(mid);
      }
    }
    #[cfg(not(desktop))]
    let _ = desktop_approval_ids;
    self.cancel_group_cue_watchers_for_group(&group_id);
    self.cancel_group_dot_watchers_for_group(&group_id);
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub(super) fn is_low_entropy_ack_reply(
    reply_text: &str,
    deliverables: &[TaskDeliverable],
    members: &[(AccountKey, String)],
  ) -> bool {
    if !deliverables.is_empty() {
      return false;
    }
    let trimmed = reply_text.trim();
    if trimmed.contains("http://") || trimmed.contains("https://") || trimmed.contains("```") {
      return false;
    }
    if trimmed.lines().filter(|l| !l.trim().is_empty()).count() > 2 {
      return false;
    }
    let stripped = Self::strip_routing_mentions(trimmed, members);
    let body = stripped
      .replace("请回复@我", "")
      .replace("请回复 @我", "")
      .replace("请@我", "")
      .trim_matches(|c: char| c.is_whitespace() || matches!(c, '。' | '.' | '，' | ',' | '！' | '!' | '：' | ':'))
      .trim()
      .to_string();
    if body.chars().count() > 60 {
      return false;
    }
    if body.is_empty() {
      return true;
    }
    let low = body.to_ascii_lowercase();
    let has_ack = [
      "收到", "已收到", "好的", "明白", "了解", "记下了", "知道了", "没问题",
      "待复检", "待帧检", "等结果", "等复检", "不重复生成",
      "ok", "noted", "roger", "ack", "got it", "received", "confirmed",
    ]
    .iter()
    .any(|kw| low.contains(kw));
    if !has_ack {
      return false;
    }
    let has_work_action = [
      "已完成", "已生成", "已修复", "已修改", "重做", "修改", "退回",
      "不对", "有误", "错误", "重新", "改成", "调整", "新增", "补充",
      "问题", "缺陷", "建议", "通过", "不合格",
    ]
    .iter()
    .any(|kw| low.contains(kw));
    !has_work_action
  }

  pub(super) fn should_circuit_break_a2a_pingpong(
    chain_done_msgs: &[(&AccountKey, &str, usize)],
    current_speaker: &AccountKey,
    current_reply: &str,
    current_deliverables: &[TaskDeliverable],
    next_target: &AccountKey,
    members: &[(AccountKey, String)],
  ) -> Option<String> {
    if Self::is_low_entropy_ack_reply(current_reply, current_deliverables, members)
      && chain_done_msgs.last().is_some_and(|(sender, _, _)| *sender == next_target)
    {
      return Some("已拦截空转：双方仅确认收到，自动结束接力".to_string());
    }
    if current_deliverables.is_empty()
      && Self::strip_routing_mentions(current_reply, members).chars().count() <= 80
      && chain_done_msgs.len() >= 2
    {
      let prev1 = chain_done_msgs[chain_done_msgs.len() - 1];
      let prev2 = chain_done_msgs[chain_done_msgs.len() - 2];
      if prev1.0 == next_target
        && prev2.0 == current_speaker
        && prev1.2 == 0
        && prev2.2 == 0
        && Self::strip_routing_mentions(prev1.1, members).chars().count() <= 80
        && Self::strip_routing_mentions(prev2.1, members).chars().count() <= 80
      {
        return Some("已拦截空转：同对成员连续短回复往返，自动结束接力".to_string());
      }
    }
    None
  }

  pub(super) fn is_group_review_stage(stage_label: Option<&str>) -> bool {
    matches!(stage_label, Some("方案初稿" | "交叉评审" | "综合定稿"))
  }

  pub(super) fn build_group_review_stage(
    member_key: &AccountKey,
    stage_label: Option<&str>,
    completed: &[(String, String)],
  ) -> (String, Option<String>, Option<GroupAttachment>) {
    let is_hark = member_key.provider_id.is_hark();
    if completed.is_empty() {
      let instruction = if is_hark {
        "请针对「当前问题」给出清晰完整的初始方案与关键依据，请直接在回复正文完整输出内容，不要省略。"
      } else {
        "请针对「当前问题」给出清晰完整的初始方案与关键依据。"
      };
      return (instruction.to_string(), None, None);
    }

    let full_prev_summary = completed
      .iter()
      .enumerate()
      .map(|(index, (speaker, text))| {
        let clean_label = if is_hark {
          format!("草稿要点{}", index + 1)
        } else if speaker.contains('@') {
          format!("阶段{}初稿", index + 1)
        } else {
          format!("前稿（{speaker}）")
        };
        format!("### {clean_label}\n{}", text.trim())
      })
      .collect::<Vec<_>>()
      .join("\n\n");
    let is_final = stage_label == Some("综合定稿");
    let format_with_body = |body: &str| match (is_hark, is_final) {
      (true, true) => format!("请结合以下待完善方案与修改建议，为我整理输出最终可直接落地的完整结论，请直接在回复正文完整输出内容，不要省略：\n{body}"),
      (true, false) => format!("以下是一份待完善的方案要点，请直接为我指出其中的漏洞、边界风险与遗漏并给出具体修改建议，请直接在回复正文完整输出内容，不要省略：\n{body}"),
      (false, true) => format!("请结合以下初稿与审阅意见，整合输出最终可直接落地的完整结论：\n{body}"),
      (false, false) => format!("请检查以下初稿中的漏洞、边界风险与遗漏，并给出具体修正建议：\n{body}"),
    };

    let char_count = full_prev_summary.chars().count();
    if member_key.provider_id.is_external() || char_count <= REVIEW_INLINE_CHAR_LIMIT {
      return (format_with_body(&full_prev_summary), None, None);
    }

    let filename = format!("review-stage-{}.md", completed.len());
    let attachment_note = match (is_hark, is_final) {
      (true, true) => format!("请完整阅读我附带的 `{filename}` 文档（内含前期方案与修改建议），为我整理输出最终可直接落地的完整结论，请直接在回复正文完整输出内容，不要省略。"),
      (true, false) => format!("请完整阅读我附带的 `{filename}` 文档（内含待完善的方案要点），直接为我指出其中的漏洞、边界风险与遗漏并给出具体修改建议，请直接在回复正文完整输出内容，不要省略。"),
      (false, true) => format!("请完整阅读附件 `{filename}` 中的初稿与审阅意见，整合输出最终可直接落地的完整结论。"),
      (false, false) => format!("请完整阅读附件 `{filename}` 中的前期方案内容，检查其中的漏洞、边界风险与遗漏，并给出具体修正建议。"),
    };
    let mut fallback_body: String = full_prev_summary.chars().take(REVIEW_FALLBACK_CHAR_LIMIT).collect();
    if char_count > REVIEW_FALLBACK_CHAR_LIMIT {
      fallback_body.push_str("\n...(后续超长内容已略)");
    }
    (
      attachment_note,
      Some(format_with_body(&fallback_body)),
      Some(GroupAttachment {
        filename,
        mime_type: "text/markdown".to_string(),
        content: full_prev_summary,
      }),
    )
  }

  pub(super) async fn run_group_review_pipeline(
    self: Arc<Self>,
    app: AppHandle,
    group_id: String,
    user_msg_id: String,
    raw_user_content: String,
    jobs: Vec<(usize, AccountKey, String, Option<String>, Option<ProviderId>)>,
  ) {
    self
      .run_group_review_pipeline_from(
        app,
        group_id,
        user_msg_id,
        raw_user_content,
        Vec::new(),
        jobs,
      )
      .await;
  }

  pub(super) async fn run_group_review_pipeline_from(
    self: Arc<Self>,
    app: AppHandle,
    group_id: String,
    user_msg_id: String,
    raw_user_content: String,
    initial_completed: Vec<(String, String)>,
    jobs: Vec<(usize, AccountKey, String, Option<String>, Option<ProviderId>)>,
  ) {
    let stop_ver = self.group_stop_version(&group_id);
    let mut completed: Vec<(String, String)> = initial_completed;
    for (pos, (_, member_key, msg_id, stage_label, auto_ch)) in jobs.iter().enumerate() {
      if self.group_stop_version(&group_id) != stop_ver {
        break;
      }
      let (stage_inst, fallback_stage_inst, attachment) =
        Self::build_group_review_stage(member_key, stage_label.as_deref(), &completed);

      let reply_opt = self
        .run_group_member_turn_with_failover(
          &app,
          &group_id,
          member_key,
          msg_id,
          &user_msg_id,
          &raw_user_content,
          Some(&stage_inst),
          fallback_stage_inst.as_deref(),
          attachment.as_ref(),
          0,
          auto_ch.as_ref(),
        )
        .await;

      if let Some((actual_key, reply_text)) = reply_opt {
        let alias = {
          let locked = self.inner.lock().await;
          Self::resolve_member_alias_locked(&locked, &actual_key)
            .unwrap_or_else(|| actual_key.uuid.chars().take(6).collect())
        };
        completed.push((alias, reply_text));
      } else {
        let is_waiting_approval = {
          let locked = self.inner.lock().await;
          locked
            .store
            .group_chats
            .iter()
            .find(|g| g.id == group_id)
            .and_then(|g| g.messages.iter().find(|m| m.id == *msg_id))
            .is_some_and(|m| m.status == GroupReplyStatus::WaitingApproval)
        };
        if is_waiting_approval {
          break;
        }
        for (_, _, rem_msg_id, _, _) in &jobs[pos + 1..] {
          self
            .update_group_message_state(
              &app,
              &group_id,
              rem_msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some("前序评审阶段未完成，已中止后续流程".to_string())),
              true,
            )
            .await;
        }
        break;
      }
    }
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) fn run_group_a2a_chain(
    self: Arc<Self>,
    app: AppHandle,
    group_id: String,
    member_key: AccountKey,
    msg_id: String,
    user_msg_id: String,
    raw_user_content: String,
    hop_depth: u8,
    recovered_reply: Option<String>,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
    let stop_ver = self.group_stop_version(&group_id);
    let (task_instruction, auto_ch) = {
      let locked = self.inner.lock().await;
      let msg = locked
        .store
        .group_chats
        .iter()
        .find(|g| g.id == group_id)
        .and_then(|g| g.messages.iter().find(|m| m.id == msg_id));
      let instr = msg
        .and_then(|m| m.task.as_ref())
        .and_then(|t| t.instruction.clone());
      let auto_ch = if hop_depth == 0 {
        msg
          .and_then(|m| m.auto_routed_channel.as_deref())
          .and_then(ProviderId::parse)
      } else {
        None
      };
      (instr, auto_ch)
    };
    let stage_hint = if let Some(instr) = task_instruction.filter(|s| !s.trim().is_empty()) {
      Some(instr)
    } else if hop_depth > 0 {
      Some(format!("A2A 接力第 {hop_depth} 跳"))
    } else {
      None
    };
    let (actual_key, reply_text) = if let Some(reply) = recovered_reply {
      (member_key, reply)
    } else {
      match self
        .run_group_member_turn_with_failover(
          &app, &group_id, &member_key, &msg_id, &user_msg_id, &raw_user_content,
          stage_hint.as_deref(), None, None, hop_depth, auto_ch.as_ref(),
        )
        .await
      {
        Some(reply) => reply,
        None => {
          if self.group_stop_version(&group_id) != stop_ver {
            return;
          }
          let snap_opt = {
            let mut locked = self.inner.lock().await;
            if let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
              let msg_meta = g
                .messages
                .iter()
                .find(|m| m.id == msg_id)
                .map(|m| (m.status, m.error.clone(), m.task.as_ref().and_then(|t| t.task_card_id.clone())));
              let (msg_status, msg_err, linked_card_id) = msg_meta
                .unwrap_or((GroupReplyStatus::Error, None, None));
              let has_other_active_branch = g.messages.iter().any(|m| {
                m.id != msg_id
                  && m.role == "assistant"
                  && m.task.as_ref().is_some_and(|t| t.user_msg_id == user_msg_id)
                  && matches!(
                    m.status,
                    GroupReplyStatus::Queued
                      | GroupReplyStatus::Sending
                      | GroupReplyStatus::Streaming
                      | GroupReplyStatus::WaitingApproval
                  )
              });
              let card_idx = g.task_cards.iter().position(|c| {
                linked_card_id.as_deref().is_some_and(|cid| c.id == cid)
                  || c.root_user_msg_id.as_deref() == Some(user_msg_id.as_str())
              });
              if let Some(c_idx) = card_idx {
                let prev_card = g.task_cards[c_idx].clone();
                let err_reason = if msg_status == GroupReplyStatus::WaitingApproval {
                  "等待人工审批确认".to_string()
                } else {
                  msg_err.unwrap_or_else(|| "成员执行失败".to_string())
                };
                if has_other_active_branch {
                  if g.task_cards[c_idx].last_error.is_none() {
                    g.task_cards[c_idx].last_error = Some(err_reason);
                  }
                  g.task_cards[c_idx].updated_at_ms = now_ms();
                } else {
                  g.task_cards[c_idx].status = GroupTaskCardStatus::Blocked;
                  g.task_cards[c_idx].last_error = Some(err_reason);
                  g.task_cards[c_idx].updated_at_ms = now_ms();
                }
                if locked.persist_metadata().is_err() {
                  if let Some(g_mut) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
                    if let Some(c_mut) = g_mut.task_cards.get_mut(c_idx) {
                      *c_mut = prev_card;
                    }
                  }
                  None
                } else {
                  self.mark_store_dirty();
                  Some(Self::snapshot_from_locked(&locked))
                }
              } else {
                None
              }
            } else {
              None
            }
          };
          if let Some(snap) = snap_opt {
            self.emit_snapshot(&app, &snap);
          }
          return;
        }
      }
    };

    if self.group_stop_version(&group_id) != stop_ver {
      return;
    }

    let group_automation_allowed = crate::extensions::is_group_automation_available(&app).await;

    enum NextHopOutcome {
      Spawn {
        snap: ManagerSnapshot,
        spawned: Vec<(AccountKey, String, String, Option<u8>)>,
      },
      EmitOnly(ManagerSnapshot),
    }

    let outcome = {
      let mut locked = self.inner.lock().await;
      if self.group_stop_version(&group_id) != stop_ver {
        return;
      }
      let Some(g_idx) = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
      else {
        return;
      };

      let ts = now_ms();
      let is_nudge_turn = locked.store.group_chats[g_idx]
        .messages
        .iter()
        .find(|m| m.id == user_msg_id)
        .is_some_and(|m| m.content.trim_start().starts_with("[进度催办]"));
      let Some((msg_media, msg_sender_name, linked_card_id, msg_task_kind)) = locked.store.group_chats[g_idx]
        .messages
        .iter()
        .find(|message| message.id == msg_id)
        .map(|message| {
          (
            message.media.clone(),
            message.sender_name.clone(),
            message.task.as_ref().and_then(|t| t.task_card_id.clone()),
            message.task.as_ref().map(|t| t.kind),
          )
        })
      else {
        return;
      };

      let extracted_deliverables =
        if !group_automation_allowed
          || (reply_text.trim().is_empty() && msg_media.is_empty())
        {
          Vec::new()
        } else {
          crate::extensions::extract_deliverables_from_reply(
            &reply_text,
            &msg_media,
            Some(&actual_key),
            &msg_sender_name,
            ts,
          )
        };
      let prev_cards = locked.store.group_chats[g_idx].task_cards.clone();
      let target_card_idx = if group_automation_allowed {
        locked.store.group_chats[g_idx]
          .task_cards
          .iter()
          .position(|c| {
            linked_card_id.as_deref().is_some_and(|cid| c.id == cid)
              || c.root_user_msg_id.as_deref() == Some(user_msg_id.as_str())
          })
      } else {
        None
      };
      if let Some(c_idx) = target_card_idx {
        let card = &mut locked.store.group_chats[g_idx].task_cards[c_idx];
        for item in &extracted_deliverables {
          if !card.deliverables.iter().any(|d| d.path_or_url == item.path_or_url) {
            card.deliverables.push(item.clone());
          }
        }
        card.updated_at_ms = ts;
        card.last_nudged_at_ms = None;
        card.escalated_at_ms = None;
      }

      let max_hops = locked.store.group_chats[g_idx]
        .max_relay_hops
        .clamp(1, MAX_GROUP_RELAY_HOPS);
      let allow_return = locked.store.group_chats[g_idx].allow_relay_return;
      let max_revisits = locked.store.group_chats[g_idx].max_revisits_per_member;
      let eligible_members = Self::collect_group_eligible_members_locked(&locked, g_idx);

      let card_template_info = target_card_idx
        .and_then(|c_idx| {
          let c = &locked.store.group_chats[g_idx].task_cards[c_idx];
          Some((c.template_id.clone()?, c.template_step_index?))
        });
      let active_tpl = card_template_info.as_ref().and_then(|(tpl_id, _)| {
        locked.store.group_chats[g_idx]
          .relay_templates
          .iter()
          .find(|t| t.id == *tpl_id)
          .cloned()
      });
      let effective_max_hops = active_tpl
        .as_ref()
        .map(|tpl| {
          max_hops
            .max((tpl.steps.len().saturating_sub(1)) as u8)
            .min(MAX_GROUP_RELAY_HOPS)
        })
        .unwrap_or(max_hops);

      let is_a2a_mode = locked.store.group_chats[g_idx].workflow_mode == GroupWorkflowMode::A2aRelay
        || msg_task_kind == Some(GroupTaskKind::A2aRelay)
        || card_template_info.is_some();

      let mut next_targets: Vec<AccountKey> = Vec::new();
      let mut next_template_step: Option<(u8, String, String)> = None;
      let mut explicit_handoff_used = false;
      let mut blocked_reason: Option<String> = None;
      let mut pingpong_intercepted_msg: Option<Option<String>> = None;

      if is_a2a_mode && hop_depth < effective_max_hops {
        let mut visited: Vec<AccountKey> = locked.store.group_chats[g_idx]
          .messages
          .iter()
          .filter(|message| {
            message.task.as_ref().is_some_and(|task| {
              task.kind == GroupTaskKind::A2aRelay && task.user_msg_id == user_msg_id
            })
          })
          .filter_map(|message| message.sender.clone())
          .collect();
        visited.push(actual_key.clone());

        let explicit_targets = if reply_text.trim().is_empty() {
          Vec::new()
        } else {
          Self::select_a2a_relay_targets(
            &reply_text,
            &actual_key,
            &eligible_members,
            &visited,
            2,
            allow_return,
            max_revisits,
          )
        };
        if !explicit_targets.is_empty() {
          let mut chain_done: Vec<&GroupChatMessage> = locked.store.group_chats[g_idx]
            .messages
            .iter()
            .filter(|m| {
              m.id != msg_id
                && m.role == "assistant"
                && m.status == GroupReplyStatus::Done
                && m.sender.is_some()
                && m.task.as_ref().is_some_and(|task| {
                  task.kind == GroupTaskKind::A2aRelay && task.user_msg_id == user_msg_id
                })
            })
            .collect();
          chain_done.sort_by_key(|m| m.created_at_ms);
          let chain_done_refs: Vec<(&AccountKey, &str, usize)> = chain_done
            .iter()
            .filter_map(|m| Some((m.sender.as_ref()?, m.content.as_str(), m.media.len())))
            .collect();
          let mut pingpong_reason: Option<String> = None;
          let filtered_targets: Vec<AccountKey> = explicit_targets
            .into_iter()
            .filter(|t| {
              if let Some(reason) = Self::should_circuit_break_a2a_pingpong(
                &chain_done_refs,
                &actual_key,
                &reply_text,
                &extracted_deliverables,
                t,
                &eligible_members,
              ) {
                if pingpong_reason.is_none() {
                  pingpong_reason = Some(reason);
                }
                false
              } else {
                true
              }
            })
            .collect();
          if filtered_targets.is_empty() {
            if let Some(reason) = pingpong_reason {
              if let Some(cur_msg) = locked.store.group_chats[g_idx]
                .messages
                .iter_mut()
                .find(|m| m.id == msg_id)
              {
                pingpong_intercepted_msg = Some(cur_msg.stage_label.clone());
                cur_msg.stage_label = Some("已拦截空转".to_string());
              }
              blocked_reason = Some(reason);
            }
          } else {
            explicit_handoff_used = true;
            next_targets = filtered_targets;
            if let (Some(tpl), Some((_, cur_step_idx))) = (active_tpl.as_ref(), card_template_info.as_ref()) {
              if let Some(mapped_idx) = Self::resolve_template_step_on_explicit_handoff(
                &tpl.steps,
                *cur_step_idx,
                &next_targets[0],
              ) {
                next_template_step = Some(Self::build_template_step_context(
                  tpl,
                  mapped_idx,
                  mapped_idx <= *cur_step_idx as usize,
                ));
              }
            }
          }
        } else if let (Some(tpl), Some((_, cur_step_idx))) = (active_tpl.as_ref(), card_template_info.as_ref()) {
          let next_idx = (*cur_step_idx as usize) + 1;
          if next_idx < tpl.steps.len() {
            let step = &tpl.steps[next_idx];
            if eligible_members.iter().any(|(k, _)| *k == step.member) {
              next_targets.push(step.member.clone());
              next_template_step = Some(Self::build_template_step_context(tpl, next_idx, false));
            } else {
              blocked_reason = Some(format!(
                "接力模板第 {}/{} 步成员当前不可用或已离开群聊",
                next_idx + 1,
                tpl.steps.len()
              ));
            }
          }
        }
      } else if is_a2a_mode {
        if let (Some(tpl), Some((_, cur_step_idx))) = (active_tpl.as_ref(), card_template_info.as_ref()) {
          if (*cur_step_idx as usize) + 1 < tpl.steps.len() {
            blocked_reason = Some(format!(
              "已达最大接力跳数上限（{effective_max_hops}），模板后续步骤未继续"
            ));
          }
        }
      }

      let has_other_active_branch = locked.store.group_chats[g_idx].messages.iter().any(|m| {
        m.id != msg_id
          && m.role == "assistant"
          && m.task.as_ref().is_some_and(|t| t.user_msg_id == user_msg_id)
          && matches!(
            m.status,
            GroupReplyStatus::Queued
              | GroupReplyStatus::Sending
              | GroupReplyStatus::Streaming
              | GroupReplyStatus::WaitingApproval
          )
      });
      let has_other_unresolved_err = locked.store.group_chats[g_idx].messages.iter().any(|m| {
        m.id != msg_id
          && m.role == "assistant"
          && m.task.as_ref().is_some_and(|t| t.user_msg_id == user_msg_id)
          && matches!(
            m.status,
            GroupReplyStatus::Error
              | GroupReplyStatus::NeedsAuth
              | GroupReplyStatus::WaitingApproval
          )
      });

      if next_targets.is_empty() {
        let mut updated_card = false;
        if let Some(c_idx) = target_card_idx {
          let card = &mut locked.store.group_chats[g_idx].task_cards[c_idx];
          if !has_other_active_branch {
            if let Some(reason) = blocked_reason {
              card.status = GroupTaskCardStatus::Blocked;
              card.last_error = Some(reason);
            } else if has_other_unresolved_err {
              card.status = GroupTaskCardStatus::Blocked;
              if card.last_error.is_none() {
                card.last_error = Some("并行分支存在失败或待审批消息".to_string());
              }
            } else if is_nudge_turn {
              let explicit_done = ["已完成", "已全部完成", "任务完成", "交付完成"]
                .iter()
                .any(|kw| reply_text.contains(kw))
                && !["处理中", "进行中", "还在", "稍等", "还未完成", "还没完成", "暂未完成"]
                  .iter()
                  .any(|kw| reply_text.contains(kw));
              if !extracted_deliverables.is_empty() || explicit_done {
                card.status = GroupTaskCardStatus::Done;
                card.last_error = None;
              } else {
                card.status = GroupTaskCardStatus::InProgress;
                card.last_error = None;
              }
            } else {
              card.status = GroupTaskCardStatus::Done;
              card.last_error = None;
            }
          }
          card.updated_at_ms = ts;
          card.last_nudged_at_ms = None;
          card.escalated_at_ms = None;
          updated_card = true;
        }
        let updated_msg = pingpong_intercepted_msg.is_some();
        if updated_card || updated_msg {
          let persist_res = if updated_msg {
            locked.persist()
          } else {
            locked.persist_metadata()
          };
          if persist_res.is_err() {
            locked.store.group_chats[g_idx].task_cards = prev_cards;
            if let Some(prev_label) = pingpong_intercepted_msg {
              if let Some(cur_msg) = locked.store.group_chats[g_idx]
                .messages
                .iter_mut()
                .find(|m| m.id == msg_id)
              {
                cur_msg.stage_label = prev_label;
              }
            }
            None
          } else {
            self.mark_store_dirty();
            Some(NextHopOutcome::EmitOnly(Self::snapshot_from_locked(&locked)))
          }
        } else {
          None
        }
      } else {
        let speaker_raw_alias = Self::resolve_member_alias_locked(&locked, &actual_key)
          .unwrap_or_else(|| actual_key.uuid.chars().take(6).collect());
        let speaker_alias = Self::format_disambiguated_member_mention_token(
          &actual_key,
          &speaker_raw_alias,
          &eligible_members,
        );
        let next_hop = hop_depth + 1;
        let resolve_step_for_target = |tk: &AccountKey| -> Option<(u8, String, String)> {
          if let (Some(tpl), Some((_, cur_step_idx))) = (active_tpl.as_ref(), card_template_info.as_ref()) {
            if explicit_handoff_used {
              Self::resolve_template_step_on_explicit_handoff(&tpl.steps, *cur_step_idx, tk)
                .map(|mapped_idx| {
                  Self::build_template_step_context(tpl, mapped_idx, mapped_idx <= *cur_step_idx as usize)
                })
            } else {
              let next_idx = (*cur_step_idx as usize) + 1;
              (next_idx < tpl.steps.len() && tpl.steps[next_idx].member == *tk)
                .then(|| Self::build_template_step_context(tpl, next_idx, false))
            }
          } else {
            None
          }
        };
        let primary_template_step = resolve_step_for_target(&next_targets[0]).or(next_template_step);
        let stage_label = primary_template_step
          .as_ref()
          .map(|s| s.1.clone())
          .unwrap_or_else(|| format!("A2A 接力 #{next_hop}"));

        let relay_prompt = Self::build_a2a_relay_prompt(
          &speaker_alias,
          &reply_text,
          &extracted_deliverables,
        );
        let mut spawned = Vec::with_capacity(next_targets.len());
        let previous_len = locked.store.group_chats[g_idx].messages.len();
        let first_next = next_targets[0].clone();
        let first_next_alias = Self::resolve_member_alias_locked(&locked, &first_next)
          .unwrap_or_else(|| first_next.uuid.chars().take(6).collect());
        let target_count = next_targets.len();

        for (offset, target_key) in next_targets.into_iter().enumerate() {
          let alias = Self::resolve_member_alias_locked(&locked, &target_key)
            .unwrap_or_else(|| target_key.uuid.chars().take(6).collect());
          let target_step = if offset == 0 {
            primary_template_step.clone()
          } else {
            resolve_step_for_target(&target_key)
          };
          let target_stage_label = target_step
            .as_ref()
            .map(|s| s.1.clone())
            .unwrap_or_else(|| {
              if target_count == 1 {
                stage_label.clone()
              } else {
                format!("A2A 接力 #{next_hop}")
              }
            });
          let target_step_instr = target_step.as_ref().map(|s| s.2.clone());
          let reply_msg_id = Uuid::new_v4().hyphenated().to_string();
          let mut next_task = GroupReplyTask::new(&user_msg_id, &relay_prompt, GroupTaskKind::A2aRelay);
          next_task.instruction = target_step_instr;
          next_task.task_card_id = linked_card_id.clone();
          locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
            id: reply_msg_id.clone(),
            role: "assistant".to_string(),
            sender: Some(target_key.clone()),
            sender_name: alias,
            content: String::new(),
            created_at_ms: ts + (offset as u64) + 1,
            status: GroupReplyStatus::Queued,
            targets: Vec::new(),
            error: None,
            stage_label: Some(target_stage_label),
            hop_depth: next_hop,
            auto_routed_channel: None,
            media: Vec::new(),
            pending_approval: None,
            remote_id: None,
            remote_ids: Vec::new(),
            note_actions: Vec::new(),
            reply_to_id: None,
            task: Some(Box::new(next_task)),
            extra: Default::default(),
          });
          spawned.push((target_key, reply_msg_id, relay_prompt.clone(), Some(next_hop)));
        }

        if let Some(c_idx) = target_card_idx {
          let card = &mut locked.store.group_chats[g_idx].task_cards[c_idx];
          card.status = GroupTaskCardStatus::InProgress;
          card.current_owner = Some(first_next);
          card.current_owner_name = first_next_alias;
          card.step_label = stage_label;
          card.hop_count = next_hop;
          if let Some((idx, _, _)) = primary_template_step {
            card.template_step_index = Some(idx);
          }
          card.last_error = None;
          card.updated_at_ms = ts;
          card.last_nudged_at_ms = None;
          card.escalated_at_ms = None;
        }

        if locked.persist_metadata().is_err() {
          locked.store.group_chats[g_idx].messages.truncate(previous_len);
          locked.store.group_chats[g_idx].task_cards = prev_cards;
          return;
        }
        self.mark_store_dirty();
        let snap = Self::snapshot_from_locked(&locked);
        Some(NextHopOutcome::Spawn {
          snap,
          spawned: spawned
            .into_iter()
            .map(|(tk, rid, rp, _)| (tk, rid, rp, Some(next_hop)))
            .collect(),
        })
      }
    };

    match outcome {
      Some(NextHopOutcome::EmitOnly(snap)) => {
        self.emit_snapshot(&app, &snap);
      }
      Some(NextHopOutcome::Spawn { snap, spawned }) => {
        if self.group_stop_version(&group_id) != stop_ver {
          return;
        }
        self.emit_snapshot(&app, &snap);
        for (target_key, new_msg_id, relay_prompt, next_hop_opt) in spawned {
          let next_hop = next_hop_opt.unwrap_or(hop_depth + 1);
          let mgr = Arc::clone(&self);
          let app_h = app.clone();
          let gid = group_id.clone();
          let uid = user_msg_id.clone();
          tauri::async_runtime::spawn(mgr.run_group_a2a_chain(
            app_h,
            gid,
            target_key,
            new_msg_id,
            uid,
            relay_prompt,
            next_hop,
            None,
          ));
        }
      }
      None => {}
    }
    })
  }

  pub(super) fn commander_workers(
    locked: &InnerState,
    group_index: usize,
    commander_key: &AccountKey,
  ) -> Vec<crate::group_orchestrator::CommanderWorker> {
      let group = &locked.store.group_chats[group_index];
      let eligible = Self::collect_group_eligible_members_locked(locked, group_index);
      let mut workers = Vec::new();
      for (wk, walias) in &eligible {
        if wk == commander_key {
          continue;
        }
        let slot = crate::group_orchestrator::slot_label(workers.len());
        let provider_short = Self::channel_display_label_locked(locked, &wk.provider_id);
        let display_tag =
          Self::format_disambiguated_member_mention_token(wk, walias, &eligible);
        let role_desc = group
          .member_roles
          .iter()
          .find(|mr| mr.member == *wk)
          .map(|mr| mr.role.trim().to_string())
          .filter(|r| !r.is_empty());
        workers.push(crate::group_orchestrator::CommanderWorker {
          key: wk.clone(),
          slot,
          alias: walias.clone(),
          provider_short,
          display_tag,
          role: role_desc,
        });
      }
      workers
  }

  #[allow(clippy::too_many_arguments)]
  pub(super) async fn run_group_commander_pipeline(
    self: Arc<Self>,
    app: AppHandle,
    group_id: String,
    user_msg_id: String,
    raw_user_content: String,
    commander_key: AccountKey,
    initial_cmd_msg_id: String,
    initial_auto_ch: Option<ProviderId>,
    recovered_reply: Option<(String, u8)>,
  ) {
    let run_lock = {
      let mut locked = self.inner.lock().await;
      locked.group_commander_locks.retain(|_, lock| lock.strong_count() > 0);
      let entry = locked.group_commander_locks.entry((group_id.clone(), user_msg_id.clone())).or_default();
      entry.upgrade().unwrap_or_else(|| {
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        *entry = Arc::downgrade(&lock);
        lock
      })
    };
    let Ok(_run_guard) = run_lock.try_lock() else { return };
    let stop_ver = self.group_stop_version(&group_id);
    let (max_rounds, commander_alias, workers, saved_instruction) = {
      let mut locked = self.inner.lock().await;
      let Some(group_index) = locked.store.group_chats.iter().position(|group| group.id == group_id)
      else {
        return;
      };
      let max_rounds = locked.store.group_chats[group_index]
        .max_relay_hops
        .clamp(1, MAX_GROUP_RELAY_HOPS);
      let commander_alias = Self::resolve_member_alias_locked(&locked, &commander_key)
        .unwrap_or_else(|| "指挥官".to_string());
      let workers = Self::commander_workers(&locked, group_index, &commander_key);
      let Some(task) = locked.store.group_chats[group_index].messages.iter_mut()
        .find(|message| message.id == initial_cmd_msg_id)
        .and_then(|message| message.task.as_mut())
      else {
        return;
      };
      let max_rounds = (*task.commander_round_limit.get_or_insert(max_rounds))
        .clamp(1, MAX_GROUP_RELAY_HOPS);
      task.commander_round_limit = Some(max_rounds);
      if task.kind == GroupTaskKind::CommanderPlan && task.instruction.is_none() {
        task.await_dispatch = commander_key.provider_id.is_dot() && !workers.is_empty();
      }
      (max_rounds, commander_alias, workers, task.instruction.clone())
    };

    let init_stage = saved_instruction.unwrap_or_else(|| crate::group_orchestrator::build_commander_system_instruction(
      1,
      max_rounds,
      &raw_user_content,
      &workers,
      commander_key.provider_id.is_hark(),
    ));
    let (actual_cmd_key, first_reply, start_round) = if let Some((reply, completed_round)) = recovered_reply {
      (commander_key, reply, completed_round + 1)
    } else {
      let Some((actual_key, reply)) = self
        .run_group_member_turn_with_failover(
          &app, &group_id, &commander_key, &initial_cmd_msg_id, &user_msg_id, &raw_user_content,
          Some(&init_stage), None, None, 0, initial_auto_ch.as_ref(),
        ).await
      else {
        return;
      };
      (actual_key, reply, 1)
    };

    if actual_cmd_key.provider_id.is_hark() {
      let display_first =
        crate::group_orchestrator::replace_slot_mentions_for_display(&first_reply, &workers);
      if display_first != first_reply {
        self
          .update_group_message_state(
            &app,
            &group_id,
            &initial_cmd_msg_id,
            GroupReplyStatus::Done,
            Some(display_first),
            Some(None),
            true,
          )
          .await;
      }
    }

    let mut pending_plan =
      crate::group_orchestrator::parse_commander_plan(&first_reply, &workers, &actual_cmd_key);
    // Bubble that produced pending_plan; dropped-task notes are appended
    // there so the user sees them, and forwarded into the synthesis
    // instruction so the commander can re-dispatch next round.
    let mut plan_source_msg_id = initial_cmd_msg_id.clone();

    for round in start_round..=max_rounds {
      if self.group_stop_version(&group_id) != stop_ver {
        break;
      }
      let (tasks, dropped_note) = match pending_plan {
        crate::group_orchestrator::CommanderPlan::Dispatch {
          tasks,
          dropped_note,
          ..
        } => (tasks, dropped_note),
        crate::group_orchestrator::CommanderPlan::FinalAnswer(_) => (Vec::new(), None),
      };
      if let Some(ref note) = dropped_note {
        let snap = {
          let mut locked = self.inner.lock().await;
          let mut changed = false;
          if let Some(group) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
            if let Some(message) =
              group.messages.iter_mut().find(|m| m.id == plan_source_msg_id)
            {
              if !message.content.contains(note.as_str()) {
                if !message.content.trim().is_empty() {
                  message.content.push_str("\n\n");
                }
                message.content.push_str(note);
                changed = true;
              }
            }
          }
          if changed {
            locked.persist_or_notify(MessageWrites::All);
            Some(Self::snapshot_from_locked(&locked))
          } else {
            None
          }
        };
        if let Some(snap) = snap {
          self.emit_snapshot(&app, &snap);
        }
      }

      let worker_jobs = {
        let mut locked = self.inner.lock().await;
        let Some(g_idx) = locked
          .store
          .group_chats
          .iter()
          .position(|g| g.id == group_id)
        else {
          return;
        };
        let messages = &locked.store.group_chats[g_idx].messages;
        if !messages.iter().any(|message| message.id == initial_cmd_msg_id) {
          return;
        }
        let same_round = |message: &GroupChatMessage, kind| {
          message.hop_depth == round && message.task.as_ref().is_some_and(|task| {
            task.kind == kind && task.user_msg_id == user_msg_id
          })
        };
        if messages.iter().any(|message| same_round(message, GroupTaskKind::CommanderSummary)) {
          return;
        }
        let already_dispatched = messages.iter().any(|message| same_round(message, GroupTaskKind::CommanderWorker));
        if already_dispatched && messages.iter().any(|message|
          same_round(message, GroupTaskKind::CommanderWorker) &&
            matches!(message.status, GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming)
        ) {
          return;
        }
        if already_dispatched {
          None
        } else {
        if tasks.is_empty() {
          break;
        }
        let previous_len = messages.len();
        let ts = now_ms();
        let stage_label = format!("指挥派单 · R{round}");
        let mut created = Vec::with_capacity(tasks.len());
        for (offset, task) in tasks.into_iter().enumerate() {
          let w_msg_id = Uuid::new_v4().hyphenated().to_string();
          let inst = crate::group_orchestrator::build_worker_task_instruction(
            &commander_alias,
            &raw_user_content,
            &task.instruction,
            task.target_member.provider_id.is_hark(),
          );
          let mut reply_task = GroupReplyTask::new(&user_msg_id, &raw_user_content, GroupTaskKind::CommanderWorker);
          reply_task.instruction = Some(inst.clone());
          reply_task.worker_label = Some((task.target_slot, task.target_display_tag));
          locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
            id: w_msg_id.clone(),
            role: "assistant".to_string(),
            sender: Some(task.target_member.clone()),
            sender_name: task.target_alias.clone(),
            content: String::new(),
            created_at_ms: ts + (offset as u64) + 1,
            status: GroupReplyStatus::Queued,
            targets: Vec::new(),
            error: None,
            stage_label: Some(stage_label.clone()),
            hop_depth: round,
            auto_routed_channel: None,
            media: Vec::new(),
            pending_approval: None,
            remote_id: None,
            remote_ids: Vec::new(),
            note_actions: Vec::new(),
            reply_to_id: None,
            task: Some(Box::new(reply_task)),
            extra: Default::default(),
          });
          created.push((task.target_member, w_msg_id, inst));
        }
        if locked.persist_metadata().is_err() {
          locked.store.group_chats[g_idx].messages.truncate(previous_len);
          return;
        }
        Some((Self::snapshot_from_locked(&locked), created))
        }
      };

      if let Some((snapshot, jobs)) = worker_jobs {
        self.emit_snapshot(&app, &snapshot);
        let worker_futs = jobs.into_iter().map(|(member, msg_id, instruction)| {
          let manager = &self;
          let app = &app;
          let group_id = &group_id;
          let user_msg_id = &user_msg_id;
          let prompt = &raw_user_content;
        async move {
          manager
            .run_group_member_turn_with_failover(
              app, group_id, &member, &msg_id, user_msg_id, prompt,
              Some(&instruction),
              None,
              None,
              round,
              None,
            )
            .await
        }
        });
        futures_util::future::join_all(worker_futs).await;
      }

      let (synth_msg_id, synth_inst) = {
        let mut locked = self.inner.lock().await;
        if self.group_stop_version(&group_id) != stop_ver {
          return;
        }
        let Some(g_idx) = locked
          .store
          .group_chats
          .iter()
          .position(|g| g.id == group_id)
        else {
          return;
        };
        let group = &locked.store.group_chats[g_idx];
        let Ok(worker_outcomes) = Self::commander_worker_results(group, &user_msg_id, round)
        else {
          return;
        };
        let mut synth_inst = crate::group_orchestrator::build_commander_synthesis_instruction(
          round, max_rounds, &raw_user_content, &worker_outcomes, actual_cmd_key.provider_id.is_hark(),
        );
        if let Some(ref note) = dropped_note {
          synth_inst.push_str(&format!(
            "\n\n[派单提示] {note} 若这些任务仍需执行，请在本轮验收时重新派单。"
          ));
        }
        let sid = Uuid::new_v4().hyphenated().to_string();
        let stage_label = format!("指挥汇总 · R{round}");
        let mut task = GroupReplyTask::new(&user_msg_id, &raw_user_content, GroupTaskKind::CommanderSummary);
        task.instruction = Some(synth_inst.clone());
        task.await_dispatch = actual_cmd_key.provider_id.is_dot() && round < max_rounds;
        task.commander_round_limit = Some(max_rounds);
        locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
          id: sid.clone(),
          role: "assistant".to_string(),
          sender: Some(actual_cmd_key.clone()),
          sender_name: commander_alias.clone(),
          content: String::new(),
          created_at_ms: now_ms(),
          status: GroupReplyStatus::Queued,
          targets: Vec::new(),
          error: None,
          stage_label: Some(stage_label),
          hop_depth: round,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          remote_ids: Vec::new(),
          note_actions: Vec::new(),
          reply_to_id: None,
          task: Some(Box::new(task)),
          extra: Default::default(),
        });
        if locked.persist_metadata().is_err() {
          locked.store.group_chats[g_idx].messages.pop();
          return;
        }
        self.emit_snapshot(&app, &Self::snapshot_from_locked(&locked));
        (sid, synth_inst)
      };

      let Some((_, synth_reply)) = self
        .run_group_member_turn_with_failover(
          &app,
          &group_id,
          &actual_cmd_key,
          &synth_msg_id,
          &user_msg_id,
          &raw_user_content,
          Some(&synth_inst),
          None,
          None,
          round,
          None,
        )
        .await
      else {
        break;
      };

      if actual_cmd_key.provider_id.is_hark() {
        let display_synth =
          crate::group_orchestrator::replace_slot_mentions_for_display(&synth_reply, &workers);
        if display_synth != synth_reply {
          self
            .update_group_message_state(
              &app,
              &group_id,
              &synth_msg_id,
              GroupReplyStatus::Done,
              Some(display_synth),
              Some(None),
              true,
            )
            .await;
        }
      }

      if round >= max_rounds {
        break;
      }
      pending_plan =
        crate::group_orchestrator::parse_commander_plan(&synth_reply, &workers, &actual_cmd_key);
      plan_source_msg_id = synth_msg_id.clone();
    }
  }
}

#[cfg(test)]
mod unconfirmed_copy_tests {
  use super::*;

  fn task_with(receipt_field: &str, receipt: serde_json::Value) -> GroupReplyTask {
    let mut task = GroupReplyTask::new("user-1", "prompt", GroupTaskKind::Reply);
    task.submission_unconfirmed = true;
    match receipt_field {
      "dot" => task.dot_receipt = serde_json::from_value(receipt).ok(),
      "hark" => task.hark_receipt = serde_json::from_value(receipt).ok(),
      "xiaodou" => task.xiaodou_receipt = serde_json::from_value(receipt).ok(),
      "cue" => task.cue_receipt = serde_json::from_value(receipt).ok(),
      "gemini" => task.gemini_receipt = serde_json::from_value(receipt).ok(),
      _ => {}
    }
    task
  }

  #[test]
  fn auto_pull_eligibility_mirrors_frontend_registry() {
    // Muse: auto-sync without a receipt.
    assert!(unconfirmed_auto_pull_eligible(&ProviderId::muse(), None));
    // Gemini: never, even with a usable cid receipt.
    let gemini = task_with("gemini", serde_json::json!({ "cid": "c-1" }));
    assert!(!unconfirmed_auto_pull_eligible(
      &ProviderId::gemini(),
      Some(&gemini)
    ));
    // Receipt-gated providers: usable receipt required.
    let hark = task_with("hark", serde_json::json!({ "cid": "c-1" }));
    assert!(unconfirmed_auto_pull_eligible(
      &ProviderId::hark(),
      Some(&hark)
    ));
    let hark_shell = task_with("hark", serde_json::json!({ "cid": "  " }));
    assert!(!unconfirmed_auto_pull_eligible(
      &ProviderId::hark(),
      Some(&hark_shell)
    ));
    assert!(!unconfirmed_auto_pull_eligible(&ProviderId::hark(), None));
    let cue = task_with(
      "cue",
      serde_json::json!({ "sessionUid": "s-1", "userMsgId": "u-1" }),
    );
    assert!(unconfirmed_auto_pull_eligible(&ProviderId::cue(), Some(&cue)));
    let cue_shell = task_with("cue", serde_json::json!({ "sessionUid": "s-1" }));
    assert!(!unconfirmed_auto_pull_eligible(
      &ProviderId::cue(),
      Some(&cue_shell)
    ));
    let xiaodou = task_with("xiaodou", serde_json::json!({ "localMsgId": "l-1" }));
    assert!(unconfirmed_auto_pull_eligible(
      &ProviderId::xiaodou(),
      Some(&xiaodou)
    ));
    let dot = task_with("dot", serde_json::json!({ "room_id": "r-1" }));
    assert!(unconfirmed_auto_pull_eligible(&ProviderId::dot(), Some(&dot)));
    let dot_shell = task_with("dot", serde_json::json!({ "room_id": "" }));
    assert!(!unconfirmed_auto_pull_eligible(
      &ProviderId::dot(),
      Some(&dot_shell)
    ));
    // Unregistered providers have no pull-back channel.
    assert!(!unconfirmed_auto_pull_eligible(
      &ProviderId::api(),
      Some(&hark)
    ));
  }

  #[test]
  fn guidance_never_promises_sync_without_eligibility() {
    assert_eq!(
      unconfirmed_pull_guidance(&ProviderId::hark(), true),
      "请点击「同步回复」或等待自动同步，不要重发"
    );
    let gemini = unconfirmed_pull_guidance(&ProviderId::gemini(), false);
    assert_eq!(gemini, "Gemini 暂不支持自动补拉，请前往原会话查看，不要重发");
    assert!(!gemini.contains("等待自动同步"));
    assert!(!gemini.contains("同步回复"));
    let other = unconfirmed_pull_guidance(&ProviderId::hark(), false);
    assert_eq!(other, "请前往原会话查看，不要重发");
    assert!(!other.contains("自动同步"));
  }
}

#[cfg(test)]
mod webview_empty_done_tests {
  use super::*;

  #[test]
  fn empty_text_and_no_media_is_empty_reply() {
    assert!(SessionManager::webview_done_is_empty_reply("", true));
    assert!(SessionManager::webview_done_is_empty_reply("  \n ", true));
  }

  #[test]
  fn group_partial_guard_holds_each_provider_partial() {
    let normal =
      Some("原请求尚未返回完整回复，请点击「同步回复」拉取原请求结果或等待自动同步");
    // Proven complete everywhere: Done path unchanged.
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, false, false, false, false, true),
      None
    );
    // Each provider's partial signal holds on its own.
    assert_eq!(
      SessionManager::group_partial_guard_error(true, false, false, false, false, false, true),
      normal
    );
    assert_eq!(
      SessionManager::group_partial_guard_error(false, true, false, false, false, false, true),
      normal
    );
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, true, false, false, false, true),
      normal
    );
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, false, true, false, false, true),
      normal
    );
    // Legacy Dot empty-text hold.
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, false, false, true, false, true),
      normal
    );
  }

  #[test]
  fn group_partial_guard_dispatch_wording_and_completion() {
    let dispatch = Some("派单超时，请点击「同步回复」拉取原请求结果或等待自动同步");
    // Awaited dispatch not provably complete, even if Dot itself
    // reported complete.
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, false, false, false, true, false),
      dispatch
    );
    // Awaited dispatch incomplete via Dot partial keeps dispatch
    // wording (legacy behaviour).
    assert_eq!(
      SessionManager::group_partial_guard_error(false, true, false, false, false, true, true),
      dispatch
    );
    // Awaited dispatch proven complete: no hold.
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, false, false, false, true, true),
      None
    );
    // dispatch_complete is only consulted while awaiting dispatch.
    assert_eq!(
      SessionManager::group_partial_guard_error(false, false, false, false, false, false, false),
      None
    );
  }

  #[test]
  fn group_partial_guard_content_never_empty() {
    assert_eq!(
      SessionManager::group_partial_guard_content("部分回复".to_string()),
      "部分回复"
    );
    assert!(!SessionManager::group_partial_guard_content(String::new())
      .trim()
      .is_empty());
    assert!(!SessionManager::group_partial_guard_content("  \n ".to_string())
      .trim()
      .is_empty());
  }

  #[test]
  fn partial_text_or_media_still_completes() {
    assert!(!SessionManager::webview_done_is_empty_reply("部分回复", true));
    assert!(!SessionManager::webview_done_is_empty_reply("", false));
    assert!(!SessionManager::webview_done_is_empty_reply("回复", false));
  }
}
