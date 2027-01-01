  use super::*;
  use crate::storage::save_store_atomic;
  // DirectApprovalOption is imported in mod.rs only on desktop; tests use it on all targets.
  use crate::storage::DirectApprovalOption;
  use super::webview_lifecycle::gemini_web_probe_may_clear_shadow;

  fn make_test_account(provider_id: ProviderId, uuid: &str, alias: &str) -> AccountRecord {
    AccountRecord {
      provider_id,
      uuid: uuid.to_string(),
      alias: alias.to_string(),
      created_at_ms: 1,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      custom_avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: AuthState::Unknown,
      auth_updated_at_ms: 0,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: Vec::new(),
      active_cue_agent_uid: None,
        cue_agents_updated_at_ms: 0,
      last_session_verified_at_ms: 0,
      last_auth_event: String::new(),
      keepalive_pinned: false,
      last_egress_ip: String::new(),
      synced_cookie_hash: String::new(),
      bound_identity_email: None,
      bound_auth_user: None,
      identity_mismatch: false,
      profile_updated_at_ms: 0,
      mode_updated_at_ms: 0,
    }
  }

  fn make_test_store(accounts: Vec<AccountRecord>) -> AccountsStoreFile {
    AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts,
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    }
  }

  #[tokio::test]
  async fn reorder_accounts_updates_only_target_provider_and_validates() {
    let temp_dir = std::env::temp_dir().join(format!("maam-reorder-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let m1 = "00000000-0000-4000-8000-000000000001";
    let h1 = "00000000-0000-4000-8000-000000000002";
    let m2 = "00000000-0000-4000-8000-000000000003";
    let m3 = "00000000-0000-4000-8000-000000000004";
    let h2 = "00000000-0000-4000-8000-000000000005";

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![
        make_test_account(ProviderId::muse(), m1, "m1"),
        make_test_account(ProviderId::hark(), h1, "h1"),
        make_test_account(ProviderId::muse(), m2, "m2"),
        make_test_account(ProviderId::muse(), m3, "m3"),
        make_test_account(ProviderId::hark(), h2, "h2"),
      ],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let snap = mgr
      .reorder_accounts("muse", vec![m3.to_string(), m1.to_string(), m2.to_string()])
      .await
      .unwrap();
    let aliases: Vec<&str> = snap.accounts.iter().map(|a| a.alias.as_str()).collect();
    assert_eq!(aliases, vec!["m3", "h1", "m1", "m2", "h2"]);

    let reloaded = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    let reloaded_aliases: Vec<&str> = reloaded.accounts.iter().map(|a| a.alias.as_str()).collect();
    assert_eq!(reloaded_aliases, vec!["m3", "h1", "m1", "m2", "h2"]);

    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), m2.to_string()])
      .await
      .is_err());
    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), m1.to_string(), m3.to_string()])
      .await
      .is_err());
    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), h1.to_string(), m3.to_string()])
      .await
      .is_err());

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn builtin_provider_navigation_policy() {
    let muse = resolve_provider(&ProviderId::muse()).unwrap();
    let google_oauth = Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &google_oauth, false),
      NavigationDecision::ExternalGoogleOAuth
    );
    let http_url = Url::parse("http://muse.ai/").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &http_url, false),
      NavigationDecision::Deny
    );
    let blob_null = Url::parse("blob:null/12345678-90ab-cdef-1234-567890abcdef").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &blob_null, false),
      NavigationDecision::AllowBlank
    );
    let space_asset = Url::parse("https://x.s.metaaiusercontent.com/a").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &space_asset, false),
      NavigationDecision::AllowHttps
    );
    let space_worker = Url::parse("https://app.meta-agents-apps.workers.dev/").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &space_worker, false),
      NavigationDecision::AllowHttps
    );
  }

  #[test]
  fn navigation_matrix_all_providers() {
    // Hard rule: agent pages stay in-app. Google login is internal
    // for providers listing accounts.google.com, except the
    // cookie-only providers (Gemini/ChatGPT): the exact sign-in
    // host is blocked (no external jump) while support hosts stay
    // allowed. Only the
    // remaining providers route Google OAuth to their dedicated
    // browser flow, and plain external links are denied everywhere.
    let internal_google = ["gemini", "grok", "manus", "qoder", "duet"];
    let google = Url::parse("https://accounts.google.com/v3/signin/identifier").unwrap();
    let consent = Url::parse("https://consent.google.com/m").unwrap();
    let external = Url::parse("https://example.com/article").unwrap();
    let infos = all_provider_infos();
    assert!(infos.len() >= 14, "expected all enabled providers");
    for info in &infos {
      let spec = resolve_provider(&info.id).unwrap();
      let entry = Url::parse(&info.entry_url).unwrap();
      assert_eq!(
        classify_top_level_url(&spec, &entry, false),
        NavigationDecision::AllowHttps,
        "{} entry {} must stay internal",
        info.id.as_str(),
        info.entry_url
      );
      let expect_internal = internal_google.contains(&info.id.as_str());
      assert_eq!(
        google_login_is_internal(&spec),
        expect_internal,
        "{} google internal mismatch",
        info.id.as_str()
      );
      assert_eq!(
        classify_top_level_url(&spec, &google, false),
        if info.id.is_cookie_only() {
          NavigationDecision::BlockCookieOnly
        } else if expect_internal {
          NavigationDecision::AllowHttps
        } else {
          NavigationDecision::ExternalGoogleOAuth
        },
        "{} google login",
        info.id.as_str()
      );
      if expect_internal {
        assert_eq!(
          classify_top_level_url(&spec, &consent, false),
          NavigationDecision::AllowHttps,
          "{} google consent support host",
          info.id.as_str()
        );
      }
      assert_eq!(
        classify_top_level_url(&spec, &external, false),
        NavigationDecision::Deny,
        "{} external link must not jump out",
        info.id.as_str()
      );
    }
    // Custom sites ("*") keep Google login internal too.
    let mut custom = resolve_provider(&ProviderId::gemini()).unwrap();
    custom.info.id = ProviderId::parse("custom-foo").unwrap();
    custom.allowed_hosts = vec!["example.org".to_string(), "*".to_string()];
    assert!(google_login_is_internal(&custom));
    assert_eq!(
      classify_top_level_url(&custom, &google, false),
      NavigationDecision::AllowHttps
    );
    // Login-related IdPs stay internal on every platform.
    for url in [
      "https://open.weixin.qq.com/connect/qrconnect",
      "https://graph.qq.com/oauth2.0/authorize",
      "https://auth.alipay.com/login/index.htm",
      "https://appleid.apple.com/auth/authorize",
      "https://idmsa.apple.com/appleauth/auth/signin",
      "https://github.com/login/oauth/authorize",
      "https://login.microsoftonline.com/common/oauth2/authorize",
    ] {
      assert!(is_login_related_url(&Url::parse(url).unwrap()), "{url}");
    }
    assert!(!is_login_related_url(&external));
  }

  #[test]
  fn gemini_web_mode_uses_webview_stage() {
    // Backend must agree with the frontend stage routing. Unknown
    // (just imported/synced) and Authenticated web mode need a real
    // WebView; protocol mode uses the native stage; LoggedOut is
    // cookie-only and always lands on the native Cookie card.
    let mut acc = make_test_account(
      ProviderId::gemini(),
      "00000000-0000-4000-8000-0000000000aa",
      "gemini",
    );
    assert_eq!(acc.auth_state, AuthState::Unknown);
    assert!(!SessionManager::uses_native_direct_stage(&acc));
    acc.auth_state = AuthState::Authenticated;
    assert!(!SessionManager::uses_native_direct_stage(&acc));
    acc.auth_state = AuthState::LoggedOut;
    assert!(SessionManager::uses_native_direct_stage(&acc));
    acc.lightweight_chat = true;
    assert!(SessionManager::uses_native_direct_stage(&acc));
    // Other providers are unaffected by the Gemini gate.
    let mut grok = make_test_account(
      ProviderId::parse("grok").unwrap(),
      "00000000-0000-4000-8000-0000000000ab",
      "grok",
    );
    grok.auth_state = AuthState::LoggedOut;
    assert!(!SessionManager::uses_native_direct_stage(&grok));
    // Gemini app page stays internal; the exact sign-in host is
    // blocked, support hosts stay allowed.
    let gemini = resolve_provider(&ProviderId::gemini()).unwrap();
    assert_eq!(
      classify_top_level_url(
        &gemini,
        &Url::parse("https://gemini.google.com/app").unwrap(),
        false
      ),
      NavigationDecision::AllowHttps
    );
    assert_eq!(
      classify_top_level_url(
        &gemini,
        &Url::parse("https://accounts.google.com/v3/signin/identifier").unwrap(),
        false
      ),
      NavigationDecision::BlockCookieOnly
    );
    assert_eq!(
      classify_top_level_url(
        &gemini,
        &Url::parse("https://consent.google.com/m").unwrap(),
        false
      ),
      NavigationDecision::AllowHttps
    );
  }

  #[test]
  fn gemini_shadow_cleared_only_by_real_web_probe() {
    // P1-1: protocol refresh (vid == 0) must not clear the rotated
    // shadow; only a real web probe may.
    assert!(!gemini_web_probe_may_clear_shadow(true, 0));
    assert!(gemini_web_probe_may_clear_shadow(true, 7));
    assert!(!gemini_web_probe_may_clear_shadow(false, 7));
    assert!(!gemini_web_probe_may_clear_shadow(false, 0));
  }

  #[test]
  fn chatgpt_cookie_only_provider() {
    // ChatGPT mirrors Gemini's cookie-only sign-in (no in-app web
    // login, no protocol mode) on the generic-web template: spec
    // hosts stay restrained, sign-in hosts/paths are blocked, Dot
    // on the shared chatgpt.com host is untouched, and only the
    // logged-out state uses the native Cookie card.
    let pid = ProviderId::chatgpt();
    assert!(pid.is_builtin());
    assert!(pid.is_generic_web());
    assert!(pid.is_cookie_only());
    let spec = resolve_provider(&pid).unwrap();
    assert_eq!(spec.info.entry_url, "https://chatgpt.com/");
    assert_eq!(spec.info.verified_methods, vec!["cookie".to_string()]);
    assert_eq!(
      spec.allowed_hosts,
      vec!["chatgpt.com".to_string(), "auth.openai.com".to_string()]
    );
    for (url, expected) in [
      ("https://chatgpt.com/", NavigationDecision::AllowHttps),
      ("https://chatgpt.com/c/abc", NavigationDecision::AllowHttps),
      (
        "https://auth.openai.com/authorize",
        NavigationDecision::BlockCookieOnly,
      ),
      (
        "https://chatgpt.com/auth/login",
        NavigationDecision::BlockCookieOnly,
      ),
      (
        "https://accounts.google.com/v3/signin/identifier",
        NavigationDecision::BlockCookieOnly,
      ),
    ] {
      assert_eq!(
        classify_top_level_url(&spec, &Url::parse(url).unwrap(), false),
        expected,
        "{url}"
      );
    }
    let dot = resolve_provider(&ProviderId::dot()).unwrap();
    assert_ne!(
      classify_top_level_url(
        &dot,
        &Url::parse("https://auth.openai.com/authorize").unwrap(),
        false
      ),
      NavigationDecision::BlockCookieOnly,
      "Dot must not inherit the ChatGPT cookie-only block"
    );
    let mut acc = make_test_account(
      pid,
      "00000000-0000-4000-8000-0000000000ac",
      "chatgpt",
    );
    assert_eq!(acc.auth_state, AuthState::Unknown);
    assert!(!SessionManager::uses_native_direct_stage(&acc));
    acc.auth_state = AuthState::Authenticated;
    assert!(!SessionManager::uses_native_direct_stage(&acc));
    // No protocol mode: the lightweight flag never pulls an
    // authenticated ChatGPT account onto the native stage.
    acc.lightweight_chat = true;
    assert!(!SessionManager::uses_native_direct_stage(&acc));
    acc.auth_state = AuthState::LoggedOut;
    assert!(SessionManager::uses_native_direct_stage(&acc));
  }

  #[test]
  fn gemini_protocol_direct_chat_entry_is_allowed() {
    // Regression: Gemini protocol direct chat was fully implemented
    // but the send/retry whitelist omitted it, surfacing
    // "该服务暂不支持原生协议单聊" in protocol mode.
    for pid in [
      ProviderId::gemini(),
      ProviderId::cue(),
      ProviderId::hark(),
      ProviderId::muse(),
      ProviderId::xiaodou(),
      ProviderId::dot(),
      ProviderId::api(),
      ProviderId::cli(),
    ] {
      assert!(
        SessionManager::supports_native_direct_chat(&pid),
        "{} should support native direct chat",
        pid.as_str()
      );
    }
    // Other providers keep the previous whitelist behaviour.
    for raw in [
      "grok",
      "instinct",
      "lightvela",
      "lingguang",
      "today",
      "yuanbao",
      "qianwen",
      "manus",
      "workbuddy",
      "qoder",
      "duet",
      "claude",
      "chatgpt",
      "custom-foo",
    ] {
      let pid = ProviderId::parse(raw).unwrap();
      assert!(
        !SessionManager::supports_native_direct_chat(&pid),
        "{raw} should not support native direct chat"
      );
    }
  }

  #[test]
  fn pending_open_url_never_carries_gemini_thread_state() {
    let gemini = ProviderId::gemini();
    // gemini:// thread state is protocol-internal: switching back to
    // web mode opens the bound slot entry, never the thread state.
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(
        &gemini,
        Some("gemini://c_abc/r_def/rc_ghi"),
        Some(2),
      )
      .as_deref(),
      Some("https://gemini.google.com/u/2/app")
    );
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(
        &gemini,
        Some("gemini://c_abc/r_def/rc_ghi"),
        None,
      )
      .as_deref(),
      Some("https://gemini.google.com/app")
    );
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(&gemini, None, Some(0)).as_deref(),
      Some("https://gemini.google.com/app")
    );
    // https thread URLs for other providers still ride pending.
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(
        &ProviderId::muse(),
        Some("https://muse.ai/chat/abc123"),
        None,
      )
      .as_deref(),
      Some("https://muse.ai/chat/abc123")
    );
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(
        &ProviderId::hark(),
        Some("https://app.hark.com/chat/abc123"),
        None,
      )
      .as_deref(),
      Some("https://app.hark.com/chat/abc123")
    );
    // Non-https / non-thread values never enter pending_open_urls.
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(
        &ProviderId::muse(),
        Some("gemini://c_abc/r_def/rc_ghi"),
        None,
      ),
      None
    );
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(
        &ProviderId::xiaodou(),
        Some("http://www.doubao.com/chat/abc123"),
        None,
      ),
      None
    );
    assert_eq!(
      SessionManager::pending_open_url_for_web_mode(&ProviderId::muse(), None, None),
      None
    );
  }

  #[tokio::test]
  async fn gemini_bound_identity_lookup_and_mismatch_flag() {
    let temp_dir = std::env::temp_dir().join(format!("maam-gemini-bind-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let uuid = "00000000-0000-4000-8000-0000000000bb";
    let mut acc = make_test_account(ProviderId::gemini(), uuid, "gemini");
    acc.auth_state = AuthState::Authenticated;
    acc.lightweight_chat = true;
    acc.bound_identity_email = Some("target@example.com".to_string());
    acc.bound_auth_user = Some(2);
    save_store_atomic(
      &temp_dir.join("accounts.json"),
      &make_test_store(vec![acc]),
    )
    .unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let key = AccountKey {
      provider_id: ProviderId::gemini(),
      uuid: uuid.to_string(),
    };
    assert_eq!(
      mgr.gemini_bound_identity(&key).await,
      (Some("target@example.com".to_string()), Some(2))
    );
    let unknown = AccountKey {
      provider_id: ProviderId::gemini(),
      uuid: "00000000-0000-4000-8000-0000000000cc".to_string(),
    };
    assert_eq!(mgr.gemini_bound_identity(&unknown).await, (None, None));
    mgr.flag_gemini_identity_mismatch(&key).await;
    let snap = mgr.get_snapshot().await;
    let flagged = snap.accounts.iter().find(|a| a.uuid == uuid).unwrap();
    assert!(flagged.identity_mismatch);
    // Flagging must not mark the account logged out.
    assert_eq!(flagged.auth_state, AuthState::Authenticated);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn group_chat_eligibility_and_member_validation() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let valid_uuid = "00000000-0000-4000-8000-000000000101";
    let expired_uuid = "00000000-0000-4000-8000-000000000102";
    let logged_out_uuid = "00000000-0000-4000-8000-000000000103";

    let mut valid_acc = make_test_account(ProviderId::muse(), valid_uuid, "Muse1");
    valid_acc.auth_state = AuthState::Authenticated;
    valid_acc.cookie_expires_at_ms = Some(now_ms() + 86_400_000);

    let mut expired_acc = make_test_account(ProviderId::hark(), expired_uuid, "HarkExpired");
    expired_acc.auth_state = AuthState::Authenticated;
    expired_acc.cookie_expires_at_ms = Some(1_000);

    let mut logged_out_acc = make_test_account(ProviderId::muse(), logged_out_uuid, "Out");
    logged_out_acc.auth_state = AuthState::LoggedOut;

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![valid_acc.clone(), expired_acc.clone(), logged_out_acc.clone()],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let locked = mgr.inner.lock().await;
    let valid_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: valid_uuid.to_string(),
    };
    let expired_key = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: expired_uuid.to_string(),
    };
    let out_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: logged_out_uuid.to_string(),
    };

    let deduped = SessionManager::normalize_group_members(
      &locked,
      vec![valid_key.clone(), valid_key.clone()],
      None,
    )
    .unwrap();
    assert_eq!(deduped, vec![valid_key]);
    assert!(SessionManager::normalize_group_members(&locked, vec![expired_key], None).is_err());
    assert!(SessionManager::normalize_group_members(&locked, vec![out_key], None).is_err());
    assert!(SessionManager::normalize_group_members(&locked, vec![], None).is_err());

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn parse_at_mentions_resolves_order_longest_match_and_all() {
    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000001".to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000002".to_string(),
    };
    let k3 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000003".to_string(),
    };
    let members = vec![
      (k1.clone(), "m1".to_string()),
      (k2.clone(), "m10".to_string()),
      (k3.clone(), "小脑袋".to_string()),
    ];

    assert_eq!(
      SessionManager::parse_at_mentions("test @m10 请和 @小脑袋帮我看看 @m1 @m10", &members),
      (false, vec![k2.clone(), k3.clone(), k1.clone()])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("email test@m1.com 不应触发", &members),
      (false, vec![])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("请 @全体成员 给出结论", &members),
      (true, vec![])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("@all 总结", &members),
      (true, vec![])
    );

    let dup_muse = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000004".to_string(),
    };
    let dup_cue = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: "00000000-0000-4000-8000-000000000005".to_string(),
    };
    let dup_members = vec![
      (dup_muse.clone(), "same@gmail.com".to_string()),
      (dup_cue.clone(), "same@gmail.com".to_string()),
    ];
    assert_eq!(
      SessionManager::parse_at_mentions("@same@gmail.com(Cue) 你好", &dup_members),
      (false, vec![dup_cue.clone()])
    );
    assert_eq!(
      SessionManager::strip_routing_mentions("@same@gmail.com(Cue) 你好", &dup_members),
      "你好"
    );

    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "aa112233-0000-4000-8000-000000000001".to_string(),
    };
    let m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "bb445566-0000-4000-8000-000000000002".to_string(),
    };
    let same_provider_members = vec![
      (m1.clone(), "work@gmail.com".to_string()),
      (m2.clone(), "work@gmail.com".to_string()),
    ];
    let tok2 = SessionManager::format_disambiguated_member_mention_token(
      &m2,
      "work@gmail.com",
      &same_provider_members,
    );
    assert_eq!(tok2, "work@gmail.com(Muse#bb4455)");
    assert_eq!(
      SessionManager::parse_at_mentions(&format!("请 @{tok2} 执行任务"), &same_provider_members),
      (false, vec![m2.clone()])
    );
    assert_eq!(
      SessionManager::select_a2a_relay_targets(
        &format!("已完成，下一步交给 @{tok2} 复核"),
        &m1,
        &same_provider_members,
        &[],
        2,
        false,
        3,
      ),
      vec![m2]
    );
  }

  #[cfg(desktop)]
  #[tokio::test]
  async fn group_turn_prompt_differential_sync_relay_and_rename() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-prompt-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let u1 = "00000000-0000-4000-8000-000000000201";
    let u2 = "00000000-0000-4000-8000-000000000202";
    let u_removed = "00000000-0000-4000-8000-000000000203";

    let mut a1 = make_test_account(ProviderId::muse(), u1, "架构师-小明");
    a1.auth_state = AuthState::Authenticated;
    let mut a2 = make_test_account(ProviderId::hark(), u2, "代码审查-小红");
    a2.auth_state = AuthState::Authenticated;

    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: u1.to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: u2.to_string(),
    };
    let k_removed = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: u_removed.to_string(),
    };

    let group_id = "grp-prompt-1".to_string();
    let group = GroupChatRecord {
      id: group_id.clone(),
      name: "架构评审群".to_string(),
      members: vec![k1.clone(), k2.clone()],
      created_at_ms: 100,
      shared_context: "核心约束：低内存，禁止写注释".to_string(),
      shared_skills: vec![
        GroupSharedSkill {
          id: "sk1".to_string(),
          name: "简洁输出".to_string(),
          description: String::new(),
          content: "只输出结论与风险".to_string(),
          enabled: true,
        },
        GroupSharedSkill {
          id: "sk2".to_string(),
          name: "已禁用".to_string(),
          description: String::new(),
          content: "不应注入此条技能".to_string(),
          enabled: false,
        },
      ],
      member_roles: vec![GroupMemberRole {
        member: k2.clone(),
        role: "审查并发与边界条件".to_string(),
        cue_agent_uid: None,
        work_note: "个人长期工作笔记：优先核对锁顺序".to_string(),
        work_note_updated_at_ms: 100,
      }],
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
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      messages: vec![
        GroupChatMessage {
          id: "msg-old-removed".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_removed),
          sender_name: "离职成员-旧名".to_string(),
          content: "历史保留正文内容".to_string(),
          created_at_ms: 90,
          status: GroupReplyStatus::Done,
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
        },
        GroupChatMessage {
          id: "msg-u-1".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "@架构师-小明 @代码审查-小红 请评审".to_string(),
          created_at_ms: 100,
          status: GroupReplyStatus::Done,
          targets: vec![k1.clone(), k2.clone()],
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
        },
        GroupChatMessage {
          id: "msg-a-1".to_string(),
          role: "assistant".to_string(),
          sender: Some(k1.clone()),
          sender_name: "架构师-小明".to_string(),
          content: "建议保持上限 2 并发以控制内存".to_string(),
          created_at_ms: 101,
          status: GroupReplyStatus::Done,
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
        },
        GroupChatMessage {
          id: "msg-a-2".to_string(),
          role: "assistant".to_string(),
          sender: Some(k2.clone()),
          sender_name: "代码审查-小红".to_string(),
          content: String::new(),
          created_at_ms: 102,
          status: GroupReplyStatus::Queued,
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
        },
      ],
      extra: Default::default(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![group],
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());

    let (_, _, p1, fp1, delivered_ids) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k2,
        11,
        "msg-a-2",
        "msg-u-1",
        "@架构师-小明 @代码审查-小红 请评审",
        None,
        0,
      )
      .await
      .unwrap();
    assert!(p1.contains("请侧重从「审查并发与边界条件」视角回答。"));
    assert!(p1.contains("参考背景：\n核心约束：低内存，禁止写注释"));
    assert!(p1.contains("回答要求：\n- 《简洁输出》：只输出结论与风险"));
    assert!(!p1.contains("不应注入此条技能"));
    assert!(!p1.contains("[上文纪要]"));
    assert!(p1.contains("问题：\n请评审"));
    assert!(!p1.contains("@架构师-小明"));
    assert!(!p1.contains("协同"));
    assert!(!p1.contains("分工"));

    let email_members = vec![
      (k1.clone(), "alice@example.com".to_string()),
      (k2.clone(), "bob@example.com".to_string()),
    ];
    let stripped = SessionManager::strip_routing_mentions(
      "@alice@example.com @bob@example.com 帮我分析一下市面上有哪些渠道可以免费试用该模型",
      &email_members,
    );
    assert_eq!(stripped, "帮我分析一下市面上有哪些渠道可以免费试用该模型");
    assert_eq!(SessionManager::sanitize_history_assistant_text("仍在发送中\n空闲中"), None);
    assert_eq!(
      SessionManager::sanitize_history_assistant_text("我不和其他账号的助手一起协作分工，但直接找我能查资料"),
      Some("直接找我能查资料".to_string())
    );

    {
      let mut locked = mgr.inner.lock().await;
      locked
        .group_context_synced
        .insert((group_id.clone(), k2.clone()), (11, fp1));
      locked
        .group_member_context_ids
        .insert((group_id.clone(), k2.clone()), delivered_ids.into_iter().collect());
    }
    let (_, _, p2, fp2, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 11, "msg-a-2", "msg-u-1", "继续确认", None, 0)
      .await
      .unwrap();
    assert_eq!(fp1, fp2);
    assert_eq!(p2, "继续确认");

    let (_, _, p3, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 22, "msg-a-2", "msg-u-1", "重连后继续", None, 0)
      .await
      .unwrap();
    assert!(p3.contains("参考背景：\n核心约束：低内存，禁止写注释"));

    let new_skill = vec![GroupSharedSkill {
      id: "sk1".to_string(),
      name: "简洁输出".to_string(),
      description: String::new(),
      content: "只输出结论与风险".to_string(),
      enabled: true,
    }];
    let new_roles = vec![GroupMemberRole {
      member: k2.clone(),
      role: "审查并发与边界条件".to_string(),
      cue_agent_uid: None,
      work_note: String::new(),
      work_note_updated_at_ms: 0,
    }];
    mgr
      .update_group_knowledge(
        group_id.clone(),
        "新上下文：已通过压力测试".to_string(),
        new_skill,
        new_roles,
      )
      .await
      .unwrap();
    let (_, _, p4, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 11, "msg-a-2", "msg-u-1", "检查新上下文", None, 0)
      .await
      .unwrap();
    assert!(p4.contains("参考背景：\n新上下文：已通过压力测试"));

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts[0].alias = "资深架构-大明".to_string();
    }
    let (_, _, p5, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k2,
        11,
        "msg-a-2",
        "msg-u-1",
        "复核备注同步",
        Some("请做交叉评审"),
        0,
      )
      .await
      .unwrap();
    assert!(p5.contains("[阶段要求]\n请做交叉评审"));
    assert!(p5.contains("[背景资料]\n新上下文：已通过压力测试"));
    assert!(p5.contains("- 资深架构-大明: 建议保持上限 2 并发以控制内存"));
    assert!(p5.contains("- 离职成员-旧名: 历史保留正文内容"));

    let (_, _, p5_muse, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k1,
        11,
        "msg-a-2",
        "msg-u-1",
        "复核备注同步",
        Some("请做交叉评审"),
        0,
      )
      .await
      .unwrap();
    assert!(p5_muse.contains("- 资深架构-大明: 建议保持上限 2 并发以控制内存"));
    assert!(p5_muse.contains("- 离职成员-旧名: 历史保留正文内容"));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[cfg(desktop)]
  #[tokio::test]
  async fn hybrid_external_agents_a2a_anti_loop_and_thread_bindings() {
    let temp_dir = std::env::temp_dir().join(format!("maam-hybrid-group-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let api_snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::OpenaiApi,
        "DeepSeek-API".to_string(),
        "https://api.deepseek.com/v1".to_string(),
        "sk-demo".to_string(),
        "deepseek-chat".to_string(),
        String::new(),
        vec![],
        None,
        Some("deepseek".to_string()),
        Some(false),
        Some(false),
      )
      .await
      .expect("create api agent");
    assert_eq!(api_snap.external_agents.len(), 1);
    let api_key = api_snap.external_agents[0].account_key();

    let cli_snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::LocalCli,
        "ClaudeCLI".to_string(),
        String::new(),
        String::new(),
        String::new(),
        "claude".to_string(),
        vec!["-p".to_string()],
        None,
        None,
        None,
        None,
      )
      .await
      .expect("create cli agent");
    assert_eq!(cli_snap.external_agents.len(), 2);
    let cli_key = cli_snap.external_agents[1].account_key();

    let k3 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000333".to_string(),
    };
    let members = vec![
      (api_key.clone(), "DeepSeek-API".to_string()),
      (cli_key.clone(), "ClaudeCLI".to_string()),
      (k3.clone(), "Muse-C".to_string()),
    ];
    let picked = SessionManager::select_a2a_relay_targets(
      "我先给出初稿，请 @DeepSeek-API 自查无意义，请 @ClaudeCLI 复核，也可问 @Muse-C",
      &api_key,
      &members,
      &[api_key.clone()],
      2,
      false,
      3,
    );
    assert_eq!(picked, vec![cli_key.clone(), k3.clone()]);

    let visited_blocked = SessionManager::select_a2a_relay_targets(
      "再交回 @DeepSeek-API 或 @ClaudeCLI",
      &k3,
      &members,
      &[api_key.clone(), cli_key.clone(), k3.clone()],
      2,
      false,
      3,
    );
    assert!(visited_blocked.is_empty());

    let visited_returned = SessionManager::select_a2a_relay_targets(
      "退回给 @DeepSeek-API 修改",
      &k3,
      &members,
      &[api_key.clone(), cli_key.clone(), k3.clone()],
      2,
      true,
      2,
    );
    assert_eq!(visited_returned, vec![api_key.clone()]);

    let return_capped = SessionManager::select_a2a_relay_targets(
      "再次退回 @DeepSeek-API",
      &k3,
      &members,
      &[api_key.clone(), api_key.clone(), cli_key.clone(), k3.clone()],
      2,
      true,
      2,
    );
    assert!(return_capped.is_empty());

    let mut acc = make_test_account(ProviderId::muse(), &k3.uuid, "Muse-C");
    acc.auth_state = AuthState::Authenticated;
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts.push(acc);
      locked.store.group_chats.push(GroupChatRecord {
        id: "g-hybrid-1".to_string(),
        name: "混合群".to_string(),
        members: vec![api_key.clone(), cli_key.clone(), k3.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: "背景约束：低功耗".to_string(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::A2aRelay,
        max_relay_hops: 2,
        commander: None,
        thread_bindings: vec![GroupThreadBinding {
          member: k3.clone(),
          thread_url: "https://muse.ai/c/bound-1".to_string(),
          updated_at_ms: 1,
        }],
        cross_member_context: true,
        allow_relay_return: true,
        max_revisits_per_member: 3,
        task_cards: Vec::new(),
        relay_templates: Vec::new(),
        automation: Default::default(),
        metadata_updated_at_ms: 0,
        messages_cleared_at_ms: 0,
        extra: Default::default(),
      });
    }

    let (sys, usr, full, _, _) = mgr
      .build_turn_prompt_for_member("g-hybrid-1", &api_key, 0, "m1", "u1", "开始评审", None, 0)
      .await
      .unwrap();
    assert!(sys.contains("[背景资料]\n背景约束：低功耗"));
    assert!(usr.contains("[接力标记说明]"));
    assert!(full.contains("ClaudeCLI"));

    let wf_snap = mgr
      .update_group_workflow("g-hybrid-1".to_string(), GroupWorkflowMode::Review, 3, None, None, None, None)
      .await
      .unwrap();
    assert_eq!(wf_snap.group_chats[0].workflow_mode, GroupWorkflowMode::Review);
    assert_eq!(wf_snap.group_chats[0].max_relay_hops, 3);

    let reset_snap = mgr
      .reset_group_thread_binding("g-hybrid-1".to_string(), k3.clone())
      .await
      .unwrap();
    assert!(reset_snap.group_chats[0].thread_bindings.is_empty());

    // Full record fetch for the editor: desktop snapshots slim the
    // secret/config fields, so get_external_agent must return them.
    let full = mgr.get_external_agent(api_key.uuid.clone()).await.unwrap();
    assert_eq!(full.base_url, "https://api.deepseek.com/v1");
    assert_eq!(full.api_key, "sk-demo");
    assert_eq!(full.model, "deepseek-chat");

    // Seed every kind of group/brain reference to the API member, then
    // delete it: all references must be cleaned, history aside.
    {
      let mut locked = mgr.inner.lock().await;
      let group = &mut locked.store.group_chats[0];
      group.commander = Some(api_key.clone());
      group.member_roles.push(GroupMemberRole {
        member: api_key.clone(),
        role: "评审".to_string(),
        cue_agent_uid: None,
        work_note: String::new(),
        work_note_updated_at_ms: 0,
      });
      group.thread_bindings.push(GroupThreadBinding {
        member: api_key.clone(),
        thread_url: "https://example.com/thread".to_string(),
        updated_at_ms: 1,
      });
      group.task_cards.push(GroupTaskCard {
        id: "card-1".to_string(),
        title: "任务".to_string(),
        status: GroupTaskCardStatus::default(),
        root_user_msg_id: None,
        current_owner: Some(api_key.clone()),
        current_owner_name: "DeepSeek-API".to_string(),
        step_label: String::new(),
        hop_count: 0,
        template_id: None,
        template_step_index: None,
        deliverables: Vec::new(),
        last_error: None,
        created_at_ms: 1,
        updated_at_ms: 1,
        last_nudged_at_ms: None,
        escalated_at_ms: None,
      });
      group.relay_templates.push(GroupRelayTemplate {
        id: "tpl-1".to_string(),
        name: "接力".to_string(),
        description: String::new(),
        steps: vec![
          GroupRelayTemplateStep { member: api_key.clone(), stage_prompt: String::new(), expected_deliverable: String::new() },
          GroupRelayTemplateStep { member: cli_key.clone(), stage_prompt: String::new(), expected_deliverable: String::new() },
        ],
        created_at_ms: 1,
        updated_at_ms: 1,
      });
      locked.store.settings.computer_use.local_brain_agent_id = Some(api_key.uuid.clone());
      locked.store.settings.computer_use.local_brain_agent_keys = vec![
        format!("api:{}", api_key.uuid),
        format!("cli:{}", cli_key.uuid),
      ];
    }

    let del_snap = mgr.delete_external_agent(api_key.uuid.clone()).await.unwrap();
    assert_eq!(del_snap.external_agents.len(), 1);
    assert!(!del_snap.group_chats[0].members.iter().any(|m| m.provider_id.is_api()));
    assert!(del_snap.group_chats[0].member_roles.is_empty());
    assert!(del_snap.group_chats[0].thread_bindings.iter().all(|tb| tb.member != api_key));
    // Commander falls back to a remaining member, never the deleted one.
    assert_ne!(del_snap.group_chats[0].commander.as_ref(), Some(&api_key));
    assert!(del_snap.group_chats[0].task_cards[0].current_owner.is_none());
    assert_eq!(del_snap.group_chats[0].relay_templates[0].steps.len(), 1);
    assert_eq!(del_snap.group_chats[0].relay_templates[0].steps[0].member, cli_key);
    assert!(del_snap.settings.computer_use.local_brain_agent_id.is_none());
    assert_eq!(
      del_snap.settings.computer_use.local_brain_agent_keys,
      vec![format!("cli:{}", cli_key.uuid)]
    );
    assert!(mgr.get_external_agent(api_key.uuid.clone()).await.is_err());

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn external_agent_kind_change_remaps_references_and_brain_delete_is_refused() {
    let temp_dir = std::env::temp_dir().join(format!("maam-ext-kind-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::OpenaiApi,
        "AIBoxe-GLM".to_string(),
        "https://api.aibochinese.com/v1".to_string(),
        "sk-demo".to_string(),
        "glm-5.3-flash".to_string(),
        String::new(),
        vec![],
        None,
        None,
        Some(true),
        Some(false),
      )
      .await
      .unwrap();
    let api_key = snap.external_agents[0].account_key();
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats.push(GroupChatRecord {
        id: "g-kind-1".to_string(),
        name: "群".to_string(),
        members: vec![api_key.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: String::new(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::Commander,
        max_relay_hops: 2,
        commander: Some(api_key.clone()),
        thread_bindings: vec![],
        cross_member_context: true,
        allow_relay_return: true,
        max_revisits_per_member: 3,
        task_cards: Vec::new(),
        relay_templates: Vec::new(),
        automation: Default::default(),
        metadata_updated_at_ms: 0,
        messages_cleared_at_ms: 0,
        extra: Default::default(),
      });
      locked.store.settings.computer_use.local_brain_agent_keys =
        vec![format!("api:{}", api_key.uuid)];
    }
    // Edit the same member into a local CLI: group + brain references
    // must follow the api -> cli provider change.
    let snap = mgr
      .upsert_external_agent(
        Some(api_key.uuid.clone()),
        ExternalAgentKind::LocalCli,
        "AIBoxe-GLM".to_string(),
        String::new(),
        String::new(),
        String::new(),
        "glm-cli".to_string(),
        vec!["-p".to_string()],
        None,
        None,
        None,
        None,
      )
      .await
      .unwrap();
    assert_eq!(snap.external_agents.len(), 1);
    assert_eq!(snap.external_agents[0].kind, ExternalAgentKind::LocalCli);
    assert_eq!(snap.group_chats[0].members[0].provider_id.as_str(), "cli");
    assert_eq!(
      snap.group_chats[0].commander.as_ref().map(|c| c.provider_id.as_str()),
      Some("cli")
    );
    assert_eq!(
      snap.settings.computer_use.local_brain_agent_keys,
      vec![format!("cli:{}", api_key.uuid)]
    );
    // Reserved brain channels are refused by the generic delete path.
    assert!(mgr
      .delete_external_agent(crate::storage::BUILTIN_BRAIN_AGENT_ID.to_string())
      .await
      .is_err());
    assert!(mgr
      .delete_external_agent(crate::storage::MOBILE_BRAIN_AGENT_ID.to_string())
      .await
      .is_err());
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn evaluate_account_quota_handles_muse_extra_hark_caps_and_remaining_fallback() {
    let sanitized = SessionManager::sanitize_shared_context_for_prompt(
      "核心约束：低内存\n[本轮结论汇总 · 可以帮我做什么]\n- a@gmail.com: 回复一\n- b@x.com: 回复二\n- 备注: 保留",
    );
    assert_eq!(
      sanitized,
      "核心约束：低内存\n已有结论（议题：可以帮我做什么）\n- 观点1: 回复一\n- 观点2: 回复二\n- 备注: 保留"
    );
    let mut muse_healthy = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000401",
      "Muse-Healthy",
    );
    muse_healthy.quota_detail = Some(QuotaDetail {
      plan_label: "5小时".to_string(),
      plan_value: "剩余 80%".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(20),
      extra_label: None,
      extra_value: None,
      extra_subtext: None,
      extra_used_percent: None,
    });
    let eval_healthy = evaluate_account_quota(&muse_healthy);
    assert!(!eval_healthy.depleted);
    assert!(eval_healthy.sticky_ok);
    assert_eq!(eval_healthy.tier, 0);
    assert_eq!(eval_healthy.effective_used_pct, 20);

    let mut muse_using_extra = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000402",
      "Muse-Extra",
    );
    muse_using_extra.quota_detail = Some(QuotaDetail {
      plan_label: "5小时".to_string(),
      plan_value: "用尽".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(100),
      extra_label: Some("额外".to_string()),
      extra_value: Some("剩余 70%".to_string()),
      extra_subtext: None,
      extra_used_percent: Some(30),
    });
    let eval_extra = evaluate_account_quota(&muse_using_extra);
    assert!(!eval_extra.depleted);
    assert_eq!(eval_extra.tier, 1);
    assert_eq!(eval_extra.effective_used_pct, 30);

    let mut hark_monthly_full = make_test_account(
      ProviderId::hark(),
      "00000000-0000-4000-8000-000000000403",
      "Hark-MonthFull",
    );
    hark_monthly_full.quota_detail = Some(QuotaDetail {
      plan_label: "每日".to_string(),
      plan_value: "剩余 90%".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(10),
      extra_label: Some("月上限".to_string()),
      extra_value: Some("已满".to_string()),
      extra_subtext: None,
      extra_used_percent: Some(100),
    });
    let eval_hark = evaluate_account_quota(&hark_monthly_full);
    assert!(eval_hark.depleted);
    assert!(!eval_hark.sticky_ok);

    let mut rem_fallback = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000404",
      "Muse-RemFallback",
    );
    rem_fallback.quota_percent = Some(10);
    let eval_rem = evaluate_account_quota(&rem_fallback);
    assert!(!eval_rem.depleted);
    assert!(!eval_rem.sticky_ok);
    assert_eq!(eval_rem.effective_used_pct, 90);
    assert_eq!(eval_rem.tier, 1);
  }

  #[tokio::test]
  async fn auto_channel_routing_sticky_quota_switch_cooldown_and_failover() {
    let temp_dir = std::env::temp_dir().join(format!("maam-auto-route-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000501".to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000502".to_string(),
    };
    let k3 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000503".to_string(),
    };

    let mut a1 = make_test_account(ProviderId::muse(), &k1.uuid, "Muse-1");
    a1.auth_state = AuthState::Authenticated;
    a1.quota_percent = Some(60); // 40% used
    let mut a2 = make_test_account(ProviderId::muse(), &k2.uuid, "Muse-2");
    a2.auth_state = AuthState::Authenticated;
    a2.quota_percent = Some(90); // 10% used (highest remaining)
    let mut a3 = make_test_account(ProviderId::muse(), &k3.uuid, "Muse-3");
    a3.auth_state = AuthState::Authenticated;
    a3.quota_percent = Some(0); // depleted

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![a1, a2, a3];
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-auto-1".to_string(),
      name: "自动轮换群".to_string(),
      members: vec![k1.clone(), k2.clone(), k3.clone()],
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
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);

    // 首次选择剩余额度最高的 Muse-2
    let (picked1, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      1_000,
    )
    .unwrap();
    assert_eq!(picked1, k2);

    // 粘性复用：即使 Muse-2 用量涨到 70%（仍 <85%），且 Muse-1 更空闲，仍继续粘性复用 Muse-2
    locked
      .group_channel_last_account
      .insert(("g-auto-1".to_string(), ProviderId::muse()), k2.clone());
    locked.store.accounts[1].quota_percent = Some(30); // 70% used
    let (picked_sticky, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      2_000,
    )
    .unwrap();
    assert_eq!(picked_sticky, k2);

    // 阈值切换：Muse-2 用量 >=85% 后自动切换到剩余最多的 Muse-1
    locked.store.accounts[1].quota_percent = Some(10); // 90% used
    let (picked_switch, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      3_000,
    )
    .unwrap();
    assert_eq!(picked_switch, k1);

    // 冷却与故障转移排除：Muse-1 进入冷却后，即使 Muse-2 偏低也优先于冷却中的 Muse-1；且耗尽的 Muse-3 不会被选到
    locked
      .account_cooldown_until_ms
      .insert(k1.clone(), 50_000);
    let (picked_cooldown_avoid, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      4_000,
    )
    .unwrap();
    assert_eq!(picked_cooldown_avoid, k2);

    // 仅剩耗尽账号时返回清晰错误
    let err = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[k1, k2],
      5_000,
    )
    .unwrap_err();
    assert!(err.contains("耗尽") || err.contains("待授权"));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn resolve_group_dispatch_targets_enforces_same_channel_mutual_exclusion() {
    let temp_dir = std::env::temp_dir().join(format!("maam-auto-mutex-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000601".to_string(),
    };
    let m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000602".to_string(),
    };
    let h1 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000603".to_string(),
    };
    let h2 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000604".to_string(),
    };

    let mut am1 = make_test_account(ProviderId::muse(), &m1.uuid, "Muse1");
    am1.auth_state = AuthState::Authenticated;
    am1.quota_percent = Some(50);
    let mut am2 = make_test_account(ProviderId::muse(), &m2.uuid, "Muse2");
    am2.auth_state = AuthState::Authenticated;
    am2.quota_percent = Some(90);
    let mut ah1 = make_test_account(ProviderId::hark(), &h1.uuid, "Hark1");
    ah1.auth_state = AuthState::Authenticated;
    ah1.quota_percent = Some(20);
    let mut ah2 = make_test_account(ProviderId::hark(), &h2.uuid, "Hark2");
    ah2.auth_state = AuthState::Authenticated;
    ah2.quota_percent = Some(80);

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![am1, am2, ah1, ah2];
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-mutex-1".to_string(),
      name: "互斥测试群".to_string(),
      members: vec![m1.clone(), m2.clone(), h1.clone(), h2.clone()],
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
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);

    // 显式点名 @Muse1 + 同时传 auto_channels=["muse", "hark"]：
    // Muse 渠道与 @Muse1 互斥被过滤；跨渠道的 Hark 自动按最高剩余额度选中 Hark2
    let routed = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-mutex-1",
      "@Muse1 请看下",
      &eligible,
      Some(vec![m2.clone()]),
      Some(vec!["muse".to_string(), "hark".to_string()]),
      10_000,
    )
    .unwrap();
    assert_eq!(routed.len(), 2);
    assert_eq!(routed[0].0, m1);
    assert_eq!(routed[0].2, None);
    assert_eq!(routed[1].0, h2);
    assert_eq!(routed[1].2, Some(ProviderId::hark()));

    // 无正文 @，仅传 target_members=[Muse1] + auto_channels=["muse", "hark"]
    let routed_chip = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-mutex-1",
      "对比这两种实现",
      &eligible,
      Some(vec![m1.clone()]),
      Some(vec!["muse".to_string(), "hark".to_string()]),
      11_000,
    )
    .unwrap();
    assert_eq!(routed_chip.len(), 2);
    assert_eq!(routed_chip[0].0, m1);
    assert_eq!(routed_chip[0].2, None);
    assert_eq!(routed_chip[1].0, h2);
    assert_eq!(routed_chip[1].2, Some(ProviderId::hark()));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn clean_reply_text_and_hark_prompt_adaptation() {
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说\n收到！你好，有什么我可以帮你的吗？"),
      "收到！你好，有什么我可以帮你的吗？"
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini said: Hello there"),
      "Hello there"
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说"),
      ""
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说的是对的，确实如此。"),
      "Gemini 说的是对的，确实如此。"
    );

    assert_eq!(
      SessionManager::adapt_question_for_hark("各位好，收到请回复"),
      "你好，收到请回复"
    );
    assert_eq!(
      SessionManager::adapt_question_for_hark("大家觉得这个方案怎么样"),
      "你觉得这个方案怎么样"
    );
    assert_eq!(
      SessionManager::adapt_question_for_hark("大部分情况不受影响"),
      "大部分情况不受影响"
    );

    let hark_ctx = SessionManager::sanitize_shared_context_for_hark(
      "[本轮结论汇总 · API方案]\n- a@gmail.com: 使用 REST\n- 约束: 低内存",
    );
    assert!(hark_ctx.contains("背景要点（API方案）："));
    assert!(hark_ctx.contains("- 使用 REST"));
    assert!(!hark_ctx.contains("观点1"));
  }

  #[tokio::test]
  async fn page_error_state_tracks_excludes_group_members_and_clears_on_recovery_or_logout() {
    let temp_dir = std::env::temp_dir().join(format!("maam-page-err-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut a1 = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000901",
      "Muse-Err",
    );
    a1.auth_state = AuthState::Authenticated;
    let mut a2 = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000902",
      "Muse-Ok",
    );
    a2.auth_state = AuthState::Authenticated;

    let k1 = AccountKey {
      provider_id: a1.provider_id.clone(),
      uuid: a1.uuid.clone(),
    };
    let k2 = AccountKey {
      provider_id: a2.provider_id.clone(),
      uuid: a2.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![GroupChatRecord {
        id: "g-err-1".to_string(),
        name: "异常状态测试群".to_string(),
        members: vec![k1.clone(), k2.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: String::new(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::Parallel,
        max_relay_hops: 2,
        commander: None,
        thread_bindings: vec![],
        cross_member_context: true,
        allow_relay_return: true,
        max_revisits_per_member: 3,
        task_cards: Vec::new(),
        relay_templates: Vec::new(),
        automation: Default::default(),
        metadata_updated_at_ms: 0,
        messages_cleared_at_ms: 0,
        extra: Default::default(),
      }],
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 42u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      k1.clone(),
      WarmDesktopEntry {
        account_key: k1.clone(),
        view_instance_id: vid,
        webview_label: "wv-err-test".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: k1.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    let snap_err = SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "页面出错，请检查代理或清理重登",
    )
    .expect("should emit snapshot on page error");
    assert_eq!(snap_err.account_errors.len(), 1);
    assert_eq!(snap_err.account_errors[0].uuid, k1.uuid);
    assert_eq!(
      snap_err.account_errors[0].message,
      "页面出错，请检查代理或清理重登"
    );

    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);
    assert_eq!(eligible, vec![(k2.clone(), "Muse-Ok".to_string())]);

    let (snap_recovered, became_auth, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &k1,
      vid,
      None,
      None,
      None,
      None,
      None,
      None,
    );
    assert!(!became_auth);
    let snap_recovered = snap_recovered.expect("should emit snapshot when clearing page error");
    assert!(snap_recovered.account_errors.is_empty());
    assert_eq!(
      SessionManager::collect_group_eligible_members_locked(&locked, 0).len(),
      2
    );

    SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "登录态异常，请退出或清理重登",
    )
    .expect("re-insert page error");
    // First Muse verdict only downgrades to Unknown (pending
    // confirmation); the separated confirmation verdict flips.
    let snap_pending = SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
      .expect("should emit snapshot when downgrading to unknown");
    assert!(snap_pending.account_errors.is_empty());
    assert_eq!(
      snap_pending
        .accounts
        .iter()
        .find(|a| a.uuid == k1.uuid)
        .unwrap()
        .auth_state,
      AuthState::Unknown
    );
    // Simulate the confirmation verdict arriving after the
    // separation window with no intervening verification.
    for acc in locked.store.accounts.iter_mut() {
      if acc.uuid == k1.uuid {
        acc.last_session_verified_at_ms = 1;
      }
    }
    if let Some(streak) = locked.muse_hark_logged_out_streak.get_mut(&k1) {
      streak.first_ms = streak
        .first_ms
        .saturating_sub(MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS + 1_000);
    }
    let snap_logged_out = SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
      .expect("should emit snapshot when transitioning to logged_out");
    assert!(snap_logged_out.account_errors.is_empty());
    assert_eq!(
      snap_logged_out
        .accounts
        .iter()
        .find(|a| a.uuid == k1.uuid)
        .unwrap()
        .auth_state,
      AuthState::LoggedOut
    );

    let _ = SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "二次异常",
    )
    .expect("insert page error while already logged out");
    let snap_still_logged_out =
      SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
        .expect("clearing error on already logged_out account must still emit snapshot");
    assert!(snap_still_logged_out.account_errors.is_empty());

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn soft_identity_upgrades_to_strong_email_and_reverts_placeholder_on_logout() {
    let temp_dir = std::env::temp_dir().join(format!("maam-soft-id-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut acc = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000903",
      "待登录账号",
    );
    acc.auto_alias = true;
    acc.auth_state = AuthState::Unknown;

    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 77u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      key.clone(),
      WarmDesktopEntry {
        account_key: key.clone(),
        view_instance_id: vid,
        webview_label: "wv-soft-test".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    // 1. Soft fallback updates alias to "已登录账号" while keeping auto_alias = true.
    let (snap1, became_auth1, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      Some("已登录账号".to_string()),
      None,
      None,
      None,
      None,
    );
    assert!(became_auth1);
    assert!(snap1.is_some());
    assert_eq!(locked.store.accounts[0].alias, "已登录账号");
    assert!(locked.store.accounts[0].auto_alias);

    // 2. Display name replaces generic "已登录账号" while still keeping auto_alias = true.
    let (snap2, _, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      Some("Alice Meta".to_string()),
      None,
      None,
      None,
      None,
    );
    assert!(snap2.is_some());
    assert_eq!(locked.store.accounts[0].alias, "Alice Meta");
    assert!(locked.store.accounts[0].auto_alias);

    // 3. Strong email overrides soft identity and clears auto_alias.
    let (snap3, _, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      Some("alice@gmail.com".to_string()),
      None,
      None,
      None,
      None,
      None,
    );
    assert!(snap3.is_some());
    assert_eq!(locked.store.accounts[0].alias, "alice@gmail.com");
    assert!(!locked.store.accounts[0].auto_alias);

    // 4. Logout on a soft-fallback placeholder reverts "已登录账号" -> "待登录账号".
    locked.store.accounts[0].alias = "已登录账号".to_string();
    locked.store.accounts[0].auto_alias = true;
    let snap_pending = SessionManager::apply_logged_out_state_locked(&mut locked, &key, vid)
      .expect("first verdict should downgrade to unknown");
    assert_eq!(snap_pending.accounts[0].auth_state, AuthState::Unknown);
    assert_eq!(snap_pending.accounts[0].alias, "已登录账号");
    locked.store.accounts[0].last_session_verified_at_ms = 1;
    if let Some(streak) = locked.muse_hark_logged_out_streak.get_mut(&key) {
      streak.first_ms = streak
        .first_ms
        .saturating_sub(MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS + 1_000);
    }
    let snap_out = SessionManager::apply_logged_out_state_locked(&mut locked, &key, vid)
      .expect("logout should emit snapshot");
    let out_acc = &snap_out.accounts[0];
    assert_eq!(out_acc.auth_state, AuthState::LoggedOut);
    assert_eq!(out_acc.alias, "待登录账号");
    assert!(out_acc.auto_alias);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn format_notification_preview_truncates_and_handles_media() {
    assert_eq!(
      SessionManager::format_notification_preview("  第一行\n\n第二行  ", false, false),
      "第一行 第二行"
    );
    assert_eq!(
      SessionManager::format_notification_preview("   ", true, false),
      "[收到图片/附件回复]"
    );
    let long = "啊".repeat(90);
    let out = SessionManager::format_notification_preview(&long, false, false);
    assert_eq!(out.chars().count(), 81);
    assert!(out.ends_with('…'));
  }

  #[cfg(desktop)]
  #[test]
  fn popup_url_helpers_unwrap_shims_titles_and_downloads() {
    let shim = Url::parse(
      "https://l.meta.ai/?u=https%3A%2F%2Fexample.com%2Freport.zip&e=abc",
    )
    .unwrap();
    let unwrapped = SessionManager::unwrap_link_shim_url(&shim).unwrap();
    assert_eq!(unwrapped.as_str(), "https://example.com/report.zip");

    let regular = Url::parse("https://muse.ai/chat/123").unwrap();
    assert!(SessionManager::unwrap_link_shim_url(&regular).is_none());

    assert_eq!(SessionManager::format_popup_title(&shim), "l.meta.ai");
    assert_eq!(
      SessionManager::format_popup_title(&Url::parse("https://accounts.google.com/o/oauth2").unwrap()),
      "登录认证 · accounts.google.com"
    );
    assert_eq!(
      SessionManager::format_popup_title(&Url::parse("https://muse.ai/login").unwrap()),
      "登录认证 · muse.ai"
    );

    assert!(SessionManager::is_probable_download_url(
      &Url::parse("https://cdn.example.com/files/doc.pdf").unwrap()
    ));
    assert!(SessionManager::is_probable_download_url(
      &Url::parse("https://bucket.example.com/obj?response-content-disposition=attachment").unwrap()
    ));
    assert!(SessionManager::is_probable_download_url(
      &Url::parse("https://s3.example.com/obj?X-Amz-Signature=deadbeef").unwrap()
    ));
    assert!(!SessionManager::is_probable_download_url(
      &Url::parse("https://example.com/docs/overview").unwrap()
    ));
  }

  #[test]
  fn auth_updated_timestamp_prevents_stale_overwrite() {
    // Old cookie must not overwrite a newer local login.
    assert!(!SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      2_000_000,
      1_500_000
    ));
    // Newer incoming replaces older local.
    assert!(SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      2_000_000,
      2_500_000
    ));
    // Equal timestamps are not newer: keep local (anti ping-pong).
    assert!(!SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      2_000_000,
      2_000_000
    ));
    // Incoming ts=0 (old client) never overwrites a live local login,
    // even when local ts is also 0.
    assert!(!SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      2_000_000,
      0
    ));
    assert!(!SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      0,
      0
    ));
    // Recovery: local not authenticated accepts anything, incl. ts=0.
    assert!(SessionManager::should_accept_synced_cookie(
      &AuthState::LoggedOut,
      2_000_000,
      1_500_000
    ));
    assert!(SessionManager::should_accept_synced_cookie(
      &AuthState::Unknown,
      0,
      0
    ));
  }

  #[test]
  fn gemini_rotation_stamp_lets_equal_stamp_green_receiver_accept() {
    // Sender and receiver both green at stamp 2_000_000; the
    // sender rotates TS/OSID and write-back advances its stamp
    // strictly past the previous one even within the same ms.
    let stamp = SessionManager::gemini_rotation_sync_stamp(
      &AuthState::Authenticated,
      false,
      true,
      2_000_000,
      2_000_000,
    )
    .unwrap();
    assert_eq!(stamp, 2_000_001);
    assert!(SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      2_000_000,
      stamp
    ));
    // The pre-rotation (old) cookie at the equal/older stamp
    // still never overwrites the receiver's newer login.
    assert!(!SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      stamp,
      2_000_000
    ));
    assert!(!SessionManager::should_accept_synced_cookie(
      &AuthState::Authenticated,
      stamp,
      stamp
    ));
    // Write-back never greens/downgrades: only an already-green,
    // non-mismatch account with a live rotation advances.
    for state in [AuthState::Unknown, AuthState::LoggedOut] {
      assert_eq!(
        SessionManager::gemini_rotation_sync_stamp(&state, false, true, 1, 2),
        None
      );
    }
    assert_eq!(
      SessionManager::gemini_rotation_sync_stamp(
        &AuthState::Authenticated,
        true,
        true,
        1,
        2
      ),
      None
    );
    assert_eq!(
      SessionManager::gemini_rotation_sync_stamp(
        &AuthState::Authenticated,
        false,
        false,
        1,
        2
      ),
      None
    );
  }

  #[test]
  fn sync_reload_only_for_critical_cookie_or_auth_transition() {
    let spec = |name: &str, value: &str, domain: &str| platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    };
    // Gemini: 1PSIDTS/OSID rotation under a stable 1PSID is
    // ordinary rotation -- critical hash unchanged, no reload.
    let gemini = ProviderId::gemini();
    let before = vec![
      spec("__Secure-1PSID", "psid", ".google.com"),
      spec("__Secure-1PSIDTS", "ts1", ".google.com"),
      spec("OSID", "osid1", ".google.com"),
    ];
    let rotated = vec![
      spec("__Secure-1PSID", "psid", ".google.com"),
      spec("__Secure-1PSIDTS", "ts2", ".google.com"),
      spec("OSID", "osid2", ".google.com"),
    ];
    let relogin = vec![
      spec("__Secure-1PSID", "psid-new", ".google.com"),
      spec("__Secure-1PSIDTS", "ts2", ".google.com"),
    ];
    let crit_before = SessionManager::critical_cookie_hash(&gemini, &before);
    assert!(!crit_before.is_empty());
    assert_eq!(
      crit_before,
      SessionManager::critical_cookie_hash(&gemini, &rotated)
    );
    assert_ne!(
      crit_before,
      SessionManager::critical_cookie_hash(&gemini, &relogin)
    );
    // Full hash still changes on rotation (profile write path),
    // but reload eligibility does not.
    assert_ne!(
      SessionManager::synced_cookie_content_hash(&before),
      SessionManager::synced_cookie_content_hash(&rotated)
    );
    assert!(!SessionManager::sync_reload_eligible(
      &crit_before,
      &SessionManager::critical_cookie_hash(&gemini, &rotated),
      &AuthState::Authenticated,
      &AuthState::Authenticated,
      false,
    ));
    assert!(SessionManager::sync_reload_eligible(
      &crit_before,
      &SessionManager::critical_cookie_hash(&gemini, &relogin),
      &AuthState::Authenticated,
      &AuthState::Authenticated,
      false,
    ));
    // Auth transition qualifies even with identical critical set.
    assert!(SessionManager::sync_reload_eligible(
      &crit_before,
      &crit_before,
      &AuthState::LoggedOut,
      &AuthState::Authenticated,
      false,
    ));
    // Legacy row (no critical hash): stable authenticated
    // session is rotation; recovery from logged-out qualifies.
    assert!(!SessionManager::sync_reload_eligible(
      "",
      &crit_before,
      &AuthState::Authenticated,
      &AuthState::Authenticated,
      false,
    ));
    assert!(SessionManager::sync_reload_eligible(
      "",
      &crit_before,
      &AuthState::Unknown,
      &AuthState::Authenticated,
      false,
    ));
    // Dot credential replacement always qualifies.
    assert!(SessionManager::sync_reload_eligible(
      &crit_before,
      &crit_before,
      &AuthState::Authenticated,
      &AuthState::Authenticated,
      true,
    ));
    // Claude/ChatGPT critical names; cf_clearance never critical.
    assert!(SessionManager::is_critical_login_cookie_name(
      &ProviderId::claude(),
      "sessionKey"
    ));
    assert!(SessionManager::is_critical_login_cookie_name(
      &ProviderId::chatgpt(),
      "__Secure-next-auth.session-token.0"
    ));
    assert!(!SessionManager::is_critical_login_cookie_name(
      &ProviderId::chatgpt(),
      "cf_clearance"
    ));
    assert!(!SessionManager::is_critical_login_cookie_name(
      &ProviderId::gemini(),
      "__Secure-1PSIDTS"
    ));
    // Combined stored hash: full part drives skip-rewrite.
    assert!(SessionManager::synced_cookie_unchanged("full:crit", "full"));
    assert!(!SessionManager::synced_cookie_unchanged("full:crit", "other"));
    assert_eq!(SessionManager::stored_critical_cookie_hash("full:crit"), "crit");
    assert_eq!(SessionManager::stored_critical_cookie_hash("full"), "");
  }

  #[test]
  fn sync_reload_coalesce_blocked_and_debounce_decisions() {
    // 30s after last in a burst, capped 60s after first.
    assert_eq!(SessionManager::sync_reload_due_ms(0, 0), 30_000);
    assert_eq!(SessionManager::sync_reload_due_ms(0, 10_000), 40_000);
    assert_eq!(SessionManager::sync_reload_due_ms(0, 50_000), 60_000);
    assert_eq!(SessionManager::sync_reload_due_ms(100_000, 100_000), 130_000);
    // On-stage + focused blocks; unfocused + idle + not
    // generating allows; generating/extra/recent always block.
    assert!(SessionManager::sync_reload_blocked(
      true, true, false, false, 0, 1_000_000
    ));
    assert!(!SessionManager::sync_reload_blocked(
      true, false, false, false, 0, 1_000_000
    ));
    assert!(SessionManager::sync_reload_blocked(
      true, false, false, true, 0, 1_000_000
    ));
    assert!(SessionManager::sync_reload_blocked(
      false, false, true, false, 0, 1_000_000
    ));
    assert!(SessionManager::sync_reload_blocked(
      true, false, false, false, 970_000, 1_000_000
    ));
    assert!(!SessionManager::sync_reload_blocked(
      true, false, false, false, 900_000, 1_000_000
    ));
    // snapshot_updated debounce: only latest, never while running.
    assert!(SessionManager::snapshot_pull_should_fire(3, 3, false));
    assert!(!SessionManager::snapshot_pull_should_fire(2, 3, false));
    assert!(!SessionManager::snapshot_pull_should_fire(3, 3, true));
    // Finite rebuild recovery.
    assert!(SessionManager::rebuild_retry_allowed(0));
    assert!(SessionManager::rebuild_retry_allowed(2));
    assert!(!SessionManager::rebuild_retry_allowed(3));
  }

  #[tokio::test]
  async fn sync_session_pin_stashes_until_leave() {
    let temp_dir =
      std::env::temp_dir().join(format!("maam-sync-pin-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mut acc = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000777",
      "pin@example.com",
    );
    acc.auth_state = AuthState::Authenticated;
    acc.lightweight_chat = false;
    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };
    let initial = make_test_store(vec![acc]);
    save_store_atomic(&temp_dir.join("accounts.json"), &initial).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let mut locked = mgr.inner.lock().await;
    locked.active_slot = Some(ActiveSessionSlot {
      account_key: key.clone(),
      view_instance_id: 7,
      switch_seq: 1,
      committed: true,
    });
    let pin = Some((
      key.clone(),
      false,
      0,
      AuthState::Authenticated,
    ));
    // Sync flips mode + auth: presentation stays pinned, stash holds merged.
    locked.store.accounts[0].lightweight_chat = true;
    locked.store.accounts[0].mode_updated_at_ms = 500;
    locked.store.accounts[0].auth_state = AuthState::LoggedOut;
    SessionManager::stash_active_sync_session_locked(&mut locked, &pin);
    assert!(!locked.store.accounts[0].lightweight_chat);
    assert_eq!(locked.store.accounts[0].auth_state, AuthState::Authenticated);
    let pending = locked.sync_pending_session.get(&key).expect("stash");
    assert!(pending.lightweight_chat);
    assert_eq!(pending.auth_state, AuthState::LoggedOut);
    // Leaving applies the stash.
    assert!(SessionManager::apply_pending_sync_session_locked(
      &mut locked, &key
    ));
    assert!(locked.store.accounts[0].lightweight_chat);
    assert_eq!(locked.store.accounts[0].mode_updated_at_ms, 500);
    assert_eq!(locked.store.accounts[0].auth_state, AuthState::LoggedOut);
    assert!(locked.sync_pending_session.is_empty());
    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn synced_cookie_hash_dedupes_identical_content() {
    let spec = |name: &str, value: &str| platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: ".muse.ai".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: Some(7_776_000),
    };
    let a = vec![spec("session", "v1"), spec("other", "v2")];
    let reordered = vec![spec("other", "v2"), spec("session", "v1")];
    let changed = vec![spec("session", "v9"), spec("other", "v2")];
    assert_eq!(
      SessionManager::synced_cookie_content_hash(&a),
      SessionManager::synced_cookie_content_hash(&reordered)
    );
    assert_ne!(
      SessionManager::synced_cookie_content_hash(&a),
      SessionManager::synced_cookie_content_hash(&changed)
    );
  }

  #[tokio::test]
  async fn synced_cookie_recovery_suppresses_pingpong_push() {
    let temp_dir = std::env::temp_dir().join(format!("maam-sync-pingpong-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut acc = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000988",
      "sync@example.com",
    );
    acc.auth_state = AuthState::Unknown;
    acc.auth_updated_at_ms = 1_234_567;
    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 88u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      key.clone(),
      WarmDesktopEntry {
        account_key: key.clone(),
        view_instance_id: vid,
        webview_label: "wv-pingpong".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }
    locked.recent_synced_cookie_keys.insert(key.clone(), now_ms());

    let (_, became_auth, _, _, should_push_auth) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      None,
      None,
      None,
      None,
      None,
    );
    assert!(became_auth);
    assert!(!should_push_auth);
    assert_eq!(locked.store.accounts[0].auth_updated_at_ms, 1_234_567);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn cue_multi_roles_in_group_and_commander_default_dispatch() {
    let temp_dir = std::env::temp_dir().join(format!("maam-cue-cmd-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let mut cue_acc = make_test_account(ProviderId::cue(), "00000000-0000-4000-8000-000000000801", "Cue号");
    cue_acc.auth_state = AuthState::Authenticated;
    cue_acc.cue_agents = vec![
      crate::storage::CueAgentProfile {
        agent_uid: "r_arch".to_string(),
        session_uid: "s_arch".to_string(),
        name: "架构师".to_string(),
        description: None,
        avatar_url: None,
        is_manus: false,
        is_custom: true,
        role_prompt: Some("负责方案拆解".to_string()),
      },
      crate::storage::CueAgentProfile {
        agent_uid: "r_qa".to_string(),
        session_uid: "s_qa".to_string(),
        name: "测试官".to_string(),
        description: None,
        avatar_url: None,
        is_manus: false,
        is_custom: true,
        role_prompt: Some("负责测试用例".to_string()),
      },
    ];
    let k_arch = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: format_cue_role_uuid(&cue_acc.uuid, "r_arch"),
    };
    let k_qa = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: format_cue_role_uuid(&cue_acc.uuid, "r_qa"),
    };

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts.push(cue_acc);
    let normalized = SessionManager::normalize_group_members(
      &locked,
      vec![k_arch.clone(), k_qa.clone()],
      None,
    )
    .expect("two cue roles from same account should normalize");
    assert_eq!(normalized.len(), 2);

    locked.store.group_chats.push(GroupChatRecord {
      id: "g-cmd-1".to_string(),
      name: "Cue多角色指挥群".to_string(),
      members: vec![k_arch.clone(), k_qa.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Commander,
      max_relay_hops: 2,
      commander: Some(k_arch.clone()),
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    });

    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);
    assert_eq!(eligible.len(), 2);
    assert_eq!(eligible[0].1, "架构师·Cue号");
    assert_eq!(eligible[1].1, "测试官·Cue号");

    let routed = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-cmd-1",
      "帮我设计登录模块并补充测试",
      &eligible,
      None,
      None,
      100,
    )
    .expect("commander default routing should succeed");
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0].0, k_arch);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn ai_note_actions_create_append_confirm_and_undo() {
    let mut store = AccountsStoreFile::default();
    store.settings.ai_note_access_enabled = true;

    let reply_1 = r#"
```note_action
[
  {"action":"create","title":"项目进度","content":"已完成架构设计","tags":["设计"]},
  {"action":"append","title":"项目进度","content":"补充安全策略"},
  {"action":"read","title":"项目进度"}
]
```
"#;
    let parsed_1 = note_agent::parse_note_actions(reply_1);
    let (recs_1, reads_1, mutated_1) =
      SessionManager::apply_parsed_note_actions_locked(&mut store, parsed_1, "AI 单聊", true);
    assert!(mutated_1);
    assert_eq!(recs_1.len(), 3);
    assert_eq!(recs_1[0].status, AiNoteActionStatus::Executed);
    assert_eq!(recs_1[1].status, AiNoteActionStatus::Executed);
    assert_eq!(recs_1[2].kind, AiNoteActionKind::Read);
    assert_eq!(reads_1.len(), 1);
    assert_eq!(store.notes.len(), 1);
    let note_id = store.notes[0].id.clone();
    assert!(store.notes[0].content.contains("已完成架构设计"));
    assert!(store.notes[0].content.contains("补充安全策略"));

    let reply_2 = format!(
      "```note_action\n{{\"action\":\"replace\",\"noteId\":\"{note_id}\",\"content\":\"全新覆盖正文\"}}\n```\n```note_action\n{{\"action\":\"delete\",\"noteId\":\"{note_id}\"}}\n```"
    );
    let parsed_2 = note_agent::parse_note_actions(&reply_2);
    let (recs_2, reads_2, mutated_2) =
      SessionManager::apply_parsed_note_actions_locked(&mut store, parsed_2, "群聊", true);
    assert!(!mutated_2);
    assert!(reads_2.is_empty());
    assert_eq!(recs_2.len(), 2);
    assert_eq!(recs_2[0].status, AiNoteActionStatus::PendingApproval);
    assert_eq!(recs_2[1].status, AiNoteActionStatus::PendingApproval);

    let mut all_actions = recs_1;
    all_actions.extend(recs_2);
    let append_action_id = all_actions[1].id.clone();
    let replace_action_id = all_actions[3].id.clone();
    let delete_action_id = all_actions[4].id.clone();

    store.group_chats.push(GroupChatRecord {
      id: "g-note-test".to_string(),
      name: "笔记测试群".to_string(),
      members: Vec::new(),
      created_at_ms: 1,
      messages: vec![GroupChatMessage {
        id: "m-note-1".to_string(),
        role: "assistant".to_string(),
        sender: None,
        sender_name: "测试AI".to_string(),
        content: "已处理".to_string(),
        created_at_ms: 2,
        status: GroupReplyStatus::Done,
        targets: Vec::new(),
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        remote_id: None,
        remote_ids: Vec::new(),
        note_actions: all_actions,
        reply_to_id: None,
        task: None,
        extra: Default::default(),
      }],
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
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    });

    // 撤销 append 恢复原文
    SessionManager::undo_ai_note_action_locked(
      &mut store,
      "group",
      "g-note-test",
      "m-note-1",
      &append_action_id,
    )
    .expect("undo append should succeed");
    assert_eq!(store.notes[0].content, "已完成架构设计");

    // 确认 replace -> 正文改写 -> 撤销恢复
    assert!(
      SessionManager::resolve_ai_note_action_locked(
        &mut store,
        "group",
        "g-note-test",
        "m-note-1",
        &replace_action_id,
        true,
      )
      .expect("approve replace should succeed")
    );
    assert_eq!(store.notes[0].content, "全新覆盖正文");
    SessionManager::undo_ai_note_action_locked(
      &mut store,
      "group",
      "g-note-test",
      "m-note-1",
      &replace_action_id,
    )
    .expect("undo replace should succeed");
    assert_eq!(store.notes[0].content, "已完成架构设计");

    // 确认 delete -> 笔记移除 -> 撤销恢复
    assert!(
      SessionManager::resolve_ai_note_action_locked(
        &mut store,
        "group",
        "g-note-test",
        "m-note-1",
        &delete_action_id,
        true,
      )
      .expect("approve delete should succeed")
    );
    assert!(store.notes.is_empty());
    SessionManager::undo_ai_note_action_locked(
      &mut store,
      "group",
      "g-note-test",
      "m-note-1",
      &delete_action_id,
    )
    .expect("undo delete should restore note");
    assert_eq!(store.notes.len(), 1);
    assert_eq!(store.notes[0].title, "项目进度");
  }

  #[test]
  fn auto_approve_protocol_handles_multilingual_upload_and_blocks_danger() {
    let make_req = |summary: &str, hint: Option<&str>, secret_decision: bool| DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-1".to_string(),
      conversation_id: None,
      dispatch_id: None,
      display_hint: hint.map(ToString::to_string),
      message_revision: Some(1),
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: summary.to_string(),
      options: vec![
        DirectApprovalOption {
          label: "Allow".to_string(),
          decision: if secret_decision {
            r#"{"approved":true,"secretId":"sec_1"}"#.to_string()
          } else {
            "allow_once".to_string()
          },
          destructive: false,
        },
        DirectApprovalOption {
          label: "Deny".to_string(),
          decision: "deny".to_string(),
          destructive: true,
        },
      ],
    };

    for summary in [
      "Allow Muse to share information with upload.gofile.io?",
      "upload.gofile.io への情報共有を Muse に許可しますか？",
      "Izinkan Muse membagikan informasi dengan upload.gofile.io?",
    ] {
      let req = make_req(summary, Some("tool_consent | upload_file"), false);
      assert_eq!(
        pick_protocol_auto_approve_decision(&ProviderId::muse(), &req).as_deref(),
        Some("allow_once"),
        "expected safe multilingual approval to pass: {summary}"
      );
    }

    for (summary, hint, sec) in [
      ("Delete this file permanently", None, false),
      ("Proceed with payment checkout", None, false),
      ("Enter account password to continue", None, false),
      ("Fill saved card", Some("card_fill"), false),
      ("Use saved credential", Some("credential"), true),
    ] {
      let req = make_req(summary, hint, sec);
      assert_eq!(
        pick_protocol_auto_approve_decision(&ProviderId::muse(), &req),
        None,
        "expected dangerous approval to be blocked: {summary}"
      );
    }

    let mut ext_req = make_req("Allow Muse to fetch tool schema", Some("tool_consent"), false);
    ext_req.options = vec![
      DirectApprovalOption {
        label: "Approve".to_string(),
        decision: "approve_once".to_string(),
        destructive: false,
      },
      DirectApprovalOption {
        label: "Deny".to_string(),
        decision: "deny".to_string(),
        destructive: true,
      },
    ];
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::muse(), &ext_req).as_deref(),
      Some("approve_once")
    );

    let mut perm_req = make_req("Allow Muse to access github.com", Some("egress"), false);
    perm_req.options = vec![
      DirectApprovalOption {
        label: "仅允许当前".to_string(),
        decision: "allow_once".to_string(),
        destructive: false,
      },
      DirectApprovalOption {
        label: "永久允许".to_string(),
        decision: "allow_always".to_string(),
        destructive: false,
      },
      DirectApprovalOption {
        label: "拒绝".to_string(),
        decision: "deny".to_string(),
        destructive: true,
      },
    ];
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::muse(), &perm_req).as_deref(),
      Some("allow_always")
    );
  }

  #[test]
  fn media_cookie_origin_guard_and_cache_prune() {
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::cue(),
      "https://api.manus.im/files/1.png"
    ));
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "https://muse.ai/fs/raw/out.pdf"
    ));
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::dot(),
      "https://sub.chatgpt.com/backend-api/file"
    ));
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::hark(),
      "https://cdn.hark.com/files/a.png"
    ));
    // 跨服务 Cookie 不得发送
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "https://api.manus.im/files/1.png"
    ));
    // 明文 HTTP 与内网地址不得发送 Cookie / 请求
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "http://muse.ai/fs/raw/out.pdf"
    ));
    assert!(!crate::protocol_client::is_safe_public_url(
      "http://127.0.0.1:8080/secret",
      false
    ));
    assert!(!crate::protocol_client::is_safe_public_url(
      "http://localhost./api",
      false
    ));
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::cue(),
      "https://s3.amazonaws.com/bucket/presigned.png?X-Amz-Signature=abc"
    ));
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::cue(),
      "https://evil-manus.im/leak.png"
    ));
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "ftp://muse.ai/a.png"
    ));

    let temp_dir = std::env::temp_dir().join(format!("maam-prune-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("create prune dir");
    for i in 0..410 {
      let p = temp_dir.join(format!("old_{i}.bin"));
      std::fs::write(&p, b"x").expect("write test cache file");
    }
    // Fresh files within 10 minutes are preserved intentionally; verify prune runs without error
    SessionManager::prune_media_cache_dir(&temp_dir);
    assert_eq!(
      std::fs::read_dir(&temp_dir).expect("read_dir").count(),
      410
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[cfg(desktop)]
  #[test]
  fn extract_and_cache_local_markdown_media_handles_common_formats() {
    let base_dir = std::env::temp_dir().join(format!("maam-local-media-{}", Uuid::new_v4()));
    let src_dir = base_dir.join("src");
    let app_dir = base_dir.join("app");
    std::fs::create_dir_all(&src_dir).expect("create src dir");
    std::fs::create_dir_all(&app_dir).expect("create app dir");

    let png_p = src_dir.join("home.png");
    let pdf_p = src_dir.join("report.pdf");
    let mp4_p = src_dir.join("demo.mp4");
    let zip_p = src_dir.join("bundle.zip");
    std::fs::write(&png_p, b"\x89PNG\r\n\x1a\n").expect("write png");
    std::fs::write(&pdf_p, b"%PDF-1.4\n").expect("write pdf");
    std::fs::write(&mp4_p, b"ftypmp42").expect("write mp4");
    std::fs::write(&zip_p, b"PK\x03\x04").expect("write zip");

    let md = format!(
      "![首页]({})\n[报告](file://{})\n![视频]({})\n[压缩包]({})\n[官网](https://example.com)",
      png_p.display(),
      pdf_p.display(),
      mp4_p.display(),
      zip_p.display()
    );
    let (cleaned, media) = SessionManager::extract_and_cache_local_markdown_media(&app_dir, &md);
    assert_eq!(media.len(), 4);
    assert_eq!(media[0].kind, "image");
    assert!(media[0].url.starts_with("data:image/png;base64,"));
    assert_eq!(media[1].kind, "document");
    assert_eq!(media[2].kind, "video");
    assert_eq!(media[3].kind, "file");
    assert!(cleaned.contains("https://example.com"));
    assert!(!cleaned.contains(&png_p.to_string_lossy().to_string()));
    assert!(cleaned.contains("报告"));
    assert!(cleaned.contains("压缩包"));

    let _ = std::fs::remove_dir_all(&base_dir);
  }

  #[tokio::test]
  async fn group_parallel_cross_member_context_mention_full_and_quote() {
    let temp_dir = std::env::temp_dir().join(format!("maam-cross-ctx-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut a_muse = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000701",
      "Muse1",
    );
    a_muse.auth_state = AuthState::Authenticated;
    let mut a_mail = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000702",
      "alice@example.com",
    );
    a_mail.auth_state = AuthState::Authenticated;
    let mut a_hark = make_test_account(
      ProviderId::hark(),
      "00000000-0000-4000-8000-000000000703",
      "Hark1",
    );
    a_hark.auth_state = AuthState::Authenticated;

    let k_muse = AccountKey {
      provider_id: a_muse.provider_id.clone(),
      uuid: a_muse.uuid.clone(),
    };
    let k_mail = AccountKey {
      provider_id: a_mail.provider_id.clone(),
      uuid: a_mail.uuid.clone(),
    };
    let k_hark = AccountKey {
      provider_id: a_hark.provider_id.clone(),
      uuid: a_hark.uuid.clone(),
    };

    let long_muse_reply = format!("{}结尾关键结论-M701", "方案细节".repeat(160));
    assert!(long_muse_reply.chars().count() > 600);

    let group_id = "grp-cross-1".to_string();
    let group = GroupChatRecord {
      id: group_id.clone(),
      name: "并行互看测试群".to_string(),
      members: vec![k_muse.clone(), k_mail.clone(), k_hark.clone()],
      created_at_ms: 100,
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
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      messages: vec![
        GroupChatMessage {
          id: "u1".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "给出实现方案".to_string(),
          created_at_ms: 100,
          status: GroupReplyStatus::Done,
          targets: vec![k_muse.clone()],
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
        },
        GroupChatMessage {
          id: "m1-muse".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_muse.clone()),
          sender_name: "Muse1".to_string(),
          content: long_muse_reply.clone(),
          created_at_ms: 101,
          status: GroupReplyStatus::Done,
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
        },
        GroupChatMessage {
          id: "m2-mail".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_mail.clone()),
          sender_name: "alice@example.com".to_string(),
          content: "邮箱成员建议补充超时重试".to_string(),
          created_at_ms: 102,
          status: GroupReplyStatus::Done,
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
        },
        GroupChatMessage {
          id: "u2-ask".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "@Hark1 请看下".to_string(),
          created_at_ms: 103,
          status: GroupReplyStatus::Done,
          targets: vec![k_hark.clone()],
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
        },
        GroupChatMessage {
          id: "a2-hark".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_hark.clone()),
          sender_name: "Hark1".to_string(),
          content: String::new(),
          created_at_ms: 104,
          status: GroupReplyStatus::Queued,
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
        },
      ],
      extra: Default::default(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a_muse, a_mail, a_hark],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![group],
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());

    let (_, _, p_delta, fp_delta, delivered_ids) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 请看下", None, 0)
      .await
      .unwrap();
    assert!(p_delta.contains("群内其他成员最近回复："));
    assert!(p_delta.contains("- Muse1: "));
    assert!(p_delta.contains("- alice: 邮箱成员建议补充超时重试"));
    assert!(!p_delta.contains("@example.com"));

    let (_, _, p_mention, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k_hark,
        1,
        "a2-hark",
        "u2-ask",
        "@Hark1 Muse1 说的合理吗",
        None,
        0,
      )
      .await
      .unwrap();
    assert!(p_mention.contains("Muse1 刚才的回复："));
    assert!(p_mention.contains("结尾关键结论-M701"));
    assert!(!p_mention.contains("- Muse1: "));
    assert!(p_mention.contains("- alice: 邮箱成员建议补充超时重试"));

    {
      let mut locked = mgr.inner.lock().await;
      locked
        .group_context_synced
        .insert((group_id.clone(), k_hark.clone()), (1, fp_delta));
      locked
        .group_member_context_ids
        .insert((group_id.clone(), k_hark.clone()), delivered_ids.into_iter().collect());
    }
    let (_, _, p_seen, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 继续", None, 0)
      .await
      .unwrap();
    assert_eq!(p_seen, "继续");

    mgr
      .update_group_workflow(group_id.clone(), GroupWorkflowMode::Parallel, 2, None, Some(false), None, None)
      .await
      .unwrap();
    {
      let mut locked = mgr.inner.lock().await;
      locked.group_member_context_ids.clear();
    }
    let (_, _, p_closed, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 Muse1 说的合理吗", None, 0)
      .await
      .unwrap();
    assert_eq!(p_closed, "Muse1 说的合理吗");

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats[0]
        .messages
        .iter_mut()
        .find(|m| m.id == "u2-ask")
        .unwrap()
        .reply_to_id = Some("m1-muse".to_string());
    }
    let (_, _, p_quote, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 评价一下", None, 0)
      .await
      .unwrap();
    assert!(p_quote.contains("引用内容（Muse1）："));
    assert!(p_quote.contains("结尾关键结论-M701"));
    assert!(!p_quote.contains("alice"));

    mgr
      .update_group_workflow(group_id.clone(), GroupWorkflowMode::Parallel, 2, None, Some(true), None, None)
      .await
      .unwrap();
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats[0].messages.clear();
      locked.group_context_synced.clear();
      locked.group_member_context_ids.clear();
    }
    let (_, _, p_first_round, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_muse, 1, "a1-first", "u1-first", "首轮提问正文", None, 0)
      .await
      .unwrap();
    assert!(p_first_round.contains("[多方讨论背景] 讨论主题：并行互看测试群"));
    assert!(p_first_round.contains("同组其他参与方：alice、Hark1"));
    assert!(!p_first_round.contains("@example.com"));
    assert!(p_first_round.contains("问题：\n首轮提问正文"));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn a2a_template_return_rewind_and_deliverable_forwarding() {
    let grok = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "grok-1".into(),
    };
    let claude = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "claude-1".into(),
    };
    let chatgpt = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: "chatgpt-1".into(),
    };
    let steps = vec![
      GroupRelayTemplateStep {
        member: grok.clone(),
        stage_prompt: "整理今日热点".into(),
        expected_deliverable: "热点清单".into(),
      },
      GroupRelayTemplateStep {
        member: claude.clone(),
        stage_prompt: "根据热点写帖子".into(),
        expected_deliverable: "帖子文案".into(),
      },
      GroupRelayTemplateStep {
        member: chatgpt.clone(),
        stage_prompt: "生成配图".into(),
        expected_deliverable: "配图文件".into(),
      },
      GroupRelayTemplateStep {
        member: grok.clone(),
        stage_prompt: "最终审查并发布".into(),
        expected_deliverable: "发布链接".into(),
      },
    ];

    assert_eq!(
      SessionManager::resolve_template_step_on_explicit_handoff(&steps, 1, &grok),
      Some(0)
    );
    assert_eq!(
      SessionManager::resolve_template_step_on_explicit_handoff(&steps, 0, &claude),
      Some(1)
    );
    assert_eq!(
      SessionManager::resolve_template_step_on_explicit_handoff(&steps, 2, &grok),
      Some(3)
    );

    let deliverables = vec![
      TaskDeliverable {
        id: "d1".into(),
        kind: "image".into(),
        label: "图片 1".into(),
        path_or_url: "/tmp/poster.png".into(),
        from_member: Some(chatgpt.clone()),
        from_name: "ChatGPT".into(),
        created_at_ms: 1000,
      },
      TaskDeliverable {
        id: "d2".into(),
        kind: "url".into(),
        label: "https://example.com/ref".into(),
        path_or_url: "https://example.com/ref".into(),
        from_member: Some(chatgpt),
        from_name: "ChatGPT".into(),
        created_at_ms: 1001,
      },
    ];
    let prompt = SessionManager::build_a2a_relay_prompt("ChatGPT", "配图已生成", &deliverables);
    assert!(prompt.contains("[上一跳交付物]"));
    assert!(prompt.contains("[image] 图片 1: /tmp/poster.png"));
    assert!(prompt.contains("[url] https://example.com/ref"));
  }

  #[test]
  fn a2a_bracketed_mentions_and_pingpong_circuit_breaker() {
    let cathy = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "cathy-1".into(),
    };
    let vid2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "vid2-1".into(),
    };
    let members = vec![
      (cathy.clone(), "Cathy".to_string()),
      (vid2.clone(), "视频二号".to_string()),
    ];

    // @「成员名」强边界解析与剥离
    let (all_b, hits) = SessionManager::parse_at_mentions(
      "@「Cathy」 收到，待复检 @「视频二号」",
      &members,
    );
    assert!(!all_b);
    assert_eq!(hits, vec![cathy.clone(), vid2.clone()]);

    let (all_kw, _) = SessionManager::parse_at_mentions("@「全体成员」 请同步进展", &members);
    assert!(all_kw);

    let stripped = SessionManager::strip_routing_mentions(
      "@「Cathy」 收到，W12/W16/W20 r3版在位待帧检记下了。不重复生成，等复检结果。请回复@我。",
      &members,
    );
    assert!(!stripped.contains("Cathy"));

    // 规则 A：Cathy -> 视频二号 后，视频二号仅回确认收到又 @Cathy 应触发熔断
    let ack_reply = "@「Cathy」 收到，W12/W16/W20 r3版在位待帧检记下了。不重复生成，等复检结果。请回复@我。";
    assert!(SessionManager::is_low_entropy_ack_reply(ack_reply, &[], &members));
    let chain_prev = vec![(&cathy, "请检查 W12/W16/W20", 1usize)];
    let br_a = SessionManager::should_circuit_break_a2a_pingpong(
      &chain_prev,
      &vid2,
      ack_reply,
      &[],
      &cathy,
      &members,
    );
    assert!(br_a.is_some());

    // 附带明确修改动作或交付物时不应熔断
    let real_reply = "@「Cathy」 第2镜头有侧脸缺陷，请重做并调整构图";
    assert!(!SessionManager::is_low_entropy_ack_reply(real_reply, &[], &members));
    assert!(SessionManager::should_circuit_break_a2a_pingpong(
      &chain_prev,
      &vid2,
      real_reply,
      &[],
      &cathy,
      &members,
    ).is_none());

    // 规则 B：连续 3 跳无交付物短回复往返触发熔断
    let pingpong_hist = vec![
      (&vid2, "请查收", 0usize),
      (&cathy, "三窗待复检", 0usize),
    ];
    let br_b = SessionManager::should_circuit_break_a2a_pingpong(
      &pingpong_hist,
      &vid2,
      "@「Cathy」 正在等待中",
      &[],
      &cathy,
      &members,
    );
    assert!(br_b.is_some());
  }

  #[test]
  fn webview_scripts_throttle_and_lazy_watchers_are_guarded() {
    #[cfg(desktop)]
    {
      assert!(BACKGROUND_RAF_INIT_JS.contains("needsBackgroundRaf"));
      assert!(!BACKGROUND_RAF_INIT_JS.contains("}, 32);"));
      assert!(IDENTITY_PROBE_JS.contains("getBodyText"));
      assert!(IDENTITY_PROBE_JS.contains("__maamAvatarCheckedAt"));
      assert!(IDENTITY_PROBE_JS.contains("__maamEmailScanAt"));
    }
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("__maamSyncAutoApproveWatcher"));
    assert!(!WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("querySelectorAll('*')"));
    assert!(!WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("'style'"));
  }

  #[test]
  fn protocol_auto_approve_excludes_negative_always_and_matches_chinese_single() {
    let req_neg = DirectApprovalRequest {
      provider: "hark".to_string(),
      approval_id: "ap-neg".to_string(),
      conversation_id: None,
      dispatch_id: None,
      display_hint: None,
      message_revision: None,
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: "是否允许执行命令".to_string(),
      options: vec![
        DirectApprovalOption {
          label: "始终不允许".to_string(),
          decision: "always_block".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Always reject".to_string(),
          decision: "reject_forever".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "允许".to_string(),
          decision: "允许".to_string(),
          destructive: false,
        },
      ],
    };
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::hark(), &req_neg).as_deref(),
      Some("允许")
    );
  }

  #[test]
  fn cache_user_upload_attachments_caps_text_preview_at_1500_chars() {
    let tmp = std::env::temp_dir().join(format!("maam-cap-test-{}", Uuid::new_v4().simple()));
    let _ = std::fs::create_dir_all(&tmp);
    let long_text = "测试字符".repeat(1200);
    let att = crate::protocol_client::DirectUploadAttachment {
      name: "big.pdf".to_string(),
      mime_type: "application/pdf".to_string(),
      data_base64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"%PDF-1.4\n"),
      size: 9,
      local_path: None,
      extracted_text: Some(long_text),
    };
    let cached = SessionManager::cache_user_upload_attachments(&tmp, &[att]).expect("cache");
    let preview = cached[0].text_preview.as_deref().unwrap_or("");
    assert_eq!(preview.chars().count(), 1500);
    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[test]
  fn group_dispatch_stagger_is_capped() {
    assert_eq!(group_dispatch_stagger_ms(0), 0);
    assert_eq!(group_dispatch_stagger_ms(1), GROUP_DISPATCH_STAGGER_MS);
    // Late members must not accumulate unbounded start delay: the stagger
    // caps at GROUP_DISPATCH_STAGGER_MAX_STEPS steps (desktop 750ms total,
    // was 800ms per member with no cap).
    assert_eq!(
      group_dispatch_stagger_ms(29),
      GROUP_DISPATCH_STAGGER_MS * GROUP_DISPATCH_STAGGER_MAX_STEPS as u64
    );
    assert!(group_dispatch_stagger_ms(29) <= 750);
  }

  #[test]
  fn prompt_section_gate_and_keywords() {
    assert!(SessionManager::mentions_note_request("把结论记一下"));
    assert!(SessionManager::mentions_note_request("查一下笔记本"));
    assert!(SessionManager::mentions_note_request("删除那篇笔记"));
    assert!(SessionManager::mentions_note_request("整理笔记"));
    assert!(SessionManager::mentions_note_request("沉淀到笔记本"));
    assert!(SessionManager::mentions_note_request("save this to my notes"));
    assert!(!SessionManager::mentions_note_request("继续确认"));
    assert!(!SessionManager::mentions_note_request("我记得昨天说过"));
    assert!(!SessionManager::mentions_note_request("整理一下思路"));
    assert!(!SessionManager::mentions_note_request("the keynote speech"));
    assert!(SessionManager::mentions_desktop_request("打开应用看看屏幕"));
    assert!(SessionManager::mentions_desktop_request("帮我截图"));
    assert!(SessionManager::mentions_desktop_request("看看 ~/Documents 文件夹"));
    assert!(SessionManager::mentions_desktop_request("take a screenshot"));
    assert!(!SessionManager::mentions_desktop_request("继续确认"));
    assert!(!SessionManager::mentions_desktop_request("把结论记到笔记本"));

    let section = "[全局笔记本目录]\n- 示例".to_string();
    let hash = SessionManager::prompt_section_hash(&section);
    // First contact / changed content / forced: include + pending hash.
    let (included, pending) =
      SessionManager::gate_prompt_section(Some(section.clone()), None, false);
    assert_eq!(included.as_deref(), Some(section.as_str()));
    assert_eq!(pending, Some(hash));
    let (included, _) =
      SessionManager::gate_prompt_section(Some(section.clone()), Some(hash + 1), false);
    assert!(included.is_some());
    let (included, _) =
      SessionManager::gate_prompt_section(Some(section.clone()), Some(hash), true);
    assert!(included.is_some());
    // Delivered and unchanged, not forced: omit, nothing pending.
    let (included, pending) =
      SessionManager::gate_prompt_section(Some(section), Some(hash), false);
    assert!(included.is_none());
    assert!(pending.is_none());
    let (included, pending) = SessionManager::gate_prompt_section(None, None, true);
    assert!(included.is_none());
    assert!(pending.is_none());
  }

  #[tokio::test]
  async fn group_note_section_slimming_delivery_gated() {
    let temp_dir = std::env::temp_dir().join(format!("maam-note-slim-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");
    let uuid = "00000000-0000-4000-8000-000000000301";
    let mut acc = make_test_account(ProviderId::muse(), uuid, "Muse1");
    acc.auth_state = AuthState::Authenticated;
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: uuid.to_string(),
    };
    let group_id = "grp-note-slim".to_string();
    let msg = |id: &str, role: &str, content: &str, status: GroupReplyStatus| GroupChatMessage {
      id: id.to_string(),
      role: role.to_string(),
      sender: if role == "assistant" { Some(key.clone()) } else { None },
      sender_name: if role == "assistant" { "Muse1".to_string() } else { "我".to_string() },
      content: content.to_string(),
      created_at_ms: 100,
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
    };
    let group = GroupChatRecord {
      id: group_id.clone(),
      name: "瘦身测试群".to_string(),
      members: vec![key.clone()],
      created_at_ms: 100,
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: false,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      messages: vec![
        msg("msg-u-1", "user", "请评审", GroupReplyStatus::Done),
        msg("msg-a-2", "assistant", "", GroupReplyStatus::Queued),
      ],
      extra: Default::default(),
    };
    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![group],
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let sample_note = |id: &str, title: &str| NoteRecord {
      id: id.to_string(),
      title: title.to_string(),
      content: "正文".to_string(),
      tags: Vec::new(),
      pinned: false,
      source_label: None,
      created_at_ms: 100,
      updated_at_ms: 100,
    };
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.settings.ai_note_access_enabled = true;
      locked.store.notes.push(sample_note("n1", "第一篇笔记"));
    }

    let build = |content: &'static str| {
      let mgr = &mgr;
      let group_id = &group_id;
      let key = &key;
      async move {
        mgr
          .build_turn_prompt_for_member(group_id, key, 11, "msg-a-2", "msg-u-1", content, None, 0)
          .await
          .unwrap()
      }
    };

    // First turn: full catalog. Rebuilding without a delivery record
    // (simulating a failed send) must still include it.
    let (_, _, p1, fp, ids) = build("请评审").await;
    assert!(p1.contains("[全局笔记本目录]"));
    assert!(p1.contains("第一篇笔记"));
    let (_, _, p_retry, _, _) = build("请评审").await;
    assert!(p_retry.contains("[全局笔记本目录]"));

    // After confirmed delivery, an unchanged follow-up omits the section.
    mgr
      .record_group_context_delivery(&group_id, &key, "msg-a-2", 11, fp, ids)
      .await;
    let (_, _, p2, fp2, ids2) = build("继续确认").await;
    assert!(!p2.contains("[全局笔记本目录]"), "p2={p2}");
    assert!(!p2.contains("note_action"), "p2={p2}");

    // Explicit note request forces the full section again.
    let (_, _, p3, fp3, ids3) = build("把结论记一下").await;
    assert!(p3.contains("[全局笔记本目录]"));
    mgr
      .record_group_context_delivery(&group_id, &key, "msg-a-2", 11, fp3, ids3)
      .await;
    let _ = (fp2, ids2);

    // Catalog change (new note) changes the hash: full section again
    // even without a keyword.
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.notes.push(sample_note("n2", "第二篇笔记"));
    }
    let (_, _, p4, _, _) = build("继续确认").await;
    assert!(p4.contains("[全局笔记本目录]"));
    assert!(p4.contains("第二篇笔记"));

    // Direct pending commit records under the thread URL bound by the
    // reply, so the next turn in that thread can omit the sections.
    let direct_key = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: uuid.to_string(),
    };
    mgr.register_direct_section_pending(&direct_key, "direct-msg-1", "", "", Some(42), Some(43));
    assert!(mgr.direct_section_delivered(&direct_key, "", "").is_none());
    mgr.commit_direct_section_pending(&direct_key, "direct-msg-1", Some("https://example.test/thread/1"));
    let delivered = mgr
      .direct_section_delivered(&direct_key, "", "https://example.test/thread/1")
      .expect("delivered under bound thread");
    assert_eq!(delivered.note_hash, Some(42));
    assert_eq!(delivered.desktop_hash, Some(43));
    assert!(mgr.direct_section_delivered(&direct_key, "", "").is_none());

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn cookie_import_plan_gemini_web_first_others_unchanged() {
    let gemini = super::accounts_proxy::cookie_import_plan(&ProviderId::gemini());
    assert!(gemini.cold_write_after_closing_warm);
    assert!(gemini.clear_protocol_state_before_open);
    assert!(gemini.force_web_mode);
    assert!(gemini.open_web_page_after_import);
    assert!(!gemini.verify_via_protocol_first);

    // Claude: cookie-only web isolation, web-first like Gemini but
    // no protocol state to clear and no protocol verification.
    let claude = super::accounts_proxy::cookie_import_plan(&ProviderId::claude());
    assert!(claude.cold_write_after_closing_warm);
    assert!(!claude.clear_protocol_state_before_open);
    assert!(claude.force_web_mode);
    assert!(claude.open_web_page_after_import);
    assert!(!claude.verify_via_protocol_first);
    // ChatGPT: same cold-write/web-first plan, but no protocol
    // state to clear and no key-cookie-name validation.
    let chatgpt = super::accounts_proxy::cookie_import_plan(&ProviderId::chatgpt());
    assert!(chatgpt.cold_write_after_closing_warm);
    assert!(!chatgpt.clear_protocol_state_before_open);
    assert!(chatgpt.force_web_mode);
    assert!(chatgpt.open_web_page_after_import);
    assert!(!chatgpt.verify_via_protocol_first);

    for provider in [
      ProviderId::muse(),
      ProviderId::hark(),
      ProviderId::cue(),
      ProviderId::xiaodou(),
      ProviderId::dot(),
    ] {
      let plan = super::accounts_proxy::cookie_import_plan(&provider);
      assert!(!plan.cold_write_after_closing_warm, "{provider:?}");
      assert!(!plan.clear_protocol_state_before_open, "{provider:?}");
      assert!(!plan.force_web_mode, "{provider:?}");
      assert!(!plan.open_web_page_after_import, "{provider:?}");
      assert!(!plan.verify_via_protocol_first, "{provider:?}");
    }
  }

  #[test]
  fn claude_cookie_only_navigation_and_cookie_validation() {
    let claude = resolve_provider(&ProviderId::claude()).unwrap();
    assert!(claude.info.id.is_generic_web());
    assert!(claude.info.id.is_cookie_only());
    assert_eq!(claude.info.verified_methods, vec!["cookie".to_string()]);
    assert_eq!(claude.allowed_hosts, vec!["claude.ai".to_string()]);
    // Entry stays internal; login page and Google sign-in blocked;
    // external links denied (no in-app web login, no escape).
    for (url, expect) in [
      ("https://claude.ai/", NavigationDecision::AllowHttps),
      ("https://claude.ai/chat/abc", NavigationDecision::AllowHttps),
      (
        "https://claude.ai/login?returnTo=%2F",
        NavigationDecision::BlockCookieOnly,
      ),
      (
        "https://accounts.google.com/v3/signin/identifier",
        NavigationDecision::BlockCookieOnly,
      ),
      ("https://example.com/article", NavigationDecision::Deny),
    ] {
      assert_eq!(
        classify_top_level_url(&claude, &Url::parse(url).unwrap(), false),
        expect,
        "{url}"
      );
    }
    // Duet shares the host but keeps its in-app login.
    let duet = resolve_provider(&ProviderId::duet()).unwrap();
    assert_eq!(
      classify_top_level_url(
        &duet,
        &Url::parse("https://claude.ai/login").unwrap(),
        false
      ),
      NavigationDecision::AllowHttps
    );
    // Cookie validation: a non-empty claude.ai cookie passes; empty
    // values and other domains do not (no key name asserted).
    let spec = |name: &str, value: &str, domain: &str| crate::platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    };
    assert!(super::accounts_proxy::validate_claude_cookie_specs(&[spec(
      "session",
      "v",
      ".claude.ai"
    )])
    .is_ok());
    assert!(super::accounts_proxy::validate_claude_cookie_specs(&[spec(
      "session",
      "",
      ".claude.ai"
    )])
    .is_err());
    assert!(super::accounts_proxy::validate_claude_cookie_specs(&[spec(
      "session",
      "v",
      ".example.com"
    )])
    .is_err());
    assert!(super::accounts_proxy::validate_claude_cookie_specs(&[]).is_err());
  }

  #[test]
  fn created_account_cookie_import_stamps_auth_timestamp() {
    let now = 1_700_000_000_000u64;
    assert_eq!(
      super::accounts_proxy::created_account_auth_updated_at_ms(true, false, now),
      now
    );
    assert!(super::accounts_proxy::created_account_auth_updated_at_ms(true, false, now) > 0);
    assert_eq!(
      super::accounts_proxy::created_account_auth_updated_at_ms(false, false, now),
      0
    );
    assert_eq!(
      super::accounts_proxy::created_account_auth_updated_at_ms(false, true, now),
      now
    );
  }

  #[test]
  fn health_ledger_repeat_verification_pushes_throttled() {
    let t0 = 1_700_000_000_000u64;
    // First login always pushes.
    assert!(SessionManager::should_push_auth_on_verified(true, false, true, t0, t0));
    // Repeat verification >=15min after previous stamp pushes (rotated
    // cookies reach the snapshot).
    assert!(SessionManager::should_push_auth_on_verified(
      false, false, true, t0, t0 + 900_000
    ));
    // Repeat inside the throttle window does not.
    assert!(!SessionManager::should_push_auth_on_verified(
      false, false, true, t0, t0 + 11 * 60_000
    ));
    // Just-received sync import never echoes back.
    assert!(!SessionManager::should_push_auth_on_verified(
      true, true, true, t0, t0 + 3_600_000
    ));
    // No ledger record, no push.
    assert!(!SessionManager::should_push_auth_on_verified(
      true, false, false, t0, t0 + 3_600_000
    ));
  }

  #[test]
  fn sync_snapshot_incomplete_keeps_dirty_marker() {
    assert!(SessionManager::account_expects_synced_cookie(
      &AuthState::Authenticated, 0
    ));
    assert!(SessionManager::account_expects_synced_cookie(
      &AuthState::Unknown, 123
    ));
    assert!(!SessionManager::account_expects_synced_cookie(
      &AuthState::Unknown, 0
    ));
    assert!(!SessionManager::account_expects_synced_cookie(
      &AuthState::LoggedOut, 123
    ));

    let spec = |name: &str, value: &str| platform::ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: ".google.com".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    };
    assert!(SessionManager::sync_specs_have_key_cookie(
      &ProviderId::gemini(),
      &[spec("__Secure-1PSID", "x")]
    ));
    assert!(!SessionManager::sync_specs_have_key_cookie(
      &ProviderId::gemini(),
      &[spec("__Secure-1PSIDTS", "x")]
    ));
    assert!(!SessionManager::sync_specs_have_key_cookie(
      &ProviderId::gemini(),
      &[spec("__Secure-1PSID", "  ")]
    ));

    // Read failure or missing key cookie on an account that should
    // have one: incomplete, dirty marker retained for retry.
    assert!(SessionManager::sync_cookie_snapshot_incomplete(true, true, true));
    assert!(SessionManager::sync_cookie_snapshot_incomplete(true, false, false));
    assert!(!SessionManager::sync_cookie_snapshot_incomplete(true, false, true));
    assert!(!SessionManager::sync_cookie_snapshot_incomplete(false, true, false));
    assert!(SessionManager::sync_push_consumes_dirty(0));
    assert!(!SessionManager::sync_push_consumes_dirty(1));
    // Withheld Gemini cookie = incomplete until verified+bound.
    assert!(SessionManager::gemini_withheld_counts_incomplete(
      true,
      &AuthState::Authenticated,
      1
    ));
    assert!(SessionManager::gemini_withheld_counts_incomplete(
      true,
      &AuthState::Unknown,
      1
    ));
    assert!(!SessionManager::gemini_withheld_counts_incomplete(
      true,
      &AuthState::LoggedOut,
      1
    ));
    assert!(!SessionManager::gemini_withheld_counts_incomplete(
      false,
      &AuthState::Authenticated,
      1
    ));
  }

  #[test]
  fn lightweight_mode_syncs_newer_mode_stamp_wins_both_directions() {
    // Gemini/Muse/Hark all merge newer-wins: true -> false (back
    // to web mode) propagates when newer, and so does false ->
    // true. Older or equal incoming never flips local mode.
    for provider in [
      ProviderId::gemini(),
      ProviderId::muse(),
      ProviderId::hark(),
    ] {
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, true, false, 100, 200
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, false, true, 100, 200
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 200, 100
      ));
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, false, true, 200, 100
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 200, 200
      ));
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, false, true, 200, 200
      ));
    }
    // Muse/Hark double-zero (old clients, never stamped) keep the
    // sticky-true OR transition.
    for provider in [ProviderId::muse(), ProviderId::hark()] {
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 0, 0
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, false, true, 0, 0
      ));
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, false, false, 0, 0
      ));
      // A single stamped side wins over the unstamped sticky side
      // in both directions: a stamped switch back to web beats an
      // old client's protocol mode, and a stamped local mode is
      // not flipped by an old client's unstamped record.
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, true, false, 0, 200
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, false, true, 0, 200
      ));
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, false, true, 200, 0
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 200, 0
      ));
    }
    // Gemini double-zero keeps local here; the merge caller
    // resolves it via the auth stamps instead.
    assert!(SessionManager::merged_lightweight_chat(
      &ProviderId::gemini(), true, false, 0, 0
    ));
    assert!(!SessionManager::merged_lightweight_chat(
      &ProviderId::gemini(), false, true, 0, 0
    ));
    // Dot/Xiaodou keep their local mode even against a newer
    // incoming stamp (Xiaodou is per-device independent).
    for provider in [ProviderId::dot(), ProviderId::xiaodou()] {
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, false, true, 100, 200
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 100, 200
      ));
    }
    // Other providers keep the sticky-true merge.
    assert!(SessionManager::merged_lightweight_chat(
      &ProviderId::cue(), true, false, 100, 200
    ));
  }

  #[test]
  fn lightweight_mode_stamp_is_monotonic_and_reassert_stamps() {
    // Stamp is max(now, prev + 1): same-ms and clock-skew switches
    // still strictly outrank the previous decision.
    assert_eq!(SessionManager::next_mode_stamp(100, 200), 200);
    assert_eq!(SessionManager::next_mode_stamp(200, 200), 201);
    assert_eq!(SessionManager::next_mode_stamp(200, 100), 201);
    assert_eq!(SessionManager::next_mode_stamp(0, 0), 1);
    // Every switchable provider stamps an actual change...
    for provider in [
      ProviderId::gemini(),
      ProviderId::muse(),
      ProviderId::hark(),
      ProviderId::xiaodou(),
      ProviderId::dot(),
    ] {
      let mut acc = make_test_account(provider, "u1", "a");
      acc.lightweight_chat = true;
      acc.mode_updated_at_ms = 200;
      assert!(SessionManager::apply_lightweight_mode(&mut acc, false, 100));
      assert!(!acc.lightweight_chat);
      assert_eq!(acc.mode_updated_at_ms, 201);
      // ...and an explicit no-op re-assertion stamps again: it is
      // the heal for a peer stuck in the opposite mode at an equal
      // stamp, which newer-wins alone never converges.
      assert!(!SessionManager::apply_lightweight_mode(&mut acc, false, 300));
      assert_eq!(acc.mode_updated_at_ms, 300);
    }
  }

  #[test]
  fn batch_lightweight_mode_stamps_all_muse_hark_targets() {
    let mut muse_changed = make_test_account(ProviderId::muse(), "u1", "a");
    muse_changed.lightweight_chat = true;
    muse_changed.mode_updated_at_ms = 200;
    let mut hark_changed = make_test_account(ProviderId::hark(), "u2", "b");
    hark_changed.lightweight_chat = true;
    let mut muse_noop = make_test_account(ProviderId::muse(), "u3", "c");
    muse_noop.mode_updated_at_ms = 150;
    let mut gemini = make_test_account(ProviderId::gemini(), "u4", "d");
    gemini.lightweight_chat = true;
    gemini.mode_updated_at_ms = 120;
    let mut accounts = vec![muse_changed, hark_changed, muse_noop, gemini];
    // Batch back to web mode at a skewed-earlier clock: every
    // Muse/Hark target stamps monotonically (including the no-op
    // Muse, whose re-assertion heals equal-stamp peers), and
    // Gemini is not part of the batch.
    let changed = SessionManager::batch_apply_lightweight_mode(&mut accounts, false, 100);
    assert_eq!(changed, 2);
    assert!(!accounts[0].lightweight_chat);
    assert_eq!(accounts[0].mode_updated_at_ms, 201);
    assert!(!accounts[1].lightweight_chat);
    assert_eq!(accounts[1].mode_updated_at_ms, 100);
    assert!(!accounts[2].lightweight_chat);
    assert_eq!(accounts[2].mode_updated_at_ms, 151);
    assert!(accounts[3].lightweight_chat);
    assert_eq!(accounts[3].mode_updated_at_ms, 120);
  }

  #[test]
  fn equal_stamp_divergence_converges_after_explicit_reassert() {
    // Stock Muse/Hark accounts carry a creation stamp and
    // pre-upgrade switches never stamped, so opposite modes at
    // equal stamps are the common divergence: merging either way
    // keeps local and never converges on its own.
    for provider in [ProviderId::muse(), ProviderId::hark()] {
      assert!(!SessionManager::merged_lightweight_chat(
        &provider, false, true, 200, 200
      ));
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 200, 200
      ));
      // The user re-asserts web mode on the web-mode device (a
      // no-op locally): it mints stamp 201 even under clock skew,
      // and that record now flips the stuck protocol peer.
      let mut web_device = make_test_account(provider.clone(), "u1", "a");
      web_device.lightweight_chat = false;
      web_device.mode_updated_at_ms = 200;
      assert!(!SessionManager::apply_lightweight_mode(
        &mut web_device,
        false,
        100
      ));
      assert_eq!(web_device.mode_updated_at_ms, 201);
      assert!(!SessionManager::merged_lightweight_chat(
        &provider,
        true,
        web_device.lightweight_chat,
        200,
        web_device.mode_updated_at_ms
      ));
    }
  }

  #[test]
  fn premerge_stale_remote_mode_does_not_overwrite_newer_local() {
    // Pre-merge before push: this device switched Muse back to
    // web mode at stamp 200; the remote bundle still carries the
    // older protocol decision at stamp 100. Merging it must keep
    // web mode (and the max stamp), so the push that follows
    // cannot resurrect protocol mode on other devices.
    for provider in [ProviderId::muse(), ProviderId::hark()] {
      let merged = SessionManager::merged_lightweight_chat(&provider, false, true, 200, 100);
      assert!(!merged);
      // Symmetric: a newer local protocol decision also survives a
      // stale remote web-mode record.
      assert!(SessionManager::merged_lightweight_chat(
        &provider, true, false, 200, 100
      ));
    }
  }

  #[test]
  fn synced_green_gemini_protocol_needs_auth_falls_back_to_web() {
    // Protocol NeedsAuth never conclusively judges Gemini logged
    // out: Authenticated and Unknown (synced or local, hash or
    // not) fall back to the web stage; LoggedOut stays.
    assert!(SessionManager::gemini_protocol_needs_auth_falls_back_to_web(
      &AuthState::Authenticated
    ));
    assert!(SessionManager::gemini_protocol_needs_auth_falls_back_to_web(
      &AuthState::Unknown
    ));
    assert!(!SessionManager::gemini_protocol_needs_auth_falls_back_to_web(
      &AuthState::LoggedOut
    ));
    // Fallback transition: Unknown + web mode, mode/auth
    // timestamps unchanged; LoggedOut never revived.
    let (auth, lightweight, mode_ts, auth_ts) =
      SessionManager::gemini_fallback_transition(&AuthState::Authenticated, 111, 222)
        .unwrap();
    assert_eq!(auth, AuthState::Unknown);
    assert!(!lightweight);
    assert_eq!(mode_ts, 111);
    assert_eq!(auth_ts, 222);
    assert!(SessionManager::gemini_fallback_transition(&AuthState::LoggedOut, 111, 222)
      .is_none());
  }

  #[test]
  fn gemini_sync_retain_hash_manual_abort_and_retry_rules() {
    // Retain: Unknown/mismatch metadata withheld, green and
    // LoggedOut retained.
    assert!(!SessionManager::gemini_metadata_retained_in_auto_sync(
      &AuthState::Unknown, None, false
    ));
    assert!(!SessionManager::gemini_metadata_retained_in_auto_sync(
      &AuthState::Authenticated, Some("a@example.com"), true
    ));
    assert!(SessionManager::gemini_metadata_retained_in_auto_sync(
      &AuthState::Authenticated, None, false
    ));
    assert!(SessionManager::gemini_metadata_retained_in_auto_sync(
      &AuthState::LoggedOut, None, false
    ));
    // Manual sync: withheld-only never aborts the whole bundle;
    // a real read failure does.
    let withheld = vec!["gemini:u1".to_string()];
    assert!(!SessionManager::manual_sync_aborts_on_incomplete(
      &withheld, &withheld
    ));
    assert!(SessionManager::manual_sync_aborts_on_incomplete(
      &["gemini:u1".to_string(), "muse:u2".to_string()],
      &withheld
    ));
    assert!(!SessionManager::manual_sync_aborts_on_incomplete(&[], &[]));
    // Retry backoff: 60s doubling, 30min cap, stops after 8.
    assert_eq!(SessionManager::incomplete_retry_delay_secs(0), Some(60));
    assert_eq!(SessionManager::incomplete_retry_delay_secs(1), Some(120));
    assert_eq!(SessionManager::incomplete_retry_delay_secs(5), Some(1800));
    assert_eq!(SessionManager::incomplete_retry_delay_secs(7), Some(1800));
    assert_eq!(SessionManager::incomplete_retry_delay_secs(8), None);
    // Cookie landing force-web respects the mode clock; legacy
    // unstamped (0/0) still repairs sticky protocol.
    assert!(SessionManager::gemini_cookie_landing_forces_web(false, 0, 0));
    assert!(SessionManager::gemini_cookie_landing_forces_web(false, 200, 100));
    assert!(!SessionManager::gemini_cookie_landing_forces_web(false, 100, 200));
    assert!(!SessionManager::gemini_cookie_landing_forces_web(true, 200, 100));
    // Same-hash skip-write: empty stored hash never skips.
    assert!(SessionManager::synced_cookie_unchanged("abc", "abc"));
    assert!(!SessionManager::synced_cookie_unchanged("", ""));
    assert!(!SessionManager::synced_cookie_unchanged("abc", "def"));
  }

  #[test]
  fn synced_gemini_fallback_notice_is_not_logged_out() {
    let fallback = SessionManager::synced_gemini_verify_notice(&AuthState::Unknown, false)
      .expect("fallback notice");
    assert!(fallback.contains("未判定登出"));
    let expired = SessionManager::synced_gemini_verify_notice(&AuthState::LoggedOut, false)
      .expect("expired notice");
    assert!(expired.contains("确已失效"));
    assert!(
      SessionManager::synced_gemini_verify_notice(&AuthState::Authenticated, false).is_none()
    );
    // Silent auto-sync: Unknown never banners, LoggedOut still does.
    assert!(SessionManager::synced_gemini_verify_notice(&AuthState::Unknown, true).is_none());
    assert!(SessionManager::synced_gemini_verify_notice(&AuthState::LoggedOut, true).is_some());
    assert!(
      SessionManager::synced_gemini_verify_notice(&AuthState::Authenticated, true).is_none()
    );
  }

  #[test]
  fn transient_status_notices_stay_info_wording() {
    // Mirrors the frontend notice-kind wording guess: none of
    // these may appear, or the notice becomes a sticky error.
    let providers = [
      ProviderId::hark(),
      ProviderId::muse(),
      ProviderId::xiaodou(),
      ProviderId::gemini(),
      ProviderId::dot(),
      ProviderId::cue(),
      ProviderId::claude(),
      ProviderId::chatgpt(),
    ];
    for provider in &providers {
      let notice = SessionManager::transient_status_notice(provider);
      for word in [
        "失败", "错误", "出错", "异常", "拒绝", "无法", "未能", "失效", "超时",
        "断开", "无响应", "failed", "error", "timeout", "HTTP 4", "HTTP 5",
      ] {
        assert!(
          !notice.contains(word),
          "{notice:?} must not contain {word:?}"
        );
      }
    }
    // The reworded Google guidance and proxy-runtime copy too.
    for notice in [
      "Google 登录已保留在应用内完成；如页面提示登录受阻，请刷新重试，或在账号设置中通过「导入 Cookie」载入登录态",
      "代理运行时暂时未就绪，请稍后重试或检查代理设置",
      "Cookie 已导入保留，Gemini 网络暂时连不上，稍后可重试校验",
      "自动同步已暂停，请在同步设置中检查云端配置",
      "自动同步已暂停，请在同步设置中检查同步口令",
    ] {
      for word in ["失败", "错误", "异常", "无法", "未能", "失效", "超时", "断开", "无响应"] {
        assert!(!notice.contains(word), "{notice:?} must not contain {word:?}");
      }
    }
  }

  #[test]
  fn synced_gemini_authenticated_stays_green_on_receiver() {
    // Sender verified the web page: receiver keeps Authenticated
    // (green dot / badge / detail) even before local protocol
    // verification runs.
    assert_eq!(
      SessionManager::synced_auth_state_after_cookie_write(
        &ProviderId::gemini(),
        &AuthState::Authenticated,
        &AuthState::Unknown
      ),
      AuthState::Authenticated
    );
    assert_eq!(
      SessionManager::synced_auth_state_after_cookie_write(
        &ProviderId::gemini(),
        &AuthState::Unknown,
        &AuthState::Unknown
      ),
      AuthState::Unknown
    );
    // Muse sender-verified also stays green (group protocol must
    // not report re-login while single-chat web is logged in).
    assert_eq!(
      SessionManager::synced_auth_state_after_cookie_write(
        &ProviderId::muse(),
        &AuthState::Authenticated,
        &AuthState::Unknown
      ),
      AuthState::Authenticated
    );
    assert_eq!(
      SessionManager::synced_auth_state_after_cookie_write(
        &ProviderId::muse(),
        &AuthState::Unknown,
        &AuthState::Unknown
      ),
      AuthState::Unknown
    );
  }

  #[test]
  fn synced_generic_web_green_travels_with_cookie() {
    // Every generic web provider: sender Authenticated + cookie in
    // bundle -> receiver lands/stays green; without the cookie, or
    // sender not Authenticated, no green is invented.
    for raw in [
      "instinct", "lightvela", "lingguang", "today", "yuanbao", "qianwen", "manus",
      "grok", "workbuddy", "qoder", "duet", "claude", "chatgpt",
    ] {
      let pid = ProviderId::parse(raw).unwrap();
      assert!(pid.is_generic_web(), "{raw} must be generic web");
      assert!(
        SessionManager::synced_green_travels(&pid, &AuthState::Authenticated, true),
        "{raw} green must travel with cookie"
      );
      assert!(
        !SessionManager::synced_green_travels(&pid, &AuthState::Authenticated, false),
        "{raw} must not green without cookie in bundle"
      );
      assert!(
        !SessionManager::synced_green_travels(&pid, &AuthState::Unknown, true),
        "{raw} must not green from an unverified sender"
      );
      assert_eq!(
        SessionManager::synced_auth_state_after_cookie_write(&pid, &AuthState::Authenticated, &AuthState::Unknown),
        AuthState::Authenticated,
        "{raw} cookie write must land green"
      );
      assert_eq!(
        SessionManager::synced_auth_state_after_cookie_write(&pid, &AuthState::LoggedOut, &AuthState::Unknown),
        AuthState::Unknown,
        "{raw} logged-out sender must not land green"
      );
    }
    // Protocol providers with their own status check keep the
    // verify-first reset; Gemini/Muse keep travelling.
    for raw in ["hark", "cue", "xiaodou", "dot"] {
      let pid = ProviderId::parse(raw).unwrap();
      assert!(!pid.is_generic_web(), "{raw} is not generic web");
      assert!(!SessionManager::synced_green_travels(
        &pid,
        &AuthState::Authenticated,
        true
      ));
      assert_eq!(
        SessionManager::synced_auth_state_after_cookie_write(&pid, &AuthState::Authenticated, &AuthState::Unknown),
        AuthState::Unknown
      );
    }
    // Receiver already green + newer cookie from an unverified
    // sender: stay green; only sender LoggedOut downgrades.
    assert_eq!(
      SessionManager::synced_auth_state_after_cookie_write(
        &ProviderId::lightvela(),
        &AuthState::Unknown,
        &AuthState::Authenticated
      ),
      AuthState::Authenticated
    );
    assert_eq!(
      SessionManager::synced_auth_state_after_cookie_write(
        &ProviderId::lightvela(),
        &AuthState::LoggedOut,
        &AuthState::Authenticated
      ),
      AuthState::Unknown
    );
    assert!(SessionManager::synced_green_travels(
      &ProviderId::gemini(),
      &AuthState::Authenticated,
      true
    ));
    assert!(!SessionManager::synced_green_travels(
      &ProviderId::gemini(),
      &AuthState::Authenticated,
      false
    ));
  }

  #[test]
  fn manual_confirm_stamps_auth_and_clears_synced_hash() {
    let mut acc = make_test_account(
      ProviderId::lightvela(),
      "00000000-0000-4000-8000-0000000000b1",
      "待登录账号",
    );
    acc.auto_alias = true;
    acc.auth_updated_at_ms = 1_000;
    acc.synced_cookie_hash = "deadbeef".to_string();
    SessionManager::apply_manual_confirm(&mut acc, 2_000_000);
    assert_eq!(acc.auth_state, AuthState::Authenticated);
    // Stamp must advance so sync adjudication does not lose to an
    // older copy on another device.
    assert_eq!(acc.auth_updated_at_ms, 2_000_000);
    assert_eq!(acc.last_session_verified_at_ms, 2_000_000);
    assert_eq!(acc.last_auth_event, "manual_confirm");
    // Hash cleared so the confirmed cookie set re-exports.
    assert!(acc.synced_cookie_hash.is_empty());
    assert_eq!(acc.alias, "已登录账号");
  }

  #[test]
  fn synced_import_suppresses_stale_probe_logout_briefly() {
    let now = 1_000_000u64;
    // Fresh sync import + green + webview probe: suppress.
    assert!(SessionManager::synced_import_suppresses_probe_logout(
      "webview_probe",
      Some(now - 5_000),
      now,
      Some(&AuthState::Authenticated)
    ));
    // Window expired: a truly dead cookie is judged again.
    assert!(!SessionManager::synced_import_suppresses_probe_logout(
      "webview_probe",
      Some(now - 61_000),
      now,
      Some(&AuthState::Authenticated)
    ));
    // Protocol verdicts and non-green accounts are never suppressed.
    assert!(!SessionManager::synced_import_suppresses_probe_logout(
      "protocol_status",
      Some(now - 5_000),
      now,
      Some(&AuthState::Authenticated)
    ));
    assert!(!SessionManager::synced_import_suppresses_probe_logout(
      "webview_probe",
      Some(now - 5_000),
      now,
      Some(&AuthState::Unknown)
    ));
    assert!(!SessionManager::synced_import_suppresses_probe_logout(
      "webview_probe",
      None,
      now,
      Some(&AuthState::Authenticated)
    ));
  }

  #[test]
  fn cookie_collect_urls_probe_www_variant() {
    // Host-only www cookies are invisible at the bare-domain URL on
    // mobile (URL-scoped export); the collect list must probe both.
    let spec = resolve_provider(&ProviderId::lingguang()).unwrap();
    let urls: Vec<String> = SessionManager::collect_provider_cookie_urls(&spec)
      .iter()
      .map(|u| u.to_string())
      .collect();
    assert!(
      urls.iter().any(|u| u == "https://lingguang.com/"),
      "bare domain probed: {urls:?}"
    );
    assert!(
      urls.iter().any(|u| u == "https://www.lingguang.com/"),
      "www variant probed: {urls:?}"
    );
  }

  #[test]
  fn gemini_identity_gate_and_sync_export_rules() {
    assert!(SessionManager::gemini_identity_gate_allows(
      Some("target@example.com"),
      Some("target@example.com")
    ));
    assert!(!SessionManager::gemini_identity_gate_allows(
      Some("target@example.com"),
      Some("other@example.com")
    ));
    assert!(SessionManager::gemini_identity_gate_allows(None, Some("a@example.com")));
    assert!(SessionManager::gemini_identity_gate_allows(
      Some("target@example.com"),
      None
    ));

    // Full chain regression: web page usable -> Authenticated
    // (green) -> cookie exportable, even when the identity email
    // was never readable. Gating on the bound email withheld the
    // cookie from green accounts forever.
    let green = SessionManager::synced_auth_state_after_cookie_write(
      &ProviderId::gemini(),
      &AuthState::Authenticated,
      &AuthState::Unknown,
    );
    assert_eq!(green, AuthState::Authenticated);
    assert!(SessionManager::gemini_sync_cookie_export_allowed(
      &green, None, false
    ));
    assert!(SessionManager::gemini_sync_cookie_export_allowed(
      &AuthState::Authenticated,
      Some("target@example.com"),
      false
    ));
    // Identity safety boundary: conclusive mismatch （串号） never exports.
    assert!(!SessionManager::gemini_sync_cookie_export_allowed(
      &AuthState::Authenticated,
      Some("target@example.com"),
      true
    ));
    assert!(!SessionManager::gemini_sync_cookie_export_allowed(
      &AuthState::Authenticated,
      None,
      true
    ));
    assert!(!SessionManager::gemini_sync_cookie_export_allowed(
      &AuthState::Unknown,
      Some("target@example.com"),
      false
    ));
  }

  #[test]
  fn gemini_logged_out_downgrade_requires_evidence() {
    let now = 1_700_000_000_000u64;
    // Recent web-verified evidence exempts protocol verdicts.
    assert!(!SessionManager::gemini_logged_out_downgrade_allowed(
      "protocol_status", true, now - 60_000, now, 5
    ));
    // No recent evidence: two consecutive verdicts required.
    assert!(!SessionManager::gemini_logged_out_downgrade_allowed(
      "protocol_status", true, 0, now, 1
    ));
    assert!(SessionManager::gemini_logged_out_downgrade_allowed(
      "protocol_status", true, 0, now, 2
    ));
    assert!(!SessionManager::gemini_logged_out_downgrade_allowed(
      "group_execution", true, now - 90_000_000, now, 1
    ));
    // Webview probe watcher already enforces consecutive probes.
    assert!(SessionManager::gemini_logged_out_downgrade_allowed(
      "webview_probe", true, now - 60_000, now, 1
    ));
    // Not authenticated: nothing to protect.
    assert!(SessionManager::gemini_logged_out_downgrade_allowed(
      "protocol_status", false, 0, now, 1
    ));
  }

  #[test]
  fn muse_hark_logged_out_flip_requires_separated_confirmation() {
    let now = 1_700_000_000_000u64;
    let old_verified = now - 86_400_000;
    // Single verdict never flips, however stale the verification.
    assert!(!SessionManager::muse_hark_logged_out_flip_allowed(
      "protocol_status", old_verified, now, 1, now, false
    ));
    // Burst of background triggers sharing one stale cookie:
    // second verdict inside the separation window does not flip.
    assert!(!SessionManager::muse_hark_logged_out_flip_allowed(
      "protocol_status",
      old_verified,
      now,
      2,
      now - MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS + 1_000,
      false
    ));
    // Separated confirmation flips: true expiry is recognized.
    assert!(SessionManager::muse_hark_logged_out_flip_allowed(
      "protocol_status",
      old_verified,
      now,
      2,
      now - MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS,
      false
    ));
    // Recently verified: base separation is not enough, the
    // longer recent-verification separation is required.
    assert!(!SessionManager::muse_hark_logged_out_flip_allowed(
      "protocol_status",
      now - 60_000,
      now,
      3,
      now - MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS,
      false
    ));
    assert!(SessionManager::muse_hark_logged_out_flip_allowed(
      "protocol_status",
      now - MUSE_HARK_AUTH_RECENT_SEPARATION_MS - 60_000,
      now,
      3,
      now - MUSE_HARK_AUTH_RECENT_SEPARATION_MS,
      false
    ));
    // Generating defers any background verdict; the webview
    // probe watcher (already consecutive) stays conclusive.
    assert!(!SessionManager::muse_hark_logged_out_flip_allowed(
      "protocol_status",
      old_verified,
      now,
      5,
      now - 3_600_000,
      true
    ));
    assert!(SessionManager::muse_hark_logged_out_flip_allowed(
      "webview_probe", now, now, 1, now, true
    ));
  }

  #[test]
  fn muse_hark_unknown_lightweight_keeps_stage_and_send() {
    for pid in [ProviderId::muse(), ProviderId::hark()] {
      let mut acc = make_test_account(
        pid,
        "00000000-0000-4000-8000-0000000009a1",
        "pending",
      );
      acc.lightweight_chat = true;
      acc.auth_state = AuthState::Unknown;
      assert!(SessionManager::uses_native_direct_stage(&acc));
      assert!(SessionManager::direct_send_auth_allowed(&acc));
      acc.auth_state = AuthState::Authenticated;
      assert!(SessionManager::uses_native_direct_stage(&acc));
      assert!(SessionManager::direct_send_auth_allowed(&acc));
      // Confirmed logout keeps the stage (history/draft +
      // re-auth warning) but blocks sending.
      acc.auth_state = AuthState::LoggedOut;
      assert!(SessionManager::uses_native_direct_stage(&acc));
      assert!(!SessionManager::direct_send_auth_allowed(&acc));
      // Unknown without lightweight stays on the web stage.
      acc.auth_state = AuthState::Unknown;
      acc.lightweight_chat = false;
      assert!(!SessionManager::uses_native_direct_stage(&acc));
      assert!(!SessionManager::direct_send_auth_allowed(&acc));
    }
  }

  #[tokio::test]
  async fn muse_hark_pending_verdict_preserves_state_until_confirmed() {
    let temp_dir = std::env::temp_dir().join(format!("maam-mh-auth-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mut acc = make_test_account(
      ProviderId::hark(),
      "00000000-0000-4000-8000-0000000009a2",
      "Hark-Pending",
    );
    acc.auth_state = AuthState::Authenticated;
    acc.lightweight_chat = true;
    acc.quota_text = Some("额度充足".to_string());
    acc.cookie_expires_at_ms = Some(now_ms() + 86_400_000);
    acc.synced_cookie_hash = "hash-keep".to_string();
    acc.auth_updated_at_ms = 123_456;
    acc.last_session_verified_at_ms = 1;
    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };
    save_store_atomic(
      &temp_dir.join("accounts.json"),
      &make_test_store(vec![acc]),
    )
    .unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let mut locked = mgr.inner.lock().await;

    // Generating: verdict deferred entirely, auth untouched.
    let snap = SessionManager::apply_logged_out_state_locked_generating(
      &mut locked,
      &key,
      0,
      "protocol_status",
      Some(401),
      true,
    );
    assert!(snap.is_none());
    assert_eq!(locked.store.accounts[0].auth_state, AuthState::Authenticated);

    // Not generating: downgrade to Unknown only; quota, cookie
    // expiry, synced hash and auth timestamp all preserved.
    let snap = SessionManager::apply_logged_out_state_locked_generating(
      &mut locked,
      &key,
      0,
      "protocol_status",
      Some(401),
      false,
    )
    .expect("pending downgrade emits snapshot");
    assert_eq!(snap.accounts[0].auth_state, AuthState::Unknown);
    let kept = &locked.store.accounts[0];
    assert_eq!(kept.quota_text.as_deref(), Some("额度充足"));
    assert!(kept.cookie_expires_at_ms.is_some());
    assert_eq!(kept.synced_cookie_hash, "hash-keep");
    assert_eq!(kept.auth_updated_at_ms, 123_456);

    // Immediate repeat verdict (burst) still does not flip.
    let snap = SessionManager::apply_logged_out_state_locked_generating(
      &mut locked,
      &key,
      0,
      "protocol_status",
      Some(401),
      false,
    );
    assert!(snap.is_none());
    assert_eq!(locked.store.accounts[0].auth_state, AuthState::Unknown);

    // Separated confirmation flips and clears as before.
    if let Some(streak) = locked.muse_hark_logged_out_streak.get_mut(&key) {
      streak.first_ms = streak
        .first_ms
        .saturating_sub(MUSE_HARK_AUTH_CONFIRM_SEPARATION_MS + 1_000);
    }
    let snap = SessionManager::apply_logged_out_state_locked_generating(
      &mut locked,
      &key,
      0,
      "protocol_status",
      Some(401),
      false,
    )
    .expect("confirmed logout emits snapshot");
    assert_eq!(snap.accounts[0].auth_state, AuthState::LoggedOut);
    assert!(locked.store.accounts[0].quota_text.is_none());
    assert!(!locked.muse_hark_logged_out_streak.contains_key(&key));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn merge_account_profile_last_writer_wins_and_clearing_propagates() {
    const PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
    let uuid = "00000000-0000-4000-8000-000000000951";
    let mut local = make_test_account(ProviderId::muse(), uuid, "New Name");
    local.timezone = Some("Asia/Tokyo".to_string());
    local.custom_avatar_url = Some(PNG.to_string());
    local.keepalive_pinned = true;
    local.profile_updated_at_ms = 200;

    // Older incoming snapshot must not restore the old name or
    // clear timezone/avatar/pin.
    let mut stale = make_test_account(ProviderId::muse(), uuid, "Old Name");
    stale.profile_updated_at_ms = 100;
    let mut merged = local.clone();
    SessionManager::merge_account_profile(&mut merged, &stale);
    assert_eq!(merged, local);

    // Zero-stamp incoming (old client) vs stamped local: retained.
    stale.profile_updated_at_ms = 0;
    let mut merged = local.clone();
    SessionManager::merge_account_profile(&mut merged, &stale);
    assert_eq!(merged, local);

    // Equal stamp: local retained.
    stale.profile_updated_at_ms = 200;
    let mut merged = local.clone();
    SessionManager::merge_account_profile(&mut merged, &stale);
    assert_eq!(merged, local);

    // Newer incoming wins as a group, including clearing
    // timezone and unpinning. Custom avatar is the exception:
    // text-only sync strips its bytes, so incoming None means
    // "not carried" and must not clear the local original.
    let mut newer = make_test_account(ProviderId::muse(), uuid, "Even Newer");
    newer.profile_updated_at_ms = 300;
    let mut merged = local.clone();
    SessionManager::merge_account_profile(&mut merged, &newer);
    assert_eq!(merged.alias, "Even Newer");
    assert_eq!(merged.timezone, None);
    assert_eq!(merged.custom_avatar_url.as_deref(), Some(PNG));
    assert!(!merged.keepalive_pinned);
    assert_eq!(merged.profile_updated_at_ms, 300);

    // Newer but invalid timezone/avatar values never clear valid
    // local ones; the rest of the group still applies.
    let mut invalid = make_test_account(ProviderId::muse(), uuid, "Renamed Again");
    invalid.timezone = Some("not a timezone!".to_string());
    invalid.custom_avatar_url = Some("https://example.com/a.png".to_string());
    invalid.keepalive_pinned = true;
    invalid.profile_updated_at_ms = 400;
    let mut merged = local.clone();
    SessionManager::merge_account_profile(&mut merged, &invalid);
    assert_eq!(merged.alias, "Renamed Again");
    assert_eq!(merged.timezone.as_deref(), Some("Asia/Tokyo"));
    assert_eq!(merged.custom_avatar_url.as_deref(), Some(PNG));
    assert_eq!(merged.profile_updated_at_ms, 400);

    // Both zero: legacy behaviour (non-empty incoming wins, clears
    // do not propagate, pin OR-merges).
    let mut legacy_local = local.clone();
    legacy_local.profile_updated_at_ms = 0;
    let mut legacy_incoming = make_test_account(ProviderId::muse(), uuid, "Remote Name");
    legacy_incoming.profile_updated_at_ms = 0;
    let mut merged = legacy_local.clone();
    SessionManager::merge_account_profile(&mut merged, &legacy_incoming);
    assert_eq!(merged.alias, "Remote Name");
    assert_eq!(merged.timezone.as_deref(), Some("Asia/Tokyo"));
    assert_eq!(merged.custom_avatar_url.as_deref(), Some(PNG));
    assert!(merged.keepalive_pinned);
    assert_eq!(merged.profile_updated_at_ms, 0);
  }

  #[tokio::test]
  async fn rename_save_persists_stamps_marks_dirty_and_keeps_proxy() {
    const PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
    let temp_dir = std::env::temp_dir().join(format!("maam-rename-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");
    let uuid = "00000000-0000-4000-8000-000000000952";
    let mut acc = make_test_account(ProviderId::muse(), uuid, "Old Name");
    acc.auto_alias = true;
    acc.proxy_url = Some("http://127.0.0.1:7890".to_string());
    acc.proxy_via_relay = true;
    acc.timezone = Some("Asia/Tokyo".to_string());
    acc.custom_avatar_url = Some(PNG.to_string());
    acc.keepalive_pinned = true;
    acc.profile_updated_at_ms = 100;
    save_store_atomic(&store_path, &make_test_store(vec![acc])).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let ver0 = mgr.store_mutation_version.load(Ordering::SeqCst);
    let stamp1 = {
      let mut locked = mgr.inner.lock().await;
      // Frontend rename save: alias + timezone resent, proxy fields
      // undefined (None here) must leave the binding untouched.
      let outcome = mgr
        .apply_account_settings_locked(
          &mut locked,
          &ProviderId::muse(),
          uuid,
          "New Name",
          None,
          Some(Some("Asia/Tokyo".to_string())),
          None,
          None,
          None,
          None,
        )
        .unwrap();
      assert_eq!(outcome, Some((0, false, false)));
      let saved = &locked.store.accounts[0];
      assert_eq!(saved.alias, "New Name");
      assert!(!saved.auto_alias);
      assert_eq!(saved.proxy_url.as_deref(), Some("http://127.0.0.1:7890"));
      assert!(saved.proxy_via_relay);
      assert!(saved.profile_updated_at_ms > 100);
      saved.profile_updated_at_ms
    };
    assert_eq!(mgr.store_mutation_version.load(Ordering::SeqCst), ver0 + 1);

    // Restart re-read: new name and stamp survive.
    let reloaded = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    assert_eq!(reloaded.accounts[0].alias, "New Name");
    assert_eq!(reloaded.accounts[0].profile_updated_at_ms, stamp1);

    // No-op resave: no stamp bump, no dirty mark.
    {
      let mut locked = mgr.inner.lock().await;
      let outcome = mgr
        .apply_account_settings_locked(
          &mut locked,
          &ProviderId::muse(),
          uuid,
          "New Name",
          None,
          Some(Some("Asia/Tokyo".to_string())),
          None,
          None,
          None,
          None,
        )
        .unwrap();
      assert_eq!(outcome, None);
      assert_eq!(locked.store.accounts[0].profile_updated_at_ms, stamp1);
    }
    assert_eq!(mgr.store_mutation_version.load(Ordering::SeqCst), ver0 + 1);

    // Clearing timezone is a profile change: stamp + dirty again.
    let stamp2 = {
      let mut locked = mgr.inner.lock().await;
      let outcome = mgr
        .apply_account_settings_locked(
          &mut locked,
          &ProviderId::muse(),
          uuid,
          "",
          None,
          Some(None),
          None,
          None,
          None,
          Some(None),
        )
        .unwrap();
      assert!(outcome.is_some());
      assert_eq!(locked.store.accounts[0].timezone, None);
      assert_eq!(locked.store.accounts[0].custom_avatar_url, None);
      assert_eq!(locked.store.accounts[0].alias, "New Name");
      locked.store.accounts[0].profile_updated_at_ms
    };
    assert!(stamp2 > stamp1);
    assert_eq!(mgr.store_mutation_version.load(Ordering::SeqCst), ver0 + 2);

    // Unpinning keepalive stamps + marks dirty; repeating is a no-op.
    {
      let mut locked = mgr.inner.lock().await;
      assert!(mgr
        .apply_keepalive_pinned_locked(&mut locked, &ProviderId::muse(), uuid, false)
        .unwrap());
      assert!(!locked.store.accounts[0].keepalive_pinned);
      assert!(locked.store.accounts[0].profile_updated_at_ms > stamp2);
      assert!(!mgr
        .apply_keepalive_pinned_locked(&mut locked, &ProviderId::muse(), uuid, false)
        .unwrap());
    }
    assert_eq!(mgr.store_mutation_version.load(Ordering::SeqCst), ver0 + 3);
    let reloaded = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    assert_eq!(reloaded.accounts[0].alias, "New Name");
    assert!(!reloaded.accounts[0].keepalive_pinned);

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn probe_identity_never_overwrites_manual_name_or_stamps_profile() {
    let temp_dir = std::env::temp_dir().join(format!("maam-probe-name-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");
    let uuid = "00000000-0000-4000-8000-000000000953";
    let mut acc = make_test_account(ProviderId::muse(), uuid, "Manual Name");
    acc.auto_alias = false;
    acc.auth_state = AuthState::Authenticated;
    acc.profile_updated_at_ms = 12_345;
    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };
    save_store_atomic(&store_path, &make_test_store(vec![acc])).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 91u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      key.clone(),
      WarmDesktopEntry {
        account_key: key.clone(),
        view_instance_id: vid,
        webview_label: "wv-probe-name-test".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    // Manual name: detected identity changes nothing, stamp intact.
    let _ = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      Some("probe@example.com".to_string()),
      None,
      None,
      None,
      None,
      None,
    );
    assert_eq!(locked.store.accounts[0].alias, "Manual Name");
    assert!(!locked.store.accounts[0].auto_alias);
    assert_eq!(locked.store.accounts[0].profile_updated_at_ms, 12_345);

    // Auto alias: probe may name it, but must not stamp the manual
    // profile timestamp (would outrank a peer's manual rename).
    locked.store.accounts[0].alias = "待登录账号".to_string();
    locked.store.accounts[0].auto_alias = true;
    locked.store.accounts[0].profile_updated_at_ms = 777;
    let _ = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      Some("probe@example.com".to_string()),
      None,
      None,
      None,
      None,
      None,
    );
    assert_eq!(locked.store.accounts[0].alias, "probe@example.com");
    assert_eq!(locked.store.accounts[0].profile_updated_at_ms, 777);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }
  fn make_group(id: &str, name: &str, stamp: u64) -> GroupChatRecord {
    GroupChatRecord {
      id: id.to_string(),
      name: name.to_string(),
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
      metadata_updated_at_ms: stamp,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    }
  }

  #[test]
  fn group_metadata_lww_rename_and_old_event_no_rollback() {
    let mut local = make_group("g1", "群聊 6", 100);
    let renamed = make_group("g1", "新群名", 200);
    assert!(SessionManager::merge_group_record(&mut local, renamed));
    assert_eq!(local.name, "新群名");
    // Old event / stale bundle must not roll back.
    let stale = make_group("g1", "群聊 6", 100);
    assert!(!SessionManager::merge_group_record(&mut local, stale));
    assert_eq!(local.name, "新群名");
    // Unstamped old copy vs stamped local: no rollback.
    let unstamped = make_group("g1", "群聊 6", 0);
    assert!(!SessionManager::merge_group_record(&mut local, unstamped));
    assert_eq!(local.name, "新群名");
    // Both unstamped (legacy): incoming rename propagates.
    let mut legacy = make_group("g1", "群聊 6", 0);
    assert!(SessionManager::merge_group_record(
      &mut legacy,
      make_group("g1", "旧端改名", 0)
    ));
    assert_eq!(legacy.name, "旧端改名");
    // Equal stamps converge deterministically both directions.
    let mut a = make_group("g1", "甲", 500);
    let mut b = make_group("g1", "乙", 500);
    SessionManager::merge_group_record(&mut a, b.clone());
    SessionManager::merge_group_record(&mut b, a.clone());
    assert_eq!(a.name, b.name);
  }

  #[test]
  fn group_metadata_lww_keeps_members_and_messages() {
    let member = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000001".to_string(),
    };
    let mut local = make_group("g1", "旧名", 100);
    local.members = vec![member.clone()];
    let mut incoming = make_group("g1", "新名", 200);
    incoming.members = Vec::new(); // filtered copy must not swallow
    assert!(SessionManager::merge_group_record(&mut local, incoming));
    assert_eq!(local.name, "新名");
    assert_eq!(local.members, vec![member]);
  }

  #[test]
  fn group_stamp_only_on_real_change_monotonic() {
    let before = make_group("g1", "群聊 6", 100);
    let mut same = before.clone();
    assert!(!SessionManager::stamp_group_metadata_if_changed(&mut same, &before, 50));
    assert_eq!(same.metadata_updated_at_ms, 100);
    let mut renamed = before.clone();
    renamed.name = "新名".to_string();
    assert!(SessionManager::stamp_group_metadata_if_changed(&mut renamed, &before, 50));
    assert_eq!(renamed.metadata_updated_at_ms, 101);
  }

  #[test]
  fn sync_external_agent_lww_pure_api_and_remote_old_no_overwrite() {
    let mk = |name: &str, model: &str, key: &str, host: Option<&str>, stamp: u64| {
      ExternalAgentRecord {
        id: "00000000-0000-4000-8000-000000000002".to_string(),
        kind: ExternalAgentKind::OpenaiApi,
        name: name.to_string(),
        base_url: "https://api.example.com".to_string(),
        api_key: key.to_string(),
        model: model.to_string(),
        command: String::new(),
        args: Vec::new(),
        workdir: None,
        created_at_ms: 1,
        provider_preset: String::new(),
        supports_vision: false,
        enable_computer_use: false,
        host_device_id: host.map(ToString::to_string),
        host_device_name: None,
        updated_at_ms: stamp,
      }
    };
    let mut local = mk("旧名", "m1", "k1", None, 100);
    assert!(SessionManager::merge_external_agent_record(
      &mut local,
      mk("新名", "m2", "k2", None, 200),
      "dev-local"
    ));
    assert_eq!((local.name.as_str(), local.model.as_str(), local.api_key.as_str()), ("新名", "m2", "k2"));
    // Older copy never overwrites.
    assert!(!SessionManager::merge_external_agent_record(
      &mut local,
      mk("旧名", "m1", "k1", None, 100),
      "dev-local"
    ));
    assert_eq!(local.name, "新名");
    // Remote-hosted newer: display fields only, key untouched.
    assert!(SessionManager::merge_external_agent_record(
      &mut local,
      mk("远程名", "m3", "evil", Some("dev-remote"), 300),
      "dev-local"
    ));
    assert_eq!(local.name, "远程名");
    assert_eq!(local.api_key, "k2");
  }

  #[test]
  fn sync_external_agent_locally_hosted_rename_never_clears_key_or_command() {
    // Regression: a non-host device holds a display copy with the
    // key/command blanked. Renaming there stamps newer; syncing back
    // to the host (existing.host == local, incoming.host == local)
    // must merge name/model/CU only, never the blank key/command.
    let mk = |name: &str, model: &str, key: &str, cmd: &str, cu: bool, stamp: u64| {
      ExternalAgentRecord {
        id: "00000000-0000-4000-8000-000000000002".to_string(),
        kind: ExternalAgentKind::OpenaiApi,
        name: name.to_string(),
        base_url: "https://api.example.com".to_string(),
        api_key: key.to_string(),
        model: model.to_string(),
        command: cmd.to_string(),
        args: vec!["--flag".to_string()],
        workdir: Some("/work".to_string()),
        created_at_ms: 1,
        provider_preset: "preset".to_string(),
        supports_vision: true,
        enable_computer_use: cu,
        host_device_id: Some("dev-host".to_string()),
        host_device_name: Some("Host".to_string()),
        updated_at_ms: stamp,
      }
    };
    let mut host = mk("旧名", "m1", "host-key", "host-cmd", false, 100);
    // Display copy from the non-host device: blank key/command/args,
    // newer stamp, renamed + model + CU toggled.
    let mut display = mk("远程改名", "m2", "", "", true, 200);
    display.args = Vec::new();
    display.workdir = None;
    display.base_url = String::new();
    display.supports_vision = false;
    assert!(SessionManager::merge_external_agent_record(
      &mut host,
      display,
      "dev-host"
    ));
    assert_eq!(host.name, "远程改名");
    assert_eq!(host.model, "m2");
    assert!(host.enable_computer_use);
    assert_eq!(host.api_key, "host-key", "host key must survive");
    assert_eq!(host.command, "host-cmd", "host command must survive");
    assert_eq!(host.args, vec!["--flag".to_string()]);
    assert_eq!(host.base_url, "https://api.example.com");
    assert_eq!(host.workdir.as_deref(), Some("/work"));
    assert!(host.supports_vision);
    assert_eq!(host.host_device_id.as_deref(), Some("dev-host"));
    assert_eq!(host.updated_at_ms, 200);
    // Even a full-looking newer copy cannot overwrite host secrets.
    assert!(SessionManager::merge_external_agent_record(
      &mut host,
      mk("再改名", "m3", "evil-key", "evil-cmd", true, 300),
      "dev-host"
    ));
    assert_eq!(host.name, "再改名");
    assert_eq!(host.api_key, "host-key");
    assert_eq!(host.command, "host-cmd");
    // Older display copy never rolls the rename back.
    assert!(!SessionManager::merge_external_agent_record(
      &mut host,
      mk("旧名", "m1", "", "", false, 100),
      "dev-host"
    ));
    assert_eq!(host.name, "再改名");
    assert_eq!(host.api_key, "host-key");
  }

  #[test]
  fn sync_external_agent_equal_stamp_converges_deterministically() {
    let mk = |name: &str, key: &str, host: Option<&str>, stamp: u64| ExternalAgentRecord {
      id: "00000000-0000-4000-8000-000000000002".to_string(),
      kind: ExternalAgentKind::OpenaiApi,
      name: name.to_string(),
      base_url: "https://api.example.com".to_string(),
      api_key: key.to_string(),
      model: "m1".to_string(),
      command: String::new(),
      args: Vec::new(),
      workdir: None,
      created_at_ms: 1,
      provider_preset: String::new(),
      supports_vision: false,
      enable_computer_use: false,
      host_device_id: host.map(ToString::to_string),
      host_device_name: None,
      updated_at_ms: stamp,
    };
    // Pure API, equal non-zero stamps: both directions converge.
    let mut a = mk("Alpha", "k1", None, 500);
    let mut b = mk("Beta", "k2", None, 500);
    SessionManager::merge_external_agent_record(&mut a, b.clone(), "dev-local");
    SessionManager::merge_external_agent_record(&mut b, a.clone(), "dev-local");
    assert_eq!(a.name, b.name);
    assert_eq!(a.api_key, b.api_key);
    // Identical equal-stamp copy is a no-op (no flip-flop).
    let mut c = mk("Alpha", "k1", None, 500);
    assert!(!SessionManager::merge_external_agent_record(
      &mut c,
      mk("Alpha", "k1", None, 500),
      "dev-local"
    ));
    // Locally hosted, equal stamps: display tie-break converges and
    // the host key survives in both directions.
    let mut h1 = mk("Alpha", "host-key", Some("dev-host"), 500);
    let mut h2 = mk("Beta", "", Some("dev-host"), 500);
    SessionManager::merge_external_agent_record(&mut h1, h2.clone(), "dev-host");
    assert_eq!(h1.api_key, "host-key");
    SessionManager::merge_external_agent_record(&mut h2, h1.clone(), "dev-host");
    assert_eq!(h1.name, h2.name);
    // Both unstamped (legacy): incoming rename still propagates.
    let mut legacy = mk("旧名", "k1", None, 0);
    assert!(SessionManager::merge_external_agent_record(
      &mut legacy,
      mk("旧端改名", "k1", None, 0),
      "dev-local"
    ));
    assert_eq!(legacy.name, "旧端改名");
  }

  #[test]
  fn bundle_group_filter_refills_missing_account_but_not_sender_deleted() {
    let key = |n: u8| AccountKey {
      provider_id: ProviderId::muse(),
      uuid: format!("00000000-0000-4000-8000-00000000000{n}"),
    };
    let (keep, missing, deleted) = (key(1), key(2), key(3));
    let role = |m: &AccountKey, r: &str| GroupMemberRole {
      member: m.clone(),
      role: r.to_string(),
      cue_agent_uid: None,
      work_note: String::new(),
      work_note_updated_at_ms: 0,
    };
    let binding = |m: &AccountKey, url: &str| GroupThreadBinding {
      member: m.clone(),
      thread_url: url.to_string(),
      updated_at_ms: 0,
    };
    // Existing local group: keep + missing (account gone here) +
    // deleted (sender removed it). Missing is commander with a role
    // and a thread binding.
    let mut existing = make_group("g1", "旧名", 100);
    existing.members = vec![keep.clone(), missing.clone(), deleted.clone()];
    existing.member_roles = vec![role(&missing, "审查"), role(&deleted, "旧角色")];
    existing.thread_bindings = vec![binding(&missing, "https://example.com/t/missing")];
    existing.commander = Some(missing.clone());

    // Incoming newer copy: sender deleted `deleted`, still has
    // `missing`, but the sender-side account filter dropped
    // missing's role/binding and reset the commander to the first
    // member. `missing`'s account is absent on this device.
    let mut incoming = make_group("g1", "新名", 200);
    incoming.members = vec![keep.clone(), missing.clone()];
    incoming.member_roles = vec![];
    incoming.thread_bindings = vec![];
    incoming.commander = Some(missing.clone());
    SessionManager::reconcile_bundle_group_members(
      &mut incoming,
      Some(&existing),
      |m| m != &missing,
      &[],
    );
    assert_eq!(
      incoming.members,
      vec![keep.clone(), missing.clone()],
      "filtered member refilled, sender-deleted member stays deleted"
    );
    assert_eq!(incoming.member_roles.len(), 1);
    assert_eq!(incoming.member_roles[0].member, missing);
    assert_eq!(incoming.member_roles[0].role, "审查");
    assert_eq!(incoming.thread_bindings.len(), 1);
    assert_eq!(incoming.thread_bindings[0].member, missing);
    assert_eq!(incoming.commander, Some(missing.clone()));

    // Whole-metadata LWW then applies the rename without losing the
    // refilled member/role/binding/commander or resurrecting deleted.
    let mut local = existing.clone();
    assert!(SessionManager::merge_group_record(&mut local, incoming));
    assert_eq!(local.name, "新名");
    assert_eq!(local.members, vec![keep.clone(), missing.clone()]);
    assert_eq!(local.member_roles.len(), 1);
    assert_eq!(local.thread_bindings.len(), 1);
    assert_eq!(local.commander, Some(missing.clone()));

    // Incoming role/binding for a refilled member wins over the
    // existing copy (sender edited them); commander pointing at a
    // non-surviving member falls back to the existing commander.
    let mut incoming2 = make_group("g1", "新名2", 300);
    incoming2.members = vec![keep.clone(), missing.clone()];
    incoming2.member_roles = vec![role(&missing, "新角色")];
    incoming2.thread_bindings = vec![binding(&missing, "https://example.com/t/new")];
    incoming2.commander = Some(deleted.clone());
    SessionManager::reconcile_bundle_group_members(
      &mut incoming2,
      Some(&existing),
      |m| m != &missing,
      &[],
    );
    assert_eq!(incoming2.member_roles[0].role, "新角色");
    assert_eq!(
      incoming2.thread_bindings[0].thread_url,
      "https://example.com/t/new"
    );
    assert_eq!(incoming2.commander, Some(missing.clone()));

    // No existing group: filtered members are not invented.
    let mut fresh = make_group("g2", "新群", 200);
    fresh.members = vec![keep.clone(), missing.clone()];
    fresh.commander = Some(missing.clone());
    SessionManager::reconcile_bundle_group_members(&mut fresh, None, |m| m != &missing, &[]);
    assert_eq!(fresh.members, vec![keep.clone()]);
    assert_eq!(fresh.commander, Some(keep));
  }

  #[test]
  fn auth_needs_auth_recheck_and_recent_verified_protection() {
    let now = 10_000_000;
    // Recently verified Authenticated never drops to needs_auth.
    assert!(!SessionManager::needs_auth_is_conclusive(
      &AuthState::Authenticated, now - 60_000, 0, now, AuthRecheck::ConclusiveExpired
    ));
    // Blocked / verified-ok recheck: not conclusive.
    assert!(!SessionManager::needs_auth_is_conclusive(
      &AuthState::Unknown, 0, 0, now, AuthRecheck::Blocked
    ));
    assert!(!SessionManager::needs_auth_is_conclusive(
      &AuthState::Unknown, 0, 0, now, AuthRecheck::VerifiedOk
    ));
    // Stale + conclusive recheck: needs_auth.
    assert!(SessionManager::needs_auth_is_conclusive(
      &AuthState::Authenticated, now - 3_600_000, 0, now, AuthRecheck::ConclusiveExpired
    ));
    // Auto-select exclusion clears after re-login.
    assert!(SessionManager::needs_auth_exclusion_cleared(
      &AuthState::Authenticated, 200, 0, 100
    ));
    assert!(!SessionManager::needs_auth_exclusion_cleared(
      &AuthState::Authenticated, 50, 0, 100
    ));
    assert!(!SessionManager::needs_auth_exclusion_cleared(
      &AuthState::Unknown, 200, 0, 100
    ));
  }

  #[test]
  fn synced_muse_landing_keeps_cookie_guard_armed() {
    // Landing must stay Authenticated: should_accept_synced_cookie
    // accepts anything while local is Unknown, so a Muse landing
    // downgraded to Unknown disarmed the stale-overwrite guard and
    // any later stale sync could clobber the live login.
    let landed = SessionManager::synced_auth_state_after_cookie_write(
      &ProviderId::muse(),
      &AuthState::Authenticated,
      &AuthState::Unknown,
    );
    assert_eq!(landed, AuthState::Authenticated);
    assert!(!SessionManager::should_accept_synced_cookie(
      &landed, 2_000_000, 1_500_000
    ));
    assert!(!SessionManager::should_accept_synced_cookie(
      &landed, 2_000_000, 0
    ));
    assert!(SessionManager::should_accept_synced_cookie(
      &landed, 2_000_000, 2_500_000
    ));
  }

  #[test]
  fn sync_muse_hark_cookie_cache_invalidated_after_write() {
    // pending_cookie_writes success path calls this for every
    // provider; Muse/Hark must not keep the pre-sync snapshot.
    let temp_dir = std::env::temp_dir().join(format!("maam-cache-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let muse_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-0000000000a1".to_string(),
    };
    let hark_key = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-0000000000a2".to_string(),
    };
    let other_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-0000000000a3".to_string(),
    };
    {
      let mut cache = mgr.windows_protocol_cookie_cache.lock().unwrap();
      cache.insert(muse_key.clone(), ("old=1".to_string(), now_ms()));
      cache.insert(hark_key.clone(), ("old=1".to_string(), now_ms()));
      cache.insert(other_key.clone(), ("keep=1".to_string(), now_ms()));
    }
    mgr.invalidate_protocol_caches_for_key(&muse_key);
    mgr.invalidate_protocol_caches_for_key(&hark_key);
    let cache = mgr.windows_protocol_cookie_cache.lock().unwrap();
    assert!(!cache.contains_key(&muse_key));
    assert!(!cache.contains_key(&hark_key));
    assert!(cache.contains_key(&other_key), "invalidation is per-account, not global");
    drop(cache);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn auth_macos_cookie_fallback_never_returns_stale_on_empty_read() {
    let cached = ("session_token=stale".to_string(), 1_000u64);
    // Fresh empty read: no stale replay.
    assert_eq!(
      SessionManager::cookie_read_fallback(&Ok(String::new()), Some(&cached), 2_000),
      None
    );
    // Fresh value wins.
    assert_eq!(
      SessionManager::cookie_read_fallback(
        &Ok("session_token=live".to_string()),
        Some(&cached),
        2_000
      )
      .as_deref(),
      Some("session_token=live")
    );
    // Read error may use a fresh-enough cache, not an expired one.
    assert_eq!(
      SessionManager::cookie_read_fallback(&Err("boom".to_string()), Some(&cached), 2_000)
        .as_deref(),
      Some("session_token=stale")
    );
    assert_eq!(
      SessionManager::cookie_read_fallback(&Err("boom".to_string()), Some(&cached), 700_000),
      None
    );
  }

  #[test]
  fn auth_key_cookie_definitions_per_provider() {
    let spec = |name: &str, domain: &str| platform::ImportedCookieSpec {
      name: name.to_string(),
      value: "v".to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    };
    assert!(SessionManager::sync_specs_have_key_cookie(
      &ProviderId::muse(),
      &[spec("session_token", ".muse.ai")]
    ));
    // Foreign-domain session cookie does not count for Muse.
    assert!(!SessionManager::sync_specs_have_key_cookie(
      &ProviderId::muse(),
      &[spec("session_token", ".facebook.com")]
    ));
    assert!(!SessionManager::sync_specs_have_key_cookie(
      &ProviderId::muse(),
      &[spec("_ga", ".muse.ai")]
    ));
    assert!(SessionManager::header_has_key_cookie(
      &ProviderId::hark(),
      "__Secure-better-auth.session_token=abc"
    ));
    assert!(!SessionManager::header_has_key_cookie(
      &ProviderId::hark(),
      "_ga=abc"
    ));
    assert!(SessionManager::missing_key_cookie_message(&ProviderId::muse())
      .contains("不是登录过期"));
  }

  #[test]
  fn legacy_group_and_external_json_default_stamps_zero() {
    let g: GroupChatRecord = serde_json::from_value(serde_json::json!({
      "id": "g1", "name": "群聊 6", "members": [], "createdAtMs": 1
    }))
    .expect("legacy group parses");
    assert_eq!(g.metadata_updated_at_ms, 0);
    let e: ExternalAgentRecord = serde_json::from_value(serde_json::json!({
      "id": "00000000-0000-4000-8000-000000000002",
      "kind": "openai_api", "name": "API"
    }))
    .expect("legacy external parses");
    assert_eq!(e.updated_at_ms, 0);
  }


  #[test]
  fn cue_role_and_template_lww_deletion_not_resurrected() {
    let cue_profile = |uid: &str, name: &str| crate::storage::CueAgentProfile {
      agent_uid: uid.to_string(),
      session_uid: "s1".to_string(),
      name: name.to_string(),
      description: None,
      avatar_url: None,
      is_manus: false,
      is_custom: true,
      role_prompt: None,
    };
    // Local: custom role deleted at stamp 200, active moved.
    let mut local = make_test_account(
      ProviderId::cue(),
      "00000000-0000-4000-8000-0000000000c1",
      "cue",
    );
    local.cue_agents = vec![cue_profile("base", "基础")];
    local.active_cue_agent_uid = Some("base".to_string());
    local.cue_agents_updated_at_ms = 200;
    // Older snapshot still has the deleted role: no resurrection.
    let mut stale = local.clone();
    stale.cue_agents.push(cue_profile("custom-role-x", "deleted-role"));
    stale.active_cue_agent_uid = Some("custom-role-x".to_string());
    stale.cue_agents_updated_at_ms = 100;
    SessionManager::merge_cue_agents(&mut local, &stale);
    assert_eq!(local.cue_agents.len(), 1);
    assert_eq!(local.active_cue_agent_uid.as_deref(), Some("base"));
    // Newer rename + selection propagates whole.
    let mut newer = local.clone();
    newer.cue_agents[0].name = "新名".to_string();
    newer.cue_agents_updated_at_ms = 300;
    SessionManager::merge_cue_agents(&mut local, &newer);
    assert_eq!(local.cue_agents[0].name, "新名");
    assert_eq!(local.cue_agents_updated_at_ms, 300);
    // Legacy both-unstamped: union + fill active.
    let mut legacy = make_test_account(
      ProviderId::cue(),
      "00000000-0000-4000-8000-0000000000c1",
      "cue",
    );
    let mut legacy_in = legacy.clone();
    legacy_in.cue_agents = vec![cue_profile("r1", "角色一")];
    legacy_in.active_cue_agent_uid = Some("r1".to_string());
    SessionManager::merge_cue_agents(&mut legacy, &legacy_in);
    assert_eq!(legacy.cue_agents.len(), 1);
    assert_eq!(legacy.active_cue_agent_uid.as_deref(), Some("r1"));

    // Topic-switch selection stamps (switch_direct_chat_topic):
    // even with a skewed local clock the stamp moves past the
    // previous one, so a stale peer snapshot cannot revert it.
    let mut switched = make_test_account(
      ProviderId::cue(),
      "00000000-0000-4000-8000-0000000000c1",
      "cue",
    );
    switched.cue_agents = vec![cue_profile("base", "基础"), cue_profile("role2", "角色二")];
    switched.active_cue_agent_uid = Some("base".to_string());
    switched.cue_agents_updated_at_ms = 200;
    let stale_peer = switched.clone();
    assert!(SessionManager::apply_cue_topic_selection(
      &mut switched,
      "role2".to_string(),
      150,
    ));
    assert_eq!(switched.active_cue_agent_uid.as_deref(), Some("role2"));
    assert_eq!(switched.cue_agents_updated_at_ms, 201);
    SessionManager::merge_cue_agents(&mut switched, &stale_peer);
    assert_eq!(
      switched.active_cue_agent_uid.as_deref(),
      Some("role2"),
      "stale snapshot must not revert topic-switch selection"
    );
    // Unknown role: no write, no stamp.
    assert!(!SessionManager::apply_cue_topic_selection(
      &mut switched,
      "missing".to_string(),
      999,
    ));
    assert_eq!(switched.active_cue_agent_uid.as_deref(), Some("role2"));
    assert_eq!(switched.cue_agents_updated_at_ms, 201);

    // Prompt templates: whole-list clock carries deletion.
    let tpl = |id: &str, title: &str, ts: u64| PromptTemplate {
      id: id.to_string(),
      shortcut: id.to_string(),
      title: title.to_string(),
      content: "内容".to_string(),
      updated_at_ms: ts,
    };
    let mut list = vec![tpl("keep", "保留", 100)];
    let mut list_ts = 200u64; // "gone" deleted at 200
    SessionManager::merge_prompt_templates(
      &mut list,
      &mut list_ts,
      vec![tpl("keep", "保留", 100), tpl("gone", "已删", 100)],
      100,
    );
    assert_eq!(list.len(), 1, "older snapshot must not resurrect deleted template");
    assert_eq!(list_ts, 200);
    // Newer list replaces whole (edit + delete propagate).
    SessionManager::merge_prompt_templates(
      &mut list,
      &mut list_ts,
      vec![tpl("keep", "renamed", 300)],
      300,
    );
    assert_eq!(list[0].title, "renamed");
    assert_eq!(list_ts, 300);
    // Legacy union with per-item clock.
    let mut legacy_list = vec![tpl("a", "旧", 10)];
    let mut legacy_ts = 0u64;
    SessionManager::merge_prompt_templates(
      &mut legacy_list,
      &mut legacy_ts,
      vec![tpl("a", "new", 20), tpl("b", "乙", 0)],
      0,
    );
    assert_eq!(legacy_list.len(), 2);
    assert_eq!(legacy_list[0].title, "new");

    // Relay templates: part of group metadata LWW.
    let relay = |id: &str, ts: u64| GroupRelayTemplate {
      id: id.to_string(),
      name: id.to_string(),
      description: String::new(),
      steps: Vec::new(),
      created_at_ms: 1,
      updated_at_ms: ts,
    };
    let mut group = make_group("g1", "群", 200);
    group.relay_templates = vec![relay("keep", 100)];
    let mut stale_group = make_group("g1", "群", 100);
    stale_group.relay_templates = vec![relay("keep", 100), relay("gone", 100)];
    assert!(!SessionManager::merge_group_record(&mut group, stale_group));
    assert_eq!(group.relay_templates.len(), 1, "deleted relay template stays deleted");
    let mut newer_group = make_group("g1", "群", 300);
    newer_group.relay_templates = Vec::new();
    assert!(SessionManager::merge_group_record(&mut group, newer_group));
    assert!(group.relay_templates.is_empty(), "newer whole list deletes relay templates");
  }

  #[test]
  fn subset_export_filtered_members_refilled_commander_restored() {
    let key = |n: u8| AccountKey {
      provider_id: ProviderId::muse(),
      uuid: format!("00000000-0000-4000-8000-00000000000{n}"),
    };
    let (keep, filtered, deleted) = (key(1), key(2), key(3));
    let role = |m: &AccountKey, r: &str| GroupMemberRole {
      member: m.clone(),
      role: r.to_string(),
      cue_agent_uid: None,
      work_note: String::new(),
      work_note_updated_at_ms: 0,
    };
    let mut existing = make_group("g1", "旧名", 100);
    existing.members = vec![keep.clone(), filtered.clone(), deleted.clone()];
    existing.member_roles = vec![role(&filtered, "指挥")];
    existing.thread_bindings = vec![GroupThreadBinding {
      member: filtered.clone(),
      thread_url: "https://example.com/t/cmd".to_string(),
      updated_at_ms: 0,
    }];
    existing.commander = Some(filtered.clone());

    // Subset export at a NEWER stamp: filtered member omitted and
    // commander rewritten to first kept member; deleted member
    // genuinely removed by sender. Marker distinguishes them.
    let mut incoming = make_group("g1", "新名", 200);
    incoming.members = vec![keep.clone()];
    incoming.commander = Some(keep.clone());
    SessionManager::reconcile_bundle_group_members(
      &mut incoming,
      Some(&existing),
      |_| true,
      std::slice::from_ref(&filtered),
    );
    assert_eq!(incoming.members, vec![keep.clone(), filtered.clone()]);
    assert_eq!(incoming.commander, Some(filtered.clone()), "commander restored");
    assert_eq!(incoming.member_roles.len(), 1);
    assert_eq!(incoming.thread_bindings.len(), 1);

    let mut local = existing.clone();
    assert!(SessionManager::merge_group_record(&mut local, incoming));
    assert_eq!(local.name, "新名");
    assert_eq!(local.members, vec![keep, filtered.clone()]);
    assert_eq!(local.commander, Some(filtered));
  }

  #[test]
  fn member_removal_stamps_group_metadata_all_delete_paths() {
    let key = |pid: ProviderId, uuid: &str| AccountKey {
      provider_id: pid,
      uuid: uuid.to_string(),
    };
    let muse = key(ProviderId::muse(), "00000000-0000-4000-8000-000000000001");
    let cue_role = key(
      ProviderId::cue(),
      "00000000-0000-4000-8000-000000000002#role_x",
    );
    let custom = key(
      ProviderId::parse("custom-site1").unwrap_or_else(ProviderId::muse),
      "00000000-0000-4000-8000-000000000003",
    );
    let survivor = key(ProviderId::hark(), "00000000-0000-4000-8000-000000000004");
    let mk = || {
      let mut g = make_group("g1", "群", 100);
      g.members = vec![
        muse.clone(),
        cue_role.clone(),
        custom.clone(),
        survivor.clone(),
      ];
      g.commander = Some(muse.clone());
      vec![g]
    };
    // Account deletion predicate (base key match).
    let mut groups = mk();
    assert_eq!(
      SessionManager::remove_group_members_and_stamp(
        &mut groups,
        |m| base_account_key(m) == muse,
        50
      ),
      1
    );
    assert_eq!(groups[0].metadata_updated_at_ms, 101, "monotonic stamp past old clock");
    assert_eq!(groups[0].commander, Some(cue_role.clone()));
    // Older snapshot cannot resurrect the removed member/commander.
    let stale = mk().into_iter().next().unwrap();
    assert!(!SessionManager::merge_group_record(&mut groups[0], stale));
    assert!(!groups[0].members.contains(&muse));
    // Cue role deletion predicate (exact role key).
    let mut groups = mk();
    SessionManager::remove_group_members_and_stamp(&mut groups, |m| m == &cue_role, 200);
    assert!(!groups[0].members.contains(&cue_role));
    assert_eq!(groups[0].metadata_updated_at_ms, 200);
    // Custom-provider deletion predicate (provider match) + commander fix.
    let mut groups = mk();
    groups[0].commander = Some(custom.clone());
    SessionManager::remove_group_members_and_stamp(
      &mut groups,
      |m| m.provider_id == custom.provider_id,
      200,
    );
    assert!(!groups[0].members.contains(&custom));
    assert_eq!(groups[0].commander, Some(muse.clone()));
    assert_eq!(groups[0].metadata_updated_at_ms, 200);
    // No-op removal does not stamp.
    let mut groups = mk();
    assert_eq!(
      SessionManager::remove_group_members_and_stamp(&mut groups, |_| false, 999),
      0
    );
    assert_eq!(groups[0].metadata_updated_at_ms, 100);
  }

  #[test]
  fn external_local_host_display_copy_never_resurrects() {
    let mk = |kind: ExternalAgentKind, key: &str, command: &str, host: Option<&str>| {
      ExternalAgentRecord {
        id: "00000000-0000-4000-8000-000000000002".to_string(),
        kind,
        name: "成员".to_string(),
        base_url: "https://api.example.com".to_string(),
        api_key: key.to_string(),
        model: "m1".to_string(),
        command: command.to_string(),
        args: Vec::new(),
        workdir: None,
        created_at_ms: 1,
        provider_preset: String::new(),
        supports_vision: false,
        enable_computer_use: false,
        host_device_id: host.map(ToString::to_string),
        host_device_name: None,
        updated_at_ms: 200,
      }
    };
    // Deleted host OpenAI member, peer display copy (host=us, empty key).
    assert!(SessionManager::external_is_local_host_display_copy(
      &mk(ExternalAgentKind::OpenaiApi, "", "", Some("dev-host")),
      "dev-host"
    ));
    // Full restore copy (key present) may create.
    assert!(!SessionManager::external_is_local_host_display_copy(
      &mk(ExternalAgentKind::OpenaiApi, "k1", "", Some("dev-host")),
      "dev-host"
    ));
    // Remote-hosted display copy is a normal remote member here.
    assert!(!SessionManager::external_is_local_host_display_copy(
      &mk(ExternalAgentKind::OpenaiApi, "", "", Some("dev-other")),
      "dev-host"
    ));
    // CLI display copy (empty command, host=us).
    assert!(SessionManager::external_is_local_host_display_copy(
      &mk(ExternalAgentKind::LocalCli, "", "", Some("dev-host")),
      "dev-host"
    ));
    assert!(!SessionManager::external_is_local_host_display_copy(
      &mk(ExternalAgentKind::LocalCli, "", "claude", Some("dev-host")),
      "dev-host"
    ));
    // No host binding: pure API member, empty key is legitimate.
    assert!(!SessionManager::external_is_local_host_display_copy(
      &mk(ExternalAgentKind::OpenaiApi, "", "", None),
      "dev-host"
    ));
  }

  #[test]
  fn cue_listener_stop_and_generation_cleanup() {
    let temp_dir = std::env::temp_dir().join(format!("maam-cue-listener-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let uuid = "00000000-0000-4000-8000-0000000000c9";
    let (tx, rx) = tokio::sync::watch::channel(false);
    mgr
      .cue_listeners
      .lock()
      .unwrap()
      .insert(uuid.to_string(), (7, tx));
    assert!(mgr.stop_cue_realtime_listener(uuid));
    assert!(*rx.borrow(), "old listener receives stop signal");
    assert!(mgr.cue_listeners.lock().unwrap().is_empty());
    assert!(!mgr.stop_cue_realtime_listener(uuid));
    // Old generation cleanup must not delete the restarted listener.
    let (tx2, _rx2) = tokio::sync::watch::channel(false);
    let mut map = mgr.cue_listeners.lock().unwrap();
    map.insert(uuid.to_string(), (8, tx2));
    assert!(!SessionManager::remove_cue_listener_if_generation(&mut map, uuid, 7));
    assert!(map.contains_key(uuid));
    assert!(SessionManager::remove_cue_listener_if_generation(&mut map, uuid, 8));
    assert!(map.is_empty());
    drop(map);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn http_403_never_logout_gemini_xiaodou_dot_consistent() {
    use crate::protocol_gemini::{
      classify_gemini_app_response, classify_gemini_stream_response, GeminiAppResponseClass,
      GeminiStreamResponseClass,
    };
    assert_eq!(
      classify_gemini_app_response(403, "accounts.google.com", "/ServiceLogin"),
      GeminiAppResponseClass::FallbackBlocked
    );
    assert_eq!(
      classify_gemini_stream_response(403, "gemini.google.com", "/_/StreamGenerate"),
      GeminiStreamResponseClass::Blocked
    );
    assert!(!crate::protocol_xiaodou::xiaodou_http_is_needs_auth(403));
    assert!(crate::protocol_xiaodou::xiaodou_http_is_needs_auth(401));
    assert!(!crate::protocol_dot::dot_http_is_needs_auth(403));
    assert!(crate::protocol_dot::dot_http_is_needs_auth(401));
    // Dot OAuth refresh: 403 never conclusive, even with a grant code.
    assert!(!crate::protocol_dot::dot_oauth_refresh_is_conclusive(
      403,
      Some("invalid_grant")
    ));
    assert!(!crate::protocol_dot::dot_oauth_refresh_is_conclusive(429, None));
    assert!(!crate::protocol_dot::dot_oauth_refresh_is_conclusive(500, None));
    assert!(crate::protocol_dot::dot_oauth_refresh_is_conclusive(
      400,
      Some("invalid_grant")
    ));
    assert!(!crate::protocol_dot::dot_oauth_refresh_is_conclusive(
      401,
      Some("invalid_client")
    ));
  }

  fn cue_test_msg(
    id: &str,
    role: &str,
    content: &str,
    created_at_ms: u64,
    remote_id: Option<&str>,
  ) -> GroupChatMessage {
    GroupChatMessage {
      id: id.to_string(),
      role: role.to_string(),
      sender: None,
      sender_name: String::new(),
      content: content.to_string(),
      created_at_ms,
      status: GroupReplyStatus::Done,
      targets: Vec::new(),
      error: None,
      stage_label: None,
      hop_depth: 0,
      auto_routed_channel: None,
      media: Vec::new(),
      pending_approval: None,
      remote_id: remote_id.map(str::to_string),
      remote_ids: Vec::new(),
      note_actions: Vec::new(),
      reply_to_id: None,
      task: None,
      extra: Default::default(),
    }
  }

  fn cue_already_local(
    active: &mut Vec<GroupChatMessage>,
    archived: &mut [DirectChatTopic],
    known: &HashSet<String>,
    remote_id: &str,
    role: &str,
    content: &str,
    created_at_ms: u64,
  ) -> (bool, bool) {
    SessionManager::cue_remote_already_local(
      active,
      archived,
      known,
      remote_id,
      role,
      content,
      created_at_ms,
      &[],
    )
  }

  #[test]
  fn cue_merge_dedup_multi_segment_and_known_ids() {
    // Local placeholder shows both segments combined and binds only
    // the last segment id; the first segment re-import must skip
    // even without the known-id set (restart case)...
    let mut active = vec![
      cue_test_msg("u1", "user", "问题", 1_000, Some("ru1")),
      cue_test_msg(
        "local-1",
        "assistant",
        "第一段内容\n\n第二段内容",
        2_000,
        Some("seg2"),
      ),
    ];
    let mut archived: Vec<DirectChatTopic> = Vec::new();
    let known: HashSet<String> = HashSet::new();
    let (handled, mutated) =
      cue_already_local(&mut active, &mut archived, &known, "seg1", "assistant", "第一段内容", 1_500);
    assert!(handled);
    // Content match absorbs seg1 into the persisted id set (self-heal).
    assert!(mutated);
    assert!(active[1].remote_ids.iter().any(|id| id == "seg1"));
    assert_eq!(active.len(), 2);
    // ...and with the known-id set every segment skips by id alone,
    // whatever its content.
    let known: HashSet<String> = ["seg1".to_string(), "seg2".to_string()].into_iter().collect();
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "seg1", "assistant", "改写过的第一段", 1_500);
    assert!(handled);
  }

  #[test]
  fn cue_persisted_remote_ids_skip_import_after_restart() {
    // Combined bubble persisted with its full segment set, then
    // reloaded from JSON (restart / cross-device: in-memory known
    // set is empty). Every segment skips by id alone, even if the
    // server-side segment text no longer matches the bubble.
    let mut bubble = cue_test_msg(
      "local-1",
      "assistant",
      "第一段内容\n\n第二段内容",
      2_000,
      Some("seg2"),
    );
    bubble.absorb_remote_ids(["seg1", "seg2"]);
    let reloaded: GroupChatMessage =
      serde_json::from_str(&serde_json::to_string(&bubble).unwrap()).unwrap();
    assert_eq!(reloaded.remote_ids, vec!["seg1".to_string(), "seg2".to_string()]);

    let mut active = vec![
      cue_test_msg("u1", "user", "问题", 1_000, Some("ru1")),
      reloaded,
    ];
    let mut archived: Vec<DirectChatTopic> = Vec::new();
    let known: HashSet<String> = HashSet::new();
    for seg in ["seg1", "seg2"] {
      let (handled, mutated) =
        cue_already_local(&mut active, &mut archived, &known, seg, "assistant", "改写过的段落", 1_500);
      assert!(handled && !mutated, "segment {seg} must skip by persisted id");
    }
    assert_eq!(active.len(), 2);

    // The collected known set (what merge_cue_remote_messages builds
    // from persisted bubbles) contains the whole set.
    let mut collected: HashSet<String> = HashSet::new();
    SessionManager::collect_cue_persisted_remote_ids(active.iter(), &mut collected);
    assert!(collected.contains("seg1") && collected.contains("seg2"));

    // A genuinely new segment id with new content still imports.
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "seg3", "assistant", "全新段落", 3_000);
    assert!(!handled);
  }

  #[test]
  fn cue_merge_dedup_delta_id_vs_chat_id_and_long_generation() {
    // Placeholder bound to the delta target id; history carries the
    // same reply under the chat id, generated over 180s later.
    let mut active = vec![
      cue_test_msg("u1", "user", "问题", 1_000, Some("ru1")),
      cue_test_msg("local-1", "assistant", "同一回复", 2_000, Some("delta-target")),
    ];
    let mut archived: Vec<DirectChatTopic> = Vec::new();
    let known: HashSet<String> = HashSet::new();
    let (handled, _) = cue_already_local(
      &mut active,
      &mut archived,
      &known,
      "chat-1",
      "assistant",
      "同一回复",
      602_000,
    );
    assert!(handled);

    // Unbound placeholder, exact content, >180s: handled and bound.
    let mut active = vec![
      cue_test_msg("u1", "user", "问题", 1_000, Some("ru1")),
      cue_test_msg("local-1", "assistant", "慢回复", 2_000, None),
    ];
    let (handled, mutated) = cue_already_local(
      &mut active,
      &mut archived,
      &known,
      "chat-2",
      "assistant",
      "慢回复",
      602_000,
    );
    assert!(handled && mutated);
    assert_eq!(active[1].remote_id.as_deref(), Some("chat-2"));
  }

  #[test]
  fn cue_merge_dedup_keeps_legit_identical_replies() {
    let mut archived: Vec<DirectChatTopic> = Vec::new();
    let known: HashSet<String> = HashSet::new();
    // Same reply text in a later turn is a new bubble, not a dup:
    // the earlier placeholder sits before the prompting user msg.
    let mut active = vec![
      cue_test_msg("u1", "user", "问题一", 1_000, Some("ru1")),
      cue_test_msg("local-1", "assistant", "好的", 2_000, Some("a1")),
      cue_test_msg("u2", "user", "问题二", 5_000, Some("ru2")),
    ];
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "a2", "assistant", "好的", 6_000);
    assert!(!handled);
    // The first turn's own re-import still dedups.
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "a1x", "assistant", "好的", 2_500);
    assert!(handled);

    // Two identical server messages in history: the imported cue-
    // bubble never content-matches, so the second one pushes.
    let mut active = vec![
      cue_test_msg("cue-ru1", "user", "问题", 1_000, Some("ru1")),
      cue_test_msg("cue-a1", "assistant", "好的", 2_000, Some("a1")),
    ];
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "a2", "assistant", "好的", 3_000);
    assert!(!handled);
  }

  #[test]
  fn cue_merge_dedup_checks_archived_and_cue_id_and_user_window() {
    let known: HashSet<String> = HashSet::new();
    // Archived copy (remote_id or cue-{id}) blocks re-push to active.
    let mut active = vec![cue_test_msg("u1", "user", "问题", 1_000, Some("ru1"))];
    let mut archived = vec![DirectChatTopic {
      id: "topic-1".to_string(),
      title: "旧话题".to_string(),
      thread_url: None,
      last_remote_event_id: None,
      updated_at_ms: 0,
      messages: vec![cue_test_msg("cue-x1", "assistant", "归档回复", 2_000, Some("x1"))],
      extra: Default::default(),
    }];
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "x1", "assistant", "归档回复", 2_000);
    assert!(handled);

    // Existing cue-{id} bubble with unbound remote_id: bind, no push.
    let mut active = vec![
      cue_test_msg("u1", "user", "问题", 1_000, Some("ru1")),
      cue_test_msg("cue-y1", "assistant", "已导入", 2_000, None),
    ];
    let mut archived: Vec<DirectChatTopic> = Vec::new();
    let (handled, mutated) =
      cue_already_local(&mut active, &mut archived, &known, "y1", "assistant", "已导入", 2_000);
    assert!(handled && mutated);
    assert_eq!(active[1].remote_id.as_deref(), Some("y1"));

    // Repeated identical user prompt far apart must not bind the old
    // remote id to the new placeholder.
    let mut active = vec![cue_test_msg("u-new", "user", "继续", 1_000_000, None)];
    let (handled, _) =
      cue_already_local(&mut active, &mut archived, &known, "ru-old", "user", "继续", 1_000);
    assert!(!handled);
    assert!(active[0].remote_id.is_none());
  }

  #[tokio::test]
  async fn clear_group_messages_tombstones_and_guards_in_flight() {
    let temp_dir = std::env::temp_dir().join(format!("maam-clear-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");
    let u1 = "00000000-0000-4000-8000-0000000000c1";
    let k1 = AccountKey { provider_id: ProviderId::muse(), uuid: u1.to_string() };
    let msg = |id: &str, status: GroupReplyStatus| GroupChatMessage {
      id: id.to_string(),
      role: "assistant".to_string(),
      sender: Some(k1.clone()),
      sender_name: "m1".to_string(),
      content: "x".to_string(),
      created_at_ms: 100,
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
    };
    let group = |id: &str, messages: Vec<GroupChatMessage>| GroupChatRecord {
      id: id.to_string(),
      name: id.to_string(),
      members: vec![k1.clone()],
      created_at_ms: 50,
      messages,
      shared_context: "ctx".to_string(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: vec![GroupThreadBinding {
        member: k1.clone(),
        thread_url: "https://example.com/thread".to_string(),
        updated_at_ms: 60,
      }],
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: vec![serde_json::from_value(serde_json::json!({
        "id": "card-1", "title": "t", "createdAtMs": 90, "updatedAtMs": 90,
      })).unwrap()],
      relay_templates: Vec::new(),
      automation: Default::default(),
      metadata_updated_at_ms: 70,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    };
    let mut initial = make_test_store(vec![make_test_account(ProviderId::muse(), u1, "m1")]);
    initial.group_chats = vec![
      group("g-done", vec![msg("m1", GroupReplyStatus::Done)]),
      group("g-live", vec![msg("m2", GroupReplyStatus::Streaming)]),
    ];
    save_store_atomic(&store_path, &initial).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    // In-flight round refuses clear (same guard as new topic).
    // (Set Streaming after load: startup recovery would otherwise
    // settle the persisted Streaming copy to Done/Error.)
    {
      let mut locked = mgr.inner.lock().await;
      let live = locked
        .store
        .group_chats
        .iter_mut()
        .find(|g| g.id == "g-live")
        .unwrap();
      live.messages[0].status = GroupReplyStatus::Streaming;
    }
    assert!(mgr.clear_group_messages("g-live".to_string()).await.is_err());

    let snap = mgr.clear_group_messages("g-done".to_string()).await.unwrap();
    let cleared = snap.group_chats.iter().find(|g| g.id == "g-done").unwrap();
    assert!(cleared.messages.is_empty());
    assert!(cleared.task_cards.is_empty());
    assert!(cleared.messages_cleared_at_ms > 100);
    assert!(cleared.metadata_updated_at_ms > 70);
    // Clear keeps bindings and shared context (unlike new topic).
    assert_eq!(cleared.thread_bindings.len(), 1);
    assert_eq!(cleared.shared_context, "ctx");
    let first_watermark = cleared.messages_cleared_at_ms;

    // New topic advances the watermark again and drops bindings.
    let snap = mgr
      .start_group_new_topic("g-done".to_string(), true)
      .await
      .unwrap();
    let topic = snap.group_chats.iter().find(|g| g.id == "g-done").unwrap();
    assert!(topic.messages_cleared_at_ms > first_watermark);
    assert!(topic.thread_bindings.is_empty());
    assert_eq!(topic.shared_context, "ctx");

    // Watermark persists across reload.
    let reloaded = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    let persisted = reloaded.group_chats.iter().find(|g| g.id == "g-done").unwrap();
    assert_eq!(persisted.messages_cleared_at_ms, topic.messages_cleared_at_ms);
    assert!(persisted.messages.is_empty() && persisted.task_cards.is_empty());
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn persist_error_sanitize_keeps_table_and_redacts_secrets_and_paths() {
    let raw = "保存本地数据失败：UNIQUE constraint failed: accounts.uuid at /home/someone/app/accounts.db cookie=sessionsecretvalue token: abcdefghijklmnopqrstuvwxyz0123456789 Bearer shortsecret https://example.com/callback?code=oauthsecret";
    let clean = sanitize_persist_error(raw);
    assert!(clean.contains("accounts.uuid"), "{clean}");
    assert!(clean.contains("<path>/accounts.db"), "{clean}");
    assert!(!clean.contains("someone"), "{clean}");
    assert!(!clean.contains("sessionsecretvalue"), "{clean}");
    assert!(
      !clean.contains("abcdefghijklmnopqrstuvwxyz0123456789"),
      "{clean}"
    );
    assert!(!clean.contains("shortsecret"), "{clean}");
    assert!(!clean.contains("oauthsecret"), "{clean}");
    assert_eq!(
      persist_error_category("database or disk is full"),
      "disk_full"
    );
    assert_eq!(persist_error_category("database is locked"), "locked");
    assert_eq!(
      persist_error_category("UNIQUE constraint failed: accounts.uuid"),
      "constraint"
    );
    assert_eq!(
      persist_error_category("attempt to write a readonly database"),
      "readonly_or_permission"
    );
  }

  #[tokio::test]
  async fn last_committed_failure_keeps_value_pending_notice_and_log_then_recovers() {
    let temp_dir =
      std::env::temp_dir().join(format!("maam-last-committed-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000001".to_string(),
    };
    {
      let mut locked = mgr.inner.lock().await;
      // Drive the failure handler directly: breaking real storage
      // (disk full / locked DB) is not reproducible in a unit test,
      // and commit_last_committed only routes persist_metadata's
      // Err into this handler while keeping the in-memory value.
      locked.store.last_committed = Some(key.clone());
      locked.note_last_committed_persist_failure(
        &key,
        "保存本地数据失败：database or disk is full at /home/someone/app/accounts.db cookie=topsecret",
      );
      assert_eq!(locked.store.last_committed, Some(key.clone()));
      assert!(locked.pending_persist);
      assert!(!locked.pending_persist_all);
      assert_eq!(
        locked.notice.as_deref(),
        Some(LAST_COMMITTED_PERSIST_NOTICE)
      );
      // Background retry with healthy storage lands the value and
      // clears pending plus our failure notice.
      locked.flush_pending_persist();
      assert!(!locked.pending_persist);
      assert_eq!(locked.notice, None);
      assert_eq!(locked.store.last_committed, Some(key.clone()));
    }
    let log = std::fs::read_to_string(temp_dir.join("logs/persist-errors.log")).unwrap();
    assert!(log.contains("last_committed"), "{log}");
    assert!(log.contains("disk_full"), "{log}");
    assert!(log.contains("<path>/accounts.db"), "{log}");
    assert!(!log.contains("someone"), "{log}");
    assert!(!log.contains("topsecret"), "{log}");
    // The retried save really persisted: a fresh manager restores it.
    let snap = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    assert_eq!(snap.last_committed, Some(key));
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn commit_last_committed_success_sets_value_without_pending_or_notice() {
    let temp_dir =
      std::env::temp_dir().join(format!("maam-last-committed-ok-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let key = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000002".to_string(),
    };
    {
      let mut locked = mgr.inner.lock().await;
      locked.notice = None;
      locked.commit_last_committed(&key);
      assert_eq!(locked.store.last_committed, Some(key.clone()));
      assert!(!locked.pending_persist);
      assert_eq!(locked.notice, None);
    }
    let snap = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    assert_eq!(snap.last_committed, Some(key));
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn auto_push_pauses_while_account_opening_but_not_forever() {
    assert!(!SessionManager::should_pause_auto_push_for_opening(None, 1000));
    assert!(SessionManager::should_pause_auto_push_for_opening(
      Some(1000),
      1000
    ));
    assert!(SessionManager::should_pause_auto_push_for_opening(
      Some(1000),
      1000 + 119_999
    ));
    assert!(!SessionManager::should_pause_auto_push_for_opening(
      Some(1000),
      1000 + 120_000
    ));
  }

  #[test]
  fn restore_guard_blocks_same_account_short_lived_restore_only() {
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000003".to_string(),
    };
    let other = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: key.uuid.clone(),
    };
    let now = 10_000_000_000u64;
    assert!(!SessionManager::restore_guard_blocks(None, &key, now));
    assert!(SessionManager::restore_guard_blocks(
      Some((&key, now - 30_000)),
      &key,
      now
    ));
    assert!(!SessionManager::restore_guard_blocks(
      Some((&other, now - 30_000)),
      &key,
      now
    ));
    // Stale record from a week ago never blocks a fresh restore.
    assert!(!SessionManager::restore_guard_blocks(
      Some((&key, now - 8 * 24 * 60 * 60 * 1000)),
      &key,
      now
    ));
  }

  fn make_minimal_snapshot() -> ManagerSnapshot {
    ManagerSnapshot {
      platform: "android",
      providers: Vec::new(),
      accounts: Vec::new(),
      selected_provider_id: ProviderId::muse(),
      active_account: None,
      switching_account: None,
      warm_accounts: Vec::new(),
      last_committed: None,
      pending_cleanup: Vec::new(),
      conflicts: Vec::new(),
      notice: None,
      modal_active: false,
      settings: AppSettings::default(),
      global_shortcut_active: false,
      global_shortcut_error: None,
      group_chats: Vec::new(),
      history_starts: HashMap::new(),
      active_group_id: None,
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      account_errors: Vec::new(),
      cue_browser_waiting_uuid: None,
      hark_browser_waiting_uuid: None,
      dot_browser_waiting_uuid: None,
      dot_oauth_authorize_url: None,
      official_relay_url: None,
      official_server_url: None,
      protocol_capture_enabled: false,
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      self_hosted_sync_status: Default::default(),
      local_device_id: String::new(),
      local_device_name: String::new(),
      remote_hosts: Vec::new(),
      remote_control_sync_allowed: false,
      cloud_account: Default::default(),
      app_lock: Default::default(),
    }
  }

  #[test]
  fn delta_payload_first_emit_is_full_then_only_changed_domains() {
    let mut throttle = EmitThrottle::default();
    let snap = make_minimal_snapshot();
    let first = build_delta_payload(&mut throttle, &snap).expect("first emit");
    assert_eq!(first["__delta"], serde_json::json!(false));
    assert_eq!(first["seq"], serde_json::json!(1));
    assert!(first["snapshot"].is_object());

    // Only the notice domain changes: the delta must carry nothing else,
    // so unchanged bulky domains (accounts/groupChats/notes/...) are
    // neither serialized nor re-parsed by the frontend.
    let mut next = snap.clone();
    next.notice = Some("hello".to_string());
    let delta = build_delta_payload(&mut throttle, &next).expect("delta emit");
    assert_eq!(delta["__delta"], serde_json::json!(true));
    assert_eq!(delta["seq"], serde_json::json!(2));
    let changed = delta["changed"].as_object().expect("changed map");
    assert_eq!(changed.len(), 1);
    assert_eq!(changed["notice"], serde_json::json!("hello"));
  }

  #[test]
  fn delta_payload_no_change_emits_nothing_and_keeps_seq() {
    let mut throttle = EmitThrottle::default();
    let snap = make_minimal_snapshot();
    assert!(build_delta_payload(&mut throttle, &snap).is_some());
    // Identical snapshot: no emit, and no seq consumed (a gap would make
    // the frontend fall back to a full snapshot pull).
    assert!(build_delta_payload(&mut throttle, &snap).is_none());
    let mut next = snap.clone();
    next.modal_active = true;
    let delta = build_delta_payload(&mut throttle, &next).expect("delta emit");
    assert_eq!(delta["seq"], serde_json::json!(2));
  }

  #[test]
  fn snapshot_slimming_strips_bodies_and_secrets() {
    let notes = vec![NoteRecord {
      id: "n1".to_string(),
      title: "t".to_string(),
      content: "x".repeat(4096),
      tags: Vec::new(),
      pinned: false,
      source_label: None,
      created_at_ms: 1,
      updated_at_ms: 2,
    }];
    let slim_notes = slim_notes_for_snapshot(&notes);
    assert_eq!(slim_notes[0].title, "t");
    assert!(slim_notes[0].content.is_empty());

    let templates = vec![PromptTemplate {
      id: "tpl1".to_string(),
      shortcut: "s".to_string(),
      title: "t".to_string(),
      content: "y".repeat(4096),
      updated_at_ms: 0,
    }];
    let slim_templates = slim_prompt_templates_for_snapshot(&templates);
    assert_eq!(slim_templates[0].shortcut, "s");
    assert!(slim_templates[0].content.is_empty());

    let agents = vec![ExternalAgentRecord {
      id: "ext1".to_string(),
      kind: ExternalAgentKind::OpenaiApi,
      name: "agent".to_string(),
      base_url: "https://example.invalid/v1".to_string(),
      api_key: "secret-key".to_string(),
      model: "model-x".to_string(),
      command: String::new(),
      args: Vec::new(),
      workdir: None,
      created_at_ms: 1,
      provider_preset: String::new(),
      supports_vision: false,
      enable_computer_use: false,
      host_device_id: None,
      host_device_name: None,
      updated_at_ms: 0,
    }];
    let slim_agents = slim_external_agents_for_snapshot(&agents);
    assert_eq!(slim_agents[0].name, "agent");
    assert!(slim_agents[0].api_key.is_empty());
    if cfg!(desktop) {
      assert!(slim_agents[0].base_url.is_empty());
      assert!(slim_agents[0].model.is_empty());
    } else {
      // Mobile still displays model/baseUrl from the snapshot.
      assert_eq!(slim_agents[0].base_url, "https://example.invalid/v1");
      assert_eq!(slim_agents[0].model, "model-x");
    }

    let pools = vec![ProxyPool {
      id: "pool1".to_string(),
      name: "pool".to_string(),
      proxies: vec!["socks5://127.0.0.1:1080".to_string()],
      timezone: None,
      subscription_url: Some("https://example.invalid/sub".to_string()),
      node_filter: Some("filter".to_string()),
      subscription_nodes: vec![SubscriptionNode {
        id: "node1".to_string(),
        name: "Node 1".to_string(),
        protocol: "vless".to_string(),
        server: "example.invalid".to_string(),
        port: 443,
        outbound: serde_json::json!({"type": "vless", "uuid": "secret"}),
        enabled: true,
      }],
      subscription_updated_at_ms: Some(1),
      bypass_tun: true,
      dynamic_rotating: false,
      updated_at_ms: 2,
    }];
    let slim_pools = slim_proxy_pools_for_snapshot(&pools);
    assert_eq!(slim_pools[0].name, "pool");
    assert!(slim_pools[0].proxies.is_empty());
    assert!(slim_pools[0].subscription_url.is_none());
    if cfg!(desktop) {
      assert!(slim_pools[0].subscription_nodes.is_empty());
    } else {
      // Mobile keeps node id/name/enabled for the pinned-node display
      // name, but never the outbound config.
      assert_eq!(slim_pools[0].subscription_nodes.len(), 1);
      let node = &slim_pools[0].subscription_nodes[0];
      assert_eq!(node.id, "node1");
      assert_eq!(node.name, "Node 1");
      assert!(node.enabled);
      assert!(node.protocol.is_empty());
      assert!(node.server.is_empty());
      assert_eq!(node.port, 0);
      assert!(node.outbound.is_null());
      assert!(slim_pools[0].node_filter.is_none());
    }
  }
