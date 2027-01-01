mod app_lock;
mod app_lock_gate;
#[cfg(desktop)]
mod browser_bridge;
mod desktop_tools;
mod doc_extract;
mod extensions;
mod group_orchestrator;
mod group_transport;
#[cfg(desktop)]
mod im_channel;
#[cfg(desktop)]
mod mcp_bridge;
mod note_agent;
mod platform;
mod protocol_client;
mod protocol_cue;
mod protocol_dot;
mod protocol_gemini;
mod protocol_hark;
mod protocol_muse;
mod protocol_xiaodou;
mod providers;
mod proxy_bridge;
mod self_hosted_sync;
mod session_manager;
mod singbox_sidecar;
mod site_adapters;
mod storage;
mod sync_bundle;
mod updater;

use platform::ProxyTestResult;
use session_manager::{
  CachedMediaPayload, ImportSyncBundleResponse, ManagerSnapshot, ScanQrResult, SessionManager,
  APP_TITLE,
};
use site_adapters::SiteAdaptersSnapshot;
use storage::{
  AccountKey, BrowserBridgeStatus, ComputerUseSettings, ExternalAgentKind, ExternalAgentRecord,
  GroupMemberRole, GroupSharedSkill, GroupWorkflowMode, ImChannelConfig, ImChannelRuntimeStatus,
  ImWechatQrPollResult, ImWechatQrStartResult, LocalMcpStatus, McpServerConfig, McpToolTestResult,
  SubscriptionNode,
};
use sync_bundle::{
  CloudSyncConfigQrResult, CloudSyncPushResult, CloudSyncRequestConfig, CloudSyncTestResult,
  ExportSyncBundleResponse, LanSyncShareInfo, WebDavPushResult, WebDavTestResult,
};
#[cfg(desktop)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
use updater::{InstallUpdateOutcome, InstallUpdateRequest, UpdateCheckResult};

#[cfg(desktop)]
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(desktop)]
struct TrayItems {
  toggle: tauri::menu::MenuItem<tauri::Wry>,
  quit: tauri::menu::MenuItem<tauri::Wry>,
}

#[tauri::command]
async fn get_manager_state(webview: tauri::Webview, mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  if let Some(error) = mgr.storage_error().await {
    return Err(error);
  }
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
async fn select_provider(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.select_provider(&app, &provider_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_account(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  raw_cookies: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr
    .add_account(
      &app,
      &provider_id,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      raw_cookies.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn rename_account(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  custom_avatar_url: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr
    .update_account_settings(
      &app,
      &provider_id,
      &uuid,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      custom_avatar_url.as_deref(),
    )
    .await
}

#[tauri::command]
async fn copy_account_cookie(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以复制 Cookie".to_string());
  }
  mgr.copy_account_cookie(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn import_account_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  raw_cookies: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导入 Cookie".to_string());
  }
  mgr
    .import_account_cookies(&app, &provider_id, &uuid, &raw_cookies)
    .await
}

#[tauri::command]
async fn start_cue_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发起 Cue 登录".to_string());
  }
  mgr.start_cue_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn import_cue_token_or_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  raw_input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导入 Cue 凭据".to_string());
  }
  mgr.import_cue_token_or_cookies(&app, &uuid, &raw_input).await
}

#[tauri::command]
async fn refresh_cue_account_status(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.refresh_cue_account_status(&app, &uuid).await
}

#[tauri::command]
async fn sync_cue_agents(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.sync_cue_agents(&app, &uuid).await
}

#[tauri::command]
async fn select_cue_agent(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  agent_uid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.select_cue_agent(&app, &uuid, &agent_uid).await
}

#[tauri::command]
async fn save_cue_custom_role(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: Option<String>,
  name: String,
  session_uid: Option<String>,
  role_prompt: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr
    .save_cue_custom_role(
      &app,
      &uuid,
      role_id.as_deref(),
      &name,
      session_uid.as_deref(),
      role_prompt.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_cue_custom_role(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.delete_cue_custom_role(&app, &uuid, &role_id).await
}

#[tauri::command]
async fn logout_cue_account(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.logout_cue_account(&app, &uuid).await
}

#[tauri::command]
async fn start_xiaodou_qr_login(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<session_manager::XiaodouQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发起小豆扫码登录".to_string());
  }
  mgr.start_xiaodou_qr_login(&uuid).await
}

#[tauri::command]
async fn poll_xiaodou_qr_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  token: String,
) -> Result<session_manager::XiaodouQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以轮询小豆扫码状态".to_string());
  }
  mgr.poll_xiaodou_qr_login(&app, &uuid, &token).await
}

#[tauri::command]
async fn logout_xiaodou_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以退出小豆账号".to_string());
  }
  mgr.logout_xiaodou_account(&app, &uuid).await
}

#[tauri::command]
async fn start_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发起 ChatGPT Dot 授权登录".to_string());
  }
  mgr.start_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以取消 ChatGPT Dot 登录等待".to_string());
  }
  mgr.cancel_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn complete_dot_oauth_callback(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导入 ChatGPT Dot 授权凭据".to_string());
  }
  mgr.complete_dot_oauth_callback(&app, &uuid, &input).await
}

#[tauri::command]
async fn logout_dot_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以退出 ChatGPT Dot 账号".to_string());
  }
  mgr.logout_dot_account(&app, &uuid).await
}

#[tauri::command]
async fn send_xiaodou_sms_code(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
) -> Result<session_manager::XiaodouSmsSendResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发送小豆短信验证码".to_string());
  }
  mgr.send_xiaodou_sms_code(&uuid, &mobile).await
}

#[tauri::command]
async fn login_xiaodou_sms_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以登录小豆账号".to_string());
  }
  mgr.login_xiaodou_sms_code(&app, &uuid, &mobile, &code).await
}

#[tauri::command]
async fn open_xiaodou_sso_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以打开小豆认证窗口".to_string());
  }
  mgr.open_xiaodou_sso_login(&app, &uuid).await
}

#[tauri::command]
async fn check_xiaodou_login_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以同步小豆登录态".to_string());
  }
  mgr.check_xiaodou_login_status(&app, &uuid).await
}

#[tauri::command]
async fn cancel_cue_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以取消浏览器等待".to_string());
  }
  mgr.cancel_cue_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn reopen_hark_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉起 Hark 登录".to_string());
  }
  mgr.reopen_hark_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_hark_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以取消浏览器等待".to_string());
  }
  mgr.cancel_hark_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn send_cue_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发送 Cue 单聊消息".to_string());
  }
  mgr.send_cue_direct_message(&app, &uuid, &content).await
}

#[tauri::command]
async fn clear_cue_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以开启 Cue 新对话".to_string());
  }
  mgr.clear_cue_direct_chat(&app, &uuid).await
}

#[tauri::command]
async fn set_account_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以切换轻量单聊模式".to_string());
  }
  mgr
    .set_account_lightweight_chat(&app, &provider_id, &uuid, enabled)
    .await
}

#[tauri::command]
async fn prewarm_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以预热账号".to_string());
  }
  mgr.prewarm_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn set_account_keepalive_pinned(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以设置保活钉住".to_string());
  }
  mgr
    .set_account_keepalive_pinned(&app, &provider_id, &uuid, enabled)
    .await
}

#[tauri::command]
async fn confirm_account_logged_in(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以手动确认登录".to_string());
  }
  mgr.confirm_account_logged_in(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn set_android_keepalive_service(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以设置后台保活服务".to_string());
  }
  mgr.set_android_keepalive_service(&app, enabled).await
}

#[tauri::command]
async fn open_battery_optimization_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以打开电池优化设置".to_string());
  }
  mgr.open_battery_optimization_settings(&app).await
}

#[tauri::command]
async fn batch_set_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以批量切换轻量模式".to_string());
  }
  mgr.batch_set_lightweight_chat(&app, enabled).await
}

#[tauri::command]
async fn send_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  content: String,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发送单聊消息".to_string());
  }
  mgr
    .send_direct_message(&app, &provider_id, &uuid, &content, attachments)
    .await
}

#[tauri::command]
async fn resolve_direct_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以处理单聊授权".to_string());
  }
  mgr
    .resolve_direct_approval(&app, &provider_id, &uuid, &msg_id, &decision)
    .await
}

#[tauri::command]
async fn clear_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以开启新对话".to_string());
  }
  mgr.clear_direct_chat(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn cancel_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以停止单聊回复".to_string());
  }
  mgr
    .cancel_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn retry_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以重试单聊回复".to_string());
  }
  mgr
    .retry_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn export_chat_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  filename: String,
  content: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导出对话记录".to_string());
  }
  mgr.export_chat_markdown(&app, &filename, &content).await
}

#[tauri::command]
async fn set_protocol_capture_enabled(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以切换协议抓包诊断".to_string());
  }
  mgr.set_protocol_capture_enabled(&app, enabled).await
}

#[tauri::command]
async fn export_protocol_capture(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExportProtocolCaptureResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导出协议抓包日志".to_string());
  }
  mgr.export_protocol_capture(&app).await
}

#[tauri::command]
async fn export_crash_log(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExportCrashLogResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导出崩溃日志".to_string());
  }
  mgr.export_crash_log(&app).await
}

#[tauri::command]
async fn remove_account(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.remove_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn reorder_accounts(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  ordered_uuids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以调整账号顺序".to_string());
  }
  mgr.reorder_accounts(&provider_id, ordered_uuids).await
}

#[tauri::command]
async fn reorder_providers(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_provider_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以调整服务顺序".to_string());
  }
  mgr.reorder_providers(ordered_provider_ids).await
}

#[tauri::command]
async fn reorder_group_chats(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_group_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以调整群聊顺序".to_string());
  }
  mgr.reorder_group_chats(ordered_group_ids).await
}

#[tauri::command]
async fn reveal_downloaded_file(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  download_id: u64,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以打开下载文件夹".to_string());
  }
  mgr.reveal_downloaded_file(download_id).await
}

#[tauri::command]
async fn pick_download_directory(
  app: AppHandle,
  webview: tauri::Webview,
  current_directory: Option<std::path::PathBuf>,
) -> Result<Option<String>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以选择下载目录".to_string());
  }
  #[cfg(desktop)]
  {
    use tauri_plugin_dialog::DialogExt;

    let mut dialog = app.dialog().file().set_parent(&webview.window());
    if let Some(directory) = current_directory
      .filter(|path| path.is_absolute() && path.is_dir())
      .or_else(|| app.path().download_dir().ok())
    {
      dialog = dialog.set_directory(directory);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    dialog.pick_folder(move |path| {
      let _ = sender.send(path);
    });
    receiver
      .await
      .map_err(|_| "无法打开目录选择器".to_string())?
      .map(|path| {
        path.into_path()
          .map_err(|err| err.to_string())?
          .into_os_string()
          .into_string()
          .map_err(|_| "下载目录路径包含不支持的字符".to_string())
      })
      .transpose()
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, current_directory);
    Err("当前平台不支持选择下载目录".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PickedLocalAttachment {
  name: String,
  mime_type: String,
  size: u64,
  is_binary: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  text_content: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  data_base64: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  preview_data_url: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  local_path: Option<String>,
}

#[cfg(desktop)]
fn infer_picked_mime(path: &std::path::Path) -> &'static str {
  let ext = path
    .extension()
    .and_then(|s| s.to_str())
    .map(|s| s.to_ascii_lowercase())
    .unwrap_or_default();
  match ext.as_str() {
    "png" => "image/png",
    "jpg" | "jpeg" => "image/jpeg",
    "webp" => "image/webp",
    "gif" => "image/gif",
    "bmp" => "image/bmp",
    "svg" => "image/svg+xml",
    "avif" => "image/avif",
    "heic" => "image/heic",
    "heif" => "image/heif",
    "ico" => "image/x-icon",
    "mp4" | "m4v" => "video/mp4",
    "webm" => "video/webm",
    "mov" => "video/quicktime",
    "mkv" => "video/x-matroska",
    "avi" => "video/x-msvideo",
    "mp3" => "audio/mpeg",
    "wav" => "audio/wav",
    "ogg" | "opus" => "audio/ogg",
    "m4a" => "audio/mp4",
    "flac" => "audio/flac",
    "aac" => "audio/aac",
    "pdf" => "application/pdf",
    "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "doc" => "application/msword",
    "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "xls" => "application/vnd.ms-excel",
    "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "ppt" => "application/vnd.ms-powerpoint",
    "zip" => "application/zip",
    "7z" => "application/x-7z-compressed",
    "tar" => "application/x-tar",
    "gz" | "tgz" => "application/gzip",
    "json" => "application/json",
    "md" | "markdown" => "text/markdown",
    "csv" => "text/csv",
    "xml" => "application/xml",
    "html" | "htm" => "text/html",
    "txt" | "log" | "py" | "rs" | "ts" | "tsx" | "js" | "jsx" | "css" | "sql" | "sh"
    | "yaml" | "yml" | "toml" | "ini" => "text/plain",
    _ => "application/octet-stream",
  }
}

#[tauri::command]
async fn pick_local_attachment_files(
  app: AppHandle,
  webview: tauri::Webview,
  max_count: Option<usize>,
  images_only: Option<bool>,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以选择附件".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    use tauri_plugin_dialog::DialogExt;

    let cap = max_count.unwrap_or(6).clamp(1, 6);
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let mut builder = app.dialog().file().set_parent(&webview.window());
    if images_only.unwrap_or(false) {
      builder = builder.add_filter(
        "图片",
        &[
          "png", "jpg", "jpeg", "webp", "gif", "bmp", "svg", "avif", "heic", "heif", "ico",
        ],
      );
    }
    builder.pick_files(move |paths| {
      let _ = sender.send(paths);
    });
    let picked = receiver
      .await
      .map_err(|_| "无法打开文件选择器".to_string())?;
    let Some(file_paths) = picked else {
      return Ok(Vec::new());
    };
    const INLINE_UPLOAD_LIMIT: u64 = 50 * 1024 * 1024;
    let mut out = Vec::new();
    for fp in file_paths.into_iter().take(cap) {
      let Ok(path) = fp.into_path() else {
        continue;
      };
      let Ok(meta) = std::fs::metadata(&path) else {
        continue;
      };
      if !meta.is_file() {
        continue;
      }
      let size = meta.len();
      let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "file.bin".to_string());
      let abs_str = path.to_string_lossy().to_string();
      let mime = infer_picked_mime(&path).to_string();
      let is_img = mime.starts_with("image/");
      let is_media = is_img || mime.starts_with("video/") || mime.starts_with("audio/");

      if size > INLINE_UPLOAD_LIMIT {
        out.push(PickedLocalAttachment {
          name,
          mime_type: mime,
          size,
          is_binary: true,
          text_content: None,
          data_base64: None,
          preview_data_url: None,
          local_path: Some(abs_str),
        });
        continue;
      }

      let Ok(bytes) = std::fs::read(&path) else {
        continue;
      };
      if !is_media && bytes.len() <= 60 * 1024 && !bytes.contains(&0) {
        if let Ok(text) = std::str::from_utf8(&bytes) {
          out.push(PickedLocalAttachment {
            name,
            mime_type: mime,
            size,
            is_binary: false,
            text_content: Some(text.to_string()),
            data_base64: None,
            preview_data_url: None,
            local_path: Some(abs_str),
          });
          continue;
        }
      }
      let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
      let preview_data_url = if is_img && bytes.len() <= 12 * 1024 * 1024 {
        Some(format!("data:{mime};base64,{b64}"))
      } else {
        None
      };
      out.push(PickedLocalAttachment {
        name,
        mime_type: mime,
        size,
        is_binary: true,
        text_content: None,
        data_base64: Some(b64),
        preview_data_url,
        local_path: Some(abs_str),
      });
    }
    Ok(out)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, max_count, images_only);
    Err("移动端请使用系统文件选择器".to_string())
  }
}

/// Decoded byte length of a standard base64 string, or None when the
/// string is not well-formed base64. Lets validation measure the actual
/// payload instead of trusting the native side's self-reported size.
#[cfg(mobile)]
fn base64_decoded_len(data: &str) -> Option<u64> {
  let bytes = data.as_bytes();
  if bytes.is_empty() || bytes.len() % 4 != 0 {
    return None;
  }
  let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
  if padding > 2 {
    return None;
  }
  let body = &bytes[..bytes.len() - padding];
  if !body
    .iter()
    .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
  {
    return None;
  }
  Some((bytes.len() / 4 * 3 - padding) as u64)
}

/// Validate a native composer-media response against the attachment
/// contract: at most `cap` items, each at most 50MB measured from the
/// actual base64 payload (not the self-reported size), images must
/// carry inline base64, and binary items must carry data or a path.
/// Errors only surface when nothing usable came back.
#[cfg(mobile)]
fn validate_composer_media_response(
  resp: platform::mobile::ComposerMediaResponse,
  cap: usize,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if resp.items.is_empty() && !resp.errors.is_empty() {
    return Err(resp.errors.join("；"));
  }
  const INLINE_UPLOAD_LIMIT: u64 = 50 * 1024 * 1024;
  let mut out = Vec::new();
  for item in resp.items.into_iter().take(cap) {
    if item.size > INLINE_UPLOAD_LIMIT {
      continue;
    }
    let data_len = match item.data_base64.as_deref() {
      Some(data) if !data.is_empty() => match base64_decoded_len(data) {
        Some(len) if len <= INLINE_UPLOAD_LIMIT => Some(len),
        _ => continue,
      },
      _ => None,
    };
    if item.mime_type.starts_with("image/") && data_len.is_none() {
      continue;
    }
    let has_local_path = item
      .local_path
      .as_deref()
      .map(|path| !path.is_empty())
      .unwrap_or(false);
    if item.is_binary && data_len.is_none() && !has_local_path {
      continue;
    }
    out.push(PickedLocalAttachment {
      name: if item.name.is_empty() {
        "media".to_string()
      } else {
        item.name
      },
      mime_type: item.mime_type,
      // Report the measured payload size when we have one.
      size: data_len.unwrap_or(item.size),
      is_binary: item.is_binary,
      text_content: item.text_content,
      data_base64: item.data_base64,
      preview_data_url: item.preview_data_url,
      local_path: item.local_path,
    });
  }
  Ok(out)
}

/// Composer "+" menu on mobile: "camera" opens the system camera for a
/// single photo, "album" opens the system photo picker. Images are
/// compressed natively (long edge <= 2048, JPEG 85, orientation fixed,
/// metadata stripped). Cancellation returns an empty vec.
#[tauri::command]
async fn pick_composer_media(
  app: AppHandle,
  webview: tauri::Webview,
  source: String,
  max_count: Option<usize>,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以选择附件".to_string());
  }
  if source != "camera" && source != "album" {
    return Err("不支持的媒体来源".to_string());
  }
  let cap = max_count.unwrap_or(6).clamp(1, 6);
  #[cfg(mobile)]
  {
    let resp = platform::mobile::pick_composer_media(&app, &source, cap).await?;
    validate_composer_media_response(resp, cap)
  }
  #[cfg(not(mobile))]
  {
    let _ = (app, source, cap);
    Err("桌面端不支持拍照或相册选择，请使用图片或文件入口".to_string())
  }
}

/// Recover a camera photo taken while the app process was reclaimed
/// behind the system camera. Returns 0 or 1 attachments; desktop has
/// no pending capture and simply returns empty so the frontend can
/// call this unconditionally on startup.
#[tauri::command]
async fn consume_pending_composer_capture(
  app: AppHandle,
  webview: tauri::Webview,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以选择附件".to_string());
  }
  #[cfg(mobile)]
  {
    let resp = platform::mobile::consume_pending_composer_capture(&app).await?;
    validate_composer_media_response(resp, 1)
  }
  #[cfg(not(mobile))]
  {
    let _ = app;
    Ok(Vec::new())
  }
}

#[tauri::command]
async fn switch_account(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.switch_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn set_modal_active(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  active: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.set_modal_active(&app, active).await
}

#[tauri::command]
async fn set_ui_zoom(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  zoom_percent: u16,
  persist: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改缩放比例".to_string());
  }
  mgr
    .set_ui_zoom(&app, zoom_percent, persist.unwrap_or(true))
    .await
}

#[tauri::command]
async fn set_desktop_drawer_open(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  open: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.set_desktop_drawer_open(&app, open).await
}

#[tauri::command]
async fn set_desktop_left_pane_width(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  width: f64,
  top_offset: Option<f64>,
  right_inset: Option<f64>,
  bottom_inset: Option<f64>,
  viewport_width: Option<f64>,
  viewport_height: Option<f64>,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr
    .set_desktop_left_pane_width(
      &app,
      width,
      top_offset,
      right_inset,
      bottom_inset,
      viewport_width,
      viewport_height,
    )
    .await
}

#[tauri::command]
async fn set_app_theme(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  mode: String,
  effective_dark: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以切换应用主题".to_string());
  }
  mgr.set_app_theme(&app, &mode, effective_dark).await
}

#[tauri::command]
async fn set_app_language(
  app: AppHandle,
  webview: tauri::Webview,
  language: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("Only the Smart Organization Engine main window can change the app language".to_string());
  }
  let english = match language.as_str() {
    "en" => true,
    "zh-CN" => false,
    _ => return Err("Unsupported app language".to_string()),
  };
  app.state::<Arc<SessionManager>>().set_ui_language(english);

  #[cfg(desktop)]
  {
    let (toggle, quit, tooltip) = if english {
      ("Show / Hide Window", "Quit Smart Organization Engine", "Smart Organization Engine")
    } else {
      ("显示 / 隐藏窗口", "退出智能组织引擎", "智能组织引擎")
    };
    let items = app.state::<TrayItems>();
    items.toggle.set_text(toggle).map_err(|err| err.to_string())?;
    items.quit.set_text(quit).map_err(|err| err.to_string())?;
    if let Some(tray) = app.tray_by_id("main-tray") {
      tray.set_tooltip(Some(tooltip)).map_err(|err| err.to_string())?;
    }
  }

  #[cfg(mobile)]
  platform::mobile::set_ui_language(&app, english).await?;

  Ok(())
}

#[tauri::command]
async fn open_official_site(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.open_official_site(&app, &provider_id).await
}

#[tauri::command]
async fn resolve_uuid_conflict(
  webview: tauri::Webview,
  mgr: State<'_, Arc<SessionManager>>,
  keep_provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.resolve_uuid_conflict(&keep_provider_id, &uuid).await
}

#[tauri::command]
async fn dismiss_notice(webview: tauri::Webview, mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  Ok(mgr.dismiss_notice().await)
}

#[tauri::command]
async fn trigger_quota_sync(
  webview: tauri::Webview,
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  mgr.trigger_silent_sync(&app, true).await;
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn test_account_proxy(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  proxy_url: String,
  account_uuid: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
) -> Result<ProxyTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以测试代理连接".to_string());
  }
  mgr
    .test_account_proxy(
      &app,
      &provider_id,
      &proxy_url,
      account_uuid.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
    )
    .await
}

#[tauri::command]
async fn update_relay_proxy_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  pool_id: Option<String>,
  node_id: Option<String>,
  manual_url: Option<String>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以配置全局前置线路代理".to_string());
  }
  mgr
    .update_relay_proxy_settings(
      &app,
      enabled,
      pool_id.as_deref(),
      node_id.as_deref(),
      manual_url.as_deref(),
      bypass_tun,
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn fetch_subscription_nodes(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  source: String,
) -> Result<Vec<SubscriptionNode>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉取订阅节点".to_string());
  }
  mgr.fetch_subscription_nodes(&source).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn save_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  name: String,
  raw_proxies: Vec<String>,
  timezone: Option<String>,
  account_keys: Vec<AccountKey>,
  subscription_url: Option<String>,
  node_filter: Option<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  dynamic_rotating: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以配置代理池".to_string());
  }
  mgr
    .save_proxy_pool(
      &app,
      id.as_deref(),
      &name,
      &raw_proxies,
      timezone.as_deref(),
      &account_keys,
      subscription_url.as_deref(),
      node_filter.as_deref(),
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      dynamic_rotating.unwrap_or(false),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn rotate_account_proxy_session(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以刷新代理会话".to_string());
  }
  mgr
    .rotate_account_proxy_session(&app, &provider_id, &uuid)
    .await
}

#[tauri::command]
async fn delete_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除代理池".to_string());
  }
  mgr.delete_proxy_pool(&app, &pool_id).await
}

#[tauri::command]
async fn test_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  raw_proxies: Vec<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<Vec<session_manager::ProxyPoolNodeTestResult>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以测速代理池".to_string());
  }
  mgr
    .test_proxy_pool(
      &app,
      &provider_id,
      &raw_proxies,
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn check_accounts_proxy_health(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<Vec<session_manager::AccountProxyHealthResult>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以检测代理延迟".to_string());
  }
  mgr.check_accounts_proxy_health(&provider_id).await
}

#[tauri::command]
async fn reload_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以刷新账号".to_string());
  }
  mgr.reload_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn clear_account_data(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以清理账号缓存".to_string());
  }
  mgr.clear_account_data(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn update_app_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  minimize_to_tray: bool,
  prevent_sleep: Option<bool>,
  global_shortcut: String,
  auto_approve: Option<bool>,
  isolate_same_proxy_keep_alive: Option<bool>,
  max_warm_desktop_views: Option<u8>,
  idle_reclaim_mins: Option<u16>,
  silent_sync_interval_mins: Option<u16>,
  enable_protocol_transport: Option<bool>,
  ui_zoom_percent: Option<u16>,
  reply_notification_enabled: Option<bool>,
  reply_sound_enabled: Option<bool>,
  reply_sound_preset: Option<String>,
  reply_sound_volume: Option<u8>,
  reply_sound_custom_name: Option<String>,
  reply_sound_custom_data_url: Option<String>,
  clear_reply_sound_custom: Option<bool>,
  notify_only_when_background: Option<bool>,
  download_directory: Option<String>,
  translation_engine: Option<String>,
  translation_target_lang: Option<String>,
  translation_secondary_lang: Option<String>,
  translation_muse_uuids: Option<Vec<String>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改应用设置".to_string());
  }
  mgr
    .update_app_settings(
      &app,
      minimize_to_tray,
      prevent_sleep,
      &global_shortcut,
      auto_approve,
      isolate_same_proxy_keep_alive,
      max_warm_desktop_views,
      idle_reclaim_mins,
      silent_sync_interval_mins,
      enable_protocol_transport,
      ui_zoom_percent,
      reply_notification_enabled,
      reply_sound_enabled,
      reply_sound_preset,
      reply_sound_volume,
      reply_sound_custom_name,
      reply_sound_custom_data_url,
      clear_reply_sound_custom,
      notify_only_when_background,
      download_directory,
      translation_engine,
      translation_target_lang,
      translation_secondary_lang,
      translation_muse_uuids,
    )
    .await
}

#[tauri::command]
async fn translate_text(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  text: String,
  target_lang_override: Option<String>,
) -> Result<storage::TranslateTextResult, String> {
  if webview.label() != "manager" {
    return Err("仅主管理页可调用翻译".to_string());
  }
  mgr
    .translate_text(&app, &text, target_lang_override.as_deref())
    .await
}

#[tauri::command]
async fn test_reply_notification(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enable_popup: bool,
  enable_sound: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以测试通知".to_string());
  }
  mgr.test_reply_notification(&app, enable_popup, enable_sound).await
}

#[tauri::command]
async fn switch_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以切换对话话题".to_string());
  }
  mgr
    .switch_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn delete_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除历史话题".to_string());
  }
  mgr
    .delete_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn save_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  shortcut: String,
  title: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以保存提示词模板".to_string());
  }
  mgr
    .save_prompt_template(&app, id.as_deref(), &shortcut, &title, &content)
    .await
}

#[tauri::command]
async fn delete_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除提示词模板".to_string());
  }
  mgr.delete_prompt_template(&app, &id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  title: String,
  content: String,
  tags: Vec<String>,
  pinned: bool,
  source_label: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以保存笔记".to_string());
  }
  mgr
    .upsert_note(
      &app,
      id.as_deref(),
      &title,
      &content,
      tags,
      pinned,
      source_label.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除笔记".to_string());
  }
  mgr.delete_note(&app, &note_id).await
}

#[tauri::command]
async fn set_ai_note_access(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以切换 AI 笔记本权限".to_string());
  }
  mgr.set_ai_note_access(&app, enabled).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn resolve_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
  approve: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以处理 AI 笔记请求".to_string());
  }
  mgr
    .resolve_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id, approve)
    .await
}

#[tauri::command]
async fn undo_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以撤销 AI 笔记操作".to_string());
  }
  mgr
    .undo_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id)
    .await
}

#[tauri::command]
async fn export_note_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导出笔记".to_string());
  }
  mgr.export_note_markdown(&app, &note_id).await
}

#[tauri::command]
async fn add_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  short_name: Option<String>,
  entry_url: String,
  allowed_hosts: Option<Vec<String>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以添加自定义站点".to_string());
  }
  mgr
    .add_custom_provider(
      &app,
      &name,
      short_name.as_deref(),
      &entry_url,
      allowed_hosts.unwrap_or_default(),
    )
    .await
}

#[tauri::command]
async fn delete_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除自定义站点".to_string());
  }
  mgr.delete_custom_provider(&app, &provider_id).await
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserBridgeUpdateResponse {
  snapshot: ManagerSnapshot,
  status: BrowserBridgeStatus,
}

#[tauri::command]
async fn get_browser_bridge_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<BrowserBridgeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看浏览器伴侣状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_browser_bridge_status().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(BrowserBridgeStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::DEFAULT_BROWSER_BRIDGE_PORT,
      connected_clients: 0,
      last_error: None,
      extension_dir: None,
    })
  }
}

#[tauri::command]
async fn get_local_mcp_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看本地 MCP 状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_local_mcp_status())
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(LocalMcpStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::default_local_mcp_port(),
      token: String::new(),
      endpoint: String::new(),
      last_error: None,
    })
  }
}

#[tauri::command]
async fn update_local_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  regenerate_token: Option<bool>,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以配置本地 MCP Server".to_string());
  }
  #[cfg(desktop)]
  {
    let (_snap, status) = mgr
      .update_local_mcp_server(&app, enabled, port, regenerate_token.unwrap_or(false))
      .await?;
    Ok(status)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, regenerate_token);
    Err("本地 MCP Server 仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn upsert_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.upsert_mcp_server(&app, config).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, config);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.delete_mcp_server(&app, &id).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, id);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn test_mcp_server(
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<McpToolTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以测试 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    match mcp_bridge::list_server_tools(&config).await {
      Ok(tools) => Ok(McpToolTestResult {
        ok: true,
        tools,
        error: None,
      }),
      Err(err) => Ok(McpToolTestResult {
        ok: false,
        tools: Vec::new(),
        error: Some(err),
      }),
    }
  }
  #[cfg(not(desktop))]
  {
    let _ = config;
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn update_browser_bridge_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  max_agent_steps: u8,
  require_approval_for_sensitive: bool,
  regenerate_token: Option<bool>,
) -> Result<BrowserBridgeUpdateResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以配置浏览器伴侣".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, status) = mgr
      .update_browser_bridge_config(
        &app,
        enabled,
        port,
        max_agent_steps,
        require_approval_for_sensitive,
        regenerate_token.unwrap_or(false),
      )
      .await?;
    Ok(BrowserBridgeUpdateResponse { snapshot, status })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, max_agent_steps, require_approval_for_sensitive, regenerate_token);
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn open_browser_extension_dir(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以打开浏览器扩展目录".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.open_browser_extension_dir().await
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ImChannelSaveResponse {
  snapshot: ManagerSnapshot,
  statuses: Vec<ImChannelRuntimeStatus>,
}

#[tauri::command]
async fn get_im_channel_statuses(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<ImChannelRuntimeStatus>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看消息通道状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_im_channel_statuses().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(Vec::new())
  }
}

#[tauri::command]
async fn save_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel: ImChannelConfig,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以保存消息通道配置".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.save_im_channel(&app, channel).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel_id: String,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除消息通道".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.delete_im_channel(&app, channel_id).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel_id);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn start_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
) -> Result<ImWechatQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发起微信扫码绑定".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::start_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = base_url;
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn poll_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
  qrcode: String,
) -> Result<ImWechatQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以轮询微信扫码状态".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::poll_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
      &qrcode,
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = (base_url, qrcode);
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_cloud_sync_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
  auto_include_full_config: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以配置云端自动同步".to_string());
  }
  mgr
    .update_cloud_sync_config(
      &app,
      config,
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
      auto_include_full_config,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn export_cloud_sync_config_qr(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
) -> Result<CloudSyncConfigQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以生成云同步配置码".to_string());
  }
  mgr
    .export_cloud_sync_config_qr(
      config,
      sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
    )
    .await
}

#[tauri::command]
async fn import_cloud_sync_config_uri(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config_uri: String,
  pull_now: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导入云同步配置码".to_string());
  }
  mgr
    .import_cloud_sync_config_uri(&app, config_uri, pull_now.unwrap_or(true))
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_webdav_auto_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
  auto_include_full_config: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以配置 WebDAV 自动同步".to_string());
  }
  mgr
    .update_webdav_auto_sync(
      &app,
      &url,
      &username,
      &password,
      filename.as_deref(),
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_interval_mins,
      auto_include_proxy,
      auto_include_full_config,
    )
    .await
}

#[tauri::command]
async fn export_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<ExportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导出同步备份".to_string());
  }
  mgr
    .export_sync_bundle(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn import_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  bundle_json: String,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以导入同步备份".to_string());
  }
  mgr
    .import_sync_bundle(
      &app,
      bundle_json,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn start_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以开启局域网同步".to_string());
  }
  mgr
    .start_lan_sync_share(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn start_relay_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  relay_url: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以开启加密中转同步".to_string());
  }
  mgr
    .start_relay_sync_share(
      &app,
      relay_url,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn stop_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以停止同步共享".to_string());
  }
  mgr.stop_lan_sync_share(&app).await
}

#[tauri::command]
async fn pull_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  address: String,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉取局域网同步".to_string());
  }
  mgr
    .pull_lan_sync_share(
      &app,
      address,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn scan_sync_qr_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ScanQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以调用扫码同步".to_string());
  }
  mgr.scan_sync_qr_code(&app).await
}

#[tauri::command]
async fn test_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
) -> Result<CloudSyncTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以测试云端同步".to_string());
  }
  mgr.test_cloud_sync(&app, config).await
}

#[tauri::command]
async fn push_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<CloudSyncPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以上传云端同步".to_string());
  }
  mgr
    .push_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn pull_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉取云端同步".to_string());
  }
  mgr
    .pull_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn self_hosted_sync_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  invite_code: Option<String>,
  sync_passphrase: String,
  is_register: bool,
  sync_realtime_enabled: Option<bool>,
  privacy_consent_version: Option<String>,
  email: Option<String>,
  nickname: Option<String>,
  email_code: Option<String>,
  totp_code: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以登录自建同步服务".to_string());
  }
  mgr
    .self_hosted_sync_auth(
      &app,
      url,
      username,
      password,
      invite_code,
      sync_passphrase,
      is_register,
      sync_realtime_enabled.unwrap_or(true),
      privacy_consent_version,
      email,
      nickname,
      email_code,
      totp_code,
    )
    .await
}

#[tauri::command]
async fn self_hosted_sync_login_email_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  email: String,
  code: String,
  sync_passphrase: String,
  sync_realtime_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以登录自建同步服务".to_string());
  }
  mgr
    .self_hosted_sync_login_email_code(
      &app,
      url,
      email,
      code,
      sync_passphrase,
      sync_realtime_enabled.unwrap_or(true),
    )
    .await
}

#[tauri::command]
async fn self_hosted_sync_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看已登录设备".to_string());
  }
  mgr.self_hosted_sync_list_devices(&app).await
}

#[tauri::command]
async fn self_hosted_sync_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以踢出同步设备".to_string());
  }
  mgr.self_hosted_sync_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn self_hosted_sync_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以退出自建同步登录".to_string());
  }
  mgr.self_hosted_sync_logout(&app).await
}

#[tauri::command]
async fn account_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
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
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以登录智能组织引擎账号".to_string());
  }
  mgr
    .account_auth(
      &app,
      server_url,
      username,
      password,
      invite_code,
      is_register,
      privacy_consent_version,
      email,
      nickname,
      email_code,
      totp_code,
    )
    .await
}

#[tauri::command]
async fn account_oauth_providers(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
) -> Result<Vec<String>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查询授权登录方式".to_string());
  }
  mgr.account_oauth_providers(&app, server_url).await
}

#[tauri::command]
async fn account_auth_capabilities(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
) -> Result<self_hosted_sync::AuthCapabilities, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查询服务器认证方式".to_string());
  }
  mgr.account_auth_capabilities(&app, server_url).await
}

#[tauri::command]
async fn account_send_email_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  email: String,
  purpose: String,
) -> Result<self_hosted_sync::EmailCodeResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发送邮箱验证码".to_string());
  }
  mgr.account_send_email_code(&app, server_url, email, purpose).await
}

#[tauri::command]
async fn account_oauth_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  provider: String,
  privacy_consent_version: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以授权登录智能组织引擎账号".to_string());
  }
  mgr
    .account_oauth_login(&app, server_url, provider, privacy_consent_version)
    .await
}

#[tauri::command]
async fn account_login_email_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  email: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以登录智能组织引擎账号".to_string());
  }
  mgr.account_login_email_code(&app, server_url, email, code).await
}

#[tauri::command]
async fn account_bind_email(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  email: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以绑定邮箱".to_string());
  }
  mgr.account_bind_email(&app, email, code).await
}

#[tauri::command]
async fn account_oauth_bind(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以绑定第三方账号".to_string());
  }
  mgr.account_oauth_bind(&app, provider).await
}

#[tauri::command]
async fn account_oauth_unbind(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以解绑第三方账号".to_string());
  }
  mgr.account_oauth_unbind(&app, provider).await
}

#[tauri::command]
async fn account_change_password(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  current_password: String,
  new_password: String,
  email_code: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改账号密码".to_string());
  }
  mgr
    .account_change_password(&app, current_password, new_password, email_code)
    .await
}

#[tauri::command]
async fn account_refresh_profile(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以刷新账号状态".to_string());
  }
  mgr.account_refresh_profile(&app).await
}

#[tauri::command]
async fn account_upload_avatar(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  avatar_url: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改账号头像".to_string());
  }
  mgr.account_upload_avatar(&app, avatar_url).await
}

#[tauri::command]
async fn account_update_nickname(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  nickname: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改昵称".to_string());
  }
  mgr.account_update_nickname(&app, nickname).await
}

#[tauri::command]
async fn account_submit_feedback(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  contact: String,
  content: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以提交意见反馈".to_string());
  }
  mgr.account_submit_feedback(&app, contact, content).await
}

#[tauri::command]
async fn account_web_center_token(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::WebCenterTokenResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以打开用户中心".to_string());
  }
  mgr.account_web_center_token(&app).await
}

#[tauri::command]
async fn account_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::SelfHostedDevicesResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看已登录设备".to_string());
  }
  mgr.account_list_devices(&app).await
}

#[tauri::command]
async fn account_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以踢出登录设备".to_string());
  }
  mgr.account_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn account_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以退出智能组织引擎账号".to_string());
  }
  mgr.account_logout(&app).await
}

#[tauri::command]
async fn account_delete_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  password: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以注销账号".to_string());
  }
  mgr.account_delete_account(&app, password).await
}

#[tauri::command]
async fn account_totp_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::TotpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看二次验证状态".to_string());
  }
  mgr.account_totp_status(&app).await
}

#[tauri::command]
async fn account_totp_setup(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::TotpSetup, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以绑定二次验证".to_string());
  }
  mgr.account_totp_setup(&app).await
}

#[tauri::command]
async fn account_totp_enable(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  code: String,
) -> Result<self_hosted_sync::TotpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以开启二次验证".to_string());
  }
  mgr.account_totp_enable(&app, code).await
}

#[tauri::command]
async fn account_totp_disable(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  password: String,
  code: String,
) -> Result<self_hosted_sync::TotpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以关闭二次验证".to_string());
  }
  mgr.account_totp_disable(&app, password, code).await
}

#[tauri::command]
async fn pay_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
) -> Result<self_hosted_sync::PayConfigInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看支付配置".to_string());
  }
  mgr.pay_config(&app, server_url).await
}

#[tauri::command]
async fn check_app_update(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::AppVersionInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以检查更新".to_string());
  }
  mgr.check_app_update(&app).await
}

#[tauri::command]
async fn pay_create_order(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  method: String,
) -> Result<self_hosted_sync::PayOrderInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以创建支付订单".to_string());
  }
  mgr.pay_create_order(&app, server_url, method).await
}

#[tauri::command]
async fn pay_order_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  order_id: String,
) -> Result<self_hosted_sync::PayOrderStatusInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查询支付状态".to_string());
  }
  mgr.pay_order_status(&app, server_url, order_id).await
}

#[tauri::command]
async fn self_hosted_sync_pull_events_now(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉取实时消息".to_string());
  }
  mgr.self_hosted_sync_pull_events_now(&app).await
}

#[tauri::command]
async fn test_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
) -> Result<WebDavTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以测试 WebDAV 同步".to_string());
  }
  mgr
    .test_webdav_sync(&app, url, username, password, filename)
    .await
}

#[tauri::command]
async fn push_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<WebDavPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以上传 WebDAV 同步".to_string());
  }
  mgr
    .push_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn pull_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉取 WebDAV 同步".to_string());
  }
  mgr
    .pull_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn select_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以切换群聊".to_string());
  }
  mgr.select_group_chat(&app, group_id).await
}

#[tauri::command]
async fn create_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以创建群聊".to_string());
  }
  mgr.create_group_chat(&app, name, members).await
}

#[tauri::command]
async fn update_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以编辑群聊".to_string());
  }
  mgr.update_group_chat(&app, group_id, name, members).await
}

#[tauri::command]
async fn delete_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除群聊".to_string());
  }
  mgr.delete_group_chat(&app, group_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn send_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  content: String,
  target_members: Option<Vec<AccountKey>>,
  auto_channels: Option<Vec<String>>,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  reply_to_id: Option<String>,
  template_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以发送群聊消息".to_string());
  }
  mgr
    .send_group_message(&app, group_id, content, target_members, auto_channels, attachments, reply_to_id, template_id)
    .await
}

#[tauri::command]
async fn retry_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  resume_commander: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以重试群聊消息".to_string());
  }
  mgr.retry_group_message(&app, group_id, msg_id, resume_commander.unwrap_or(false)).await
}

#[tauri::command]
async fn resolve_group_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  decision: String,
  input_text: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以处理群聊授权".to_string());
  }
  mgr
    .resolve_group_approval(&app, group_id, msg_id, decision, input_text)
    .await
}

#[tauri::command]
async fn load_chat_history(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  owner: String,
  before: usize,
) -> Result<Vec<storage::GroupChatMessage>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以读取历史消息".to_string());
  }
  mgr.load_chat_history(owner, before).await
}

#[tauri::command]
async fn load_cached_media(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
) -> Result<CachedMediaPayload, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以读取媒体缓存".to_string());
  }
  mgr.load_cached_media(&app, cache_file).await
}

#[tauri::command]
async fn save_cached_media_to_downloads(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
  suggested_name: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以保存附件".to_string());
  }
  mgr
    .save_cached_media_to_downloads(&app, cache_file, suggested_name)
    .await
}

#[tauri::command]
async fn sync_group_message_reply(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以同步群聊回复".to_string());
  }
  mgr.sync_group_message_reply(&app, group_id, msg_id).await
}

#[tauri::command]
async fn abandon_unconfirmed_group_reply(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  confirmed: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以放弃等待群聊回复".to_string());
  }
  mgr
    .abandon_unconfirmed_group_reply(&app, group_id, msg_id, confirmed)
    .await
}

#[tauri::command]
async fn clear_group_messages(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以清空群聊记录".to_string());
  }
  let snap = mgr.clear_group_messages(group_id.clone()).await?;
  // Realtime group_upsert carries the clear watermark so other
  // devices prune their copies immediately instead of waiting for
  // the next bundle sync (and resurrecting the history meanwhile).
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
async fn start_group_new_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  keep_shared_context: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以开启新话题".to_string());
  }
  let snap = mgr
    .start_group_new_topic(group_id.clone(), keep_shared_context)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
async fn update_group_knowledge(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  shared_context: String,
  shared_skills: Vec<GroupSharedSkill>,
  member_roles: Vec<GroupMemberRole>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以保存群聊知识配置".to_string());
  }
  let snap = mgr
    .update_group_knowledge(group_id.clone(), shared_context, shared_skills, member_roles)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
async fn append_group_shared_context(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  snippet: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以沉淀群聊上下文".to_string());
  }
  let snap = mgr
    .append_group_shared_context(group_id.clone(), snippet)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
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
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以管理 API / CLI 成员".to_string());
  }
  let res = mgr
    .upsert_external_agent(
      id,
      kind,
      name,
      base_url,
      api_key,
      model,
      command,
      args,
      workdir,
      provider_preset,
      supports_vision,
      enable_computer_use,
    )
    .await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
async fn fetch_openai_models(
  webview: tauri::Webview,
  base_url: String,
  api_key: String,
) -> Result<Vec<String>, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以拉取模型列表".to_string());
  }
  group_transport::fetch_openai_models(&base_url, &api_key).await
}

#[tauri::command]
async fn check_desktop_control_permissions(
  webview: tauri::Webview,
) -> Result<desktop_tools::DesktopPermissionStatus, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以检查桌面控制权限".to_string());
  }
  Ok(desktop_tools::check_permissions())
}

#[tauri::command]
async fn open_desktop_permission_settings(
  webview: tauri::Webview,
  kind: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以打开权限设置".to_string());
  }
  desktop_tools::open_permission_settings(&kind)
}

#[tauri::command]
async fn update_computer_use_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  settings: ComputerUseSettings,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改桌面控制设置".to_string());
  }
  mgr.update_computer_use_settings(&app, settings).await
}

#[tauri::command]
async fn stop_desktop_control(
  app: AppHandle,
  webview: tauri::Webview,
) -> Result<(), String> {
  use tauri::Emitter;

  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以停止桌面控制".to_string());
  }
  desktop_tools::trigger_emergency_stop();
  let _ = app.emit(
    "desktop-control-progress",
    desktop_tools::DesktopControlProgress {
      active: false,
      step: 0,
      max_steps: 0,
      action: "已手动停止".to_string(),
      target_name: String::new(),
    },
  );
  Ok(())
}

#[tauri::command]
async fn resolve_desktop_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  approval_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以处理桌面控制审批".to_string());
  }
  mgr
    .resolve_desktop_approval_by_id(&app, &approval_id, &decision)
    .await
}

#[tauri::command]
async fn get_external_agent(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ExternalAgentRecord, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以读取 API / CLI 成员配置".to_string());
  }
  mgr.get_external_agent(id).await
}

#[tauri::command]
async fn delete_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以删除 API / CLI 成员".to_string());
  }
  let res = mgr.delete_external_agent(id).await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_group_workflow(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  workflow_mode: GroupWorkflowMode,
  max_relay_hops: u8,
  commander: Option<AccountKey>,
  cross_member_context: Option<bool>,
  allow_relay_return: Option<bool>,
  max_revisits_per_member: Option<u8>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以修改协作模式".to_string());
  }
  mgr
    .update_group_workflow(
      group_id,
      workflow_mode,
      max_relay_hops,
      commander,
      cross_member_context,
      allow_relay_return,
      max_revisits_per_member,
    )
    .await
}

#[tauri::command]
async fn stop_group_relay(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以停止群聊接力".to_string());
  }
  mgr.stop_group_relay(&app, group_id).await
}

#[tauri::command]
async fn reset_group_thread_binding(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  member: AccountKey,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以重置成员绑定会话".to_string());
  }
  mgr.reset_group_thread_binding(group_id, member).await
}

#[tauri::command]
async fn get_site_adapters(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以查看站点适配规则".to_string());
  }
  Ok(mgr.get_site_adapters().await)
}

#[tauri::command]
async fn save_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  raw_json: String,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以保存站点适配规则".to_string());
  }
  mgr.save_site_adapter_overrides(raw_json).await
}

#[tauri::command]
async fn reset_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以重置站点适配规则".to_string());
  }
  mgr.reset_site_adapter_overrides().await
}

// Online update is disabled in this build: the updater module still points
// at the upstream official releases, and installing those over this build
// would mix signing/data systems. The private release repo also needs auth,
// so there is no safe in-app update channel; users install new builds
// manually from the release page.
#[tauri::command]
async fn check_for_updates(webview: tauri::Webview, _app: AppHandle) -> Result<UpdateCheckResult, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  Err("自有版不支持在线更新，请从发布页手动下载新版安装".to_string())
}

#[tauri::command]
async fn download_and_install_update(
  webview: tauri::Webview,
  _app: AppHandle,
  _request: InstallUpdateRequest,
) -> Result<InstallUpdateOutcome, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  Err("自有版不支持在线更新，请从发布页手动下载新版安装".to_string())
}

#[tauri::command]
async fn open_external_url(webview: tauri::Webview, app: AppHandle, url: String) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  updater::open_external_url(&app, &url).await
}

#[tauri::command]
async fn get_community_qr(webview: tauri::Webview, force: Option<bool>) -> Result<updater::CommunityQrInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  updater::fetch_community_qr(force.unwrap_or(false)).await
}

#[tauri::command]
async fn get_special_thanks(webview: tauri::Webview, force: Option<bool>) -> Result<updater::SpecialThanksInfo, String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以执行此操作".to_string());
  }
  updater::fetch_special_thanks(force.unwrap_or(false)).await
}

#[tauri::command]
async fn window_control(
  app: AppHandle,
  webview: tauri::Webview,
  action: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以控制主窗口".to_string());
  }
  #[cfg(desktop)]
  {
    let Some(win) = app.get_window("main") else {
      return Ok(());
    };
    match action.as_str() {
      "start_dragging" => {
        win.start_dragging().map_err(|e| format!("窗口拖拽失败: {e}"))?;
      }
      "minimize" => {
        win.minimize().map_err(|e| format!("最小化失败: {e}"))?;
      }
      "toggle_maximize" => {
        let max = win.is_maximized().unwrap_or(false);
        if max {
          win.unmaximize().map_err(|e| format!("还原窗口失败: {e}"))?;
        } else {
          win.maximize().map_err(|e| format!("最大化失败: {e}"))?;
        }
      }
      "close" => {
        win.close().map_err(|e| format!("关闭窗口失败: {e}"))?;
      }
      _ => {}
    }
  }
  #[cfg(not(desktop))]
  let _ = (app, action);
  Ok(())
}


fn ensure_manager_webview(webview: &tauri::Webview) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅智能组织引擎主界面可以操作应用锁".to_string());
  }
  Ok(())
}

/// After any lock transition: mirror the flag into InnerState, hide or
/// restore the account stage, replay stashed navigation/callbacks on
/// unlock, and push a fresh (redacted while locked) snapshot.
async fn after_app_lock_transition(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  was_locked: bool,
  status: &app_lock::AppLockStatus,
) {
  mgr.sync_app_lock_flag().await;
  // Push to the entry gate (Android FLAG_SECURE/overlay + entry-point
  // gating + pending deep-link flush on unlock) on EVERY transition:
  // enable / disable / lock / unlock / reset / clear / auto-lock / boot.
  crate::app_lock_gate::apply_state(app, status.enabled, status.locked).await;
  #[cfg(desktop)]
  mgr.recompute_desktop_bounds(app).await;
  if was_locked && !status.locked {
    if let Some(target) = mgr.take_pending_notification_target() {
      use tauri::Emitter;
      let _ = app.emit("notification-open-target", &target);
    }
    #[cfg(any(desktop, target_os = "android"))]
    if let Some(callback_url) = mgr.take_pending_cue_callback() {
      let mgr_cb = Arc::clone(mgr);
      let app_cb = app.clone();
      tauri::async_runtime::spawn(async move {
        mgr_cb.handle_cue_desktop_callback(&app_cb, &callback_url).await;
      });
    }
  }
  mgr.emit_current_snapshot(app).await;
}

#[tauri::command]
async fn app_lock_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  Ok(mgr.app_lock().status())
}

#[tauri::command]
async fn app_lock_set_pin(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pin: String,
  current_pin: Option<String>,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().set_pin(&pin, current_pin.as_deref())?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

#[tauri::command]
async fn app_lock_disable(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  current_pin: String,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().disable(&current_pin)?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

#[tauri::command]
async fn app_lock_unlock(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pin: String,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().unlock(&pin)?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

#[tauri::command]
async fn app_lock_lock_now(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().lock_now();
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

#[tauri::command]
async fn app_lock_set_auto_lock(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  minutes: u32,
  current_pin: Option<String>,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().set_auto_lock(minutes, current_pin.as_deref())?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

/// Local cloud account session required for forgot-PIN verification. The
/// server URL and bound email always come from the stored session, never
/// from the frontend.
async fn cloud_account_for_pin_reset(
  mgr: &Arc<SessionManager>,
) -> Result<storage::CloudAccountSession, String> {
  if !mgr.app_lock().status().enabled {
    return Err("尚未启用应用锁".to_string());
  }
  let account = mgr.cloud_account_session().await;
  if !account.is_logged_in() {
    return Err(
      "未登录云账号，无法通过云账号验证重置 PIN；可清除本地锁配置后重新设置".to_string(),
    );
  }
  Ok(account)
}

#[tauri::command]
async fn app_lock_send_reset_email_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::EmailCodeResult, String> {
  ensure_manager_webview(&webview)?;
  let account = cloud_account_for_pin_reset(&mgr).await?;
  if account.email.trim().is_empty() {
    return Err("云账号未绑定邮箱，请使用第三方账号验证重置 PIN".to_string());
  }
  self_hosted_sync::send_email_code(&app, &account.server_url, &account.email, "login", None)
    .await
}

fn verify_reset_identity(
  account: &storage::CloudAccountSession,
  clean_base: &str,
  auth: &self_hosted_sync::SelfHostedAuthResult,
) -> Result<(), String> {
  if !self_hosted_sync::same_server_origin(clean_base, &account.server_url)
    || auth.user_id != account.user_id
  {
    return Err("云账号验证失败：与本地登录账号不一致".to_string());
  }
  Ok(())
}

/// Forgot-PIN reset via email code. The code is verified by a fresh
/// email-code login against the stored server/bound email; the returned
/// session token is discarded and the existing session is NOT replaced
/// (no finish_account_auth). Only a user_id match resets the PIN.
#[tauri::command]
async fn app_lock_reset_pin(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  new_pin: String,
  email_code: String,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  app_lock::validate_pin(&new_pin)?;
  let account = cloud_account_for_pin_reset(&mgr).await?;
  if account.email.trim().is_empty() {
    return Err("云账号未绑定邮箱，请使用第三方账号验证重置 PIN".to_string());
  }
  let (device_id, _) =
    self_hosted_sync::resolve_stable_device_identity(&app, &account.device_id).await;
  let (clean_base, auth) = self_hosted_sync::login_email_code(
    &app,
    &account.server_url,
    &account.email,
    &email_code,
    Some(&device_id),
  )
  .await?;
  verify_reset_identity(&account, &clean_base, &auth)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().reset_pin_verified(&new_pin)?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

/// Forgot-PIN reset via OAuth (for accounts without a bound email). Same
/// identity check as the email path; the OAuth session is discarded.
#[tauri::command]
async fn app_lock_reset_pin_oauth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  new_pin: String,
  provider: String,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  app_lock::validate_pin(&new_pin)?;
  let account = cloud_account_for_pin_reset(&mgr).await?;
  let (device_id, _) =
    self_hosted_sync::resolve_stable_device_identity(&app, &account.device_id).await;
  let (clean_base, start) =
    self_hosted_sync::oauth_start(&app, &account.server_url, &provider, Some(&device_id), None)
      .await?;
  updater::open_external_url(&app, &start.authorize_url).await?;
  let auth = self_hosted_sync::oauth_poll(&app, &clean_base, &start.poll_token).await?;
  verify_reset_identity(&account, &clean_base, &auth)?;
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().reset_pin_verified(&new_pin)?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

/// Clear the local lock config. Only allowed while no cloud account is
/// logged in (while locked, account_logout is gate-denied, so this cannot
/// be used to bypass a lock on a logged-in device).
#[tauri::command]
async fn app_lock_clear_local(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  confirm: bool,
) -> Result<app_lock::AppLockStatus, String> {
  ensure_manager_webview(&webview)?;
  if mgr.cloud_account_session().await.is_logged_in() {
    return Err("已登录云账号，不能清除本地锁配置；请通过忘记 PIN 验证重置".to_string());
  }
  let was_locked = mgr.app_lock().is_locked();
  let status = mgr.app_lock().clear_local(confirm)?;
  after_app_lock_transition(&app, &mgr, was_locked, &status).await;
  Ok(status)
}

#[cfg(desktop)]
fn resolve_default_app_data_dir() -> Option<std::path::PathBuf> {
  #[cfg(target_os = "macos")]
  {
    return std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("com.ldjx.accountmanager")
    });
  }
  #[cfg(windows)]
  {
    return std::env::var_os("APPDATA")
      .map(|appdata| std::path::PathBuf::from(appdata).join("com.ldjx.accountmanager"));
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
      return Some(std::path::PathBuf::from(xdg).join("com.ldjx.accountmanager"));
    }
    std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("com.ldjx.accountmanager")
    })
  }
}

#[cfg(desktop)]
fn extract_cue_callback_arg<I, S>(args: I) -> Option<String>
where
  I: IntoIterator<Item = S>,
  S: AsRef<str>,
{
  let mut iter = args.into_iter();
  while let Some(arg) = iter.next() {
    let s = arg.as_ref().trim();
    if s == "--cue-callback" {
      if let Some(next) = iter.next() {
        let val = next.as_ref().trim();
        if !val.is_empty() {
          return Some(val.to_string());
        }
      }
    } else if s.starts_with("cuedev://") || s.starts_with("cue://") {
      return Some(s.to_string());
    }
  }
  None
}

#[cfg(desktop)]
fn try_forward_cue_callback_from_cli() -> bool {
  use std::io::{Read, Write};

  let Some(raw_url) = extract_cue_callback_arg(std::env::args().skip(1)) else {
    return false;
  };
  let Some(app_data_dir) = resolve_default_app_data_dir() else {
    return true;
  };
  let Ok(port_raw) = std::fs::read_to_string(app_data_dir.join("cue-callback-port")) else {
    return true;
  };
  let Ok(port) = port_raw.trim().parse::<u16>() else {
    return true;
  };
  let query = url::form_urlencoded::Serializer::new(String::new())
    .append_pair("url", &raw_url)
    .finish();
  let mut stream_opt = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
  if stream_opt.is_none() {
    std::thread::sleep(std::time::Duration::from_millis(150));
    stream_opt = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
  }
  if let Some(mut stream) = stream_opt {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let req = format!(
      "GET /cue-callback?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(req.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = [0u8; 256];
    let _ = stream.read(&mut resp);
  }
  true
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  #[cfg(desktop)]
  if try_forward_cue_callback_from_cli() {
    return;
  }

  let builder = tauri::Builder::default();

  #[cfg(desktop)]
  let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
    if let Some(cb_url) = extract_cue_callback_arg(args.iter().map(|s| s.as_str())) {
      if app_lock_gate::hold_cue_callback_if_locked(&cb_url) {
        // Locked: callback held until unlock; only the lock screen shows.
      } else if let Some(mgr) = app.try_state::<Arc<SessionManager>>() {
        let mgr_cb = Arc::clone(&mgr);
        let app_cb = app.clone();
        tauri::async_runtime::spawn(async move {
          mgr_cb.handle_cue_desktop_callback(&app_cb, &cb_url).await;
        });
      }
    }
    if let Some(win) = app.get_window("main") {
      let _ = win.unminimize();
      let _ = win.show();
      let _ = win.set_focus();
    }
    // Locked: relaunch / deep link only surfaces the lock screen.
    app_lock_gate::emit_entry_while_locked(app, "single-instance");
  }));

  let builder = builder.plugin(tauri_plugin_notification::init());

  #[cfg(desktop)]
  let builder = builder
    .plugin(tauri_plugin_global_shortcut::Builder::new().build())
    .plugin(tauri_plugin_dialog::init());

  #[cfg(mobile)]
  let builder = builder.plugin(platform::mobile::init());

  let builder = extensions::register_plugins(builder);

  builder
    .setup(|app| {
      let app_data_dir = app.path().app_data_dir()?;
      // Crash forensics first, so even a panic while loading the
      // store lands in logs/crash.log.
      platform::install_crash_log_hook(app_data_dir.clone());
      let session_mgr = Arc::new(SessionManager::new(app_data_dir));
      app.manage(Arc::clone(&session_mgr));

      #[cfg(desktop)]
      {
        use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let toggle_item = MenuItem::with_id(app, "tray_toggle", "显示 / 隐藏窗口", true, None::<&str>)?;
        let sep_item = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "tray_quit", "退出智能组织引擎", true, None::<&str>)?;
        let tray_menu = Menu::with_items(app, &[&toggle_item, &sep_item, &quit_item])?;
        let tray_icon = match app.default_window_icon().cloned() {
          Some(icon) => icon,
          None => tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
        };
        let _tray = TrayIconBuilder::with_id("main-tray")
          .icon(tray_icon)
          .menu(&tray_menu)
          .tooltip("智能组织引擎")
          .show_menu_on_left_click(false)
          .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "tray_toggle" => SessionManager::toggle_main_window(app_handle),
            "tray_quit" => {
              QUIT_REQUESTED.store(true, Ordering::SeqCst);
              app_handle.exit(0);
            }
            _ => {}
          })
          .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
              button: MouseButton::Left,
              button_state: MouseButtonState::Up,
              ..
            } = event
            {
              SessionManager::toggle_main_window(tray.app_handle());
            }
          })
          .build(app)?;
        app.manage(TrayItems {
          toggle: toggle_item,
          quit: quit_item,
        });
        SessionManager::register_desktop_stop_shortcut(app.handle());

        let main_window_builder = tauri::window::WindowBuilder::new(app, "main")
          .title(APP_TITLE)
          .inner_size(1240.0, 800.0)
          .min_inner_size(760.0, 520.0);
        #[cfg(target_os = "macos")]
        let main_window_builder = main_window_builder
          .title_bar_style(tauri::TitleBarStyle::Overlay)
          .hidden_title(true);
        #[cfg(windows)]
        let main_window_builder = main_window_builder.decorations(false);
        let main_window = main_window_builder.build()?;
        let initial_zoom = session_mgr.ui_zoom_factor();
        #[cfg(target_os = "macos")]
        platform::position_macos_traffic_lights(
          &main_window,
          28.0 * initial_zoom,
          39.0 * initial_zoom,
        );

        let manager_builder =
          tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
            .disable_drag_drop_handler()
            .on_navigation(|url| {
              url.scheme() == "tauri"
                || url.domain() == Some("tauri.localhost")
                || (cfg!(dev) && url.host_str() == Some("localhost"))
            });

        let _manager_wv = main_window.add_child(
          manager_builder,
          tauri::LogicalPosition::new(0.0, 0.0),
          tauri::LogicalSize::new(1240.0, 800.0),
        )?;
        #[cfg(windows)]
        platform::lock_windows_manager_webview_zoom(&_manager_wv, initial_zoom);
        #[cfg(not(windows))]
        let _ = _manager_wv.set_zoom(initial_zoom);

        let app_for_resize = app.handle().clone();
        let mgr_for_resize = Arc::clone(&session_mgr);
        let resize_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        main_window.on_window_event(move |event| match event {
          tauri::WindowEvent::Resized(_)
          | tauri::WindowEvent::ScaleFactorChanged { .. } => {
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            let seq = resize_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let seq_ref = Arc::clone(&resize_seq);
            let app_inner = app_for_resize.clone();
            let mgr_inner = Arc::clone(&mgr_for_resize);
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(16)).await;
              if seq_ref.load(Ordering::SeqCst) == seq {
                mgr_inner.recompute_desktop_bounds(&app_inner).await;
              }
            });
          }
          tauri::WindowEvent::Focused(focused) => {
            mgr_for_resize.set_main_window_focused(*focused);
            if mgr_for_resize.app_lock().on_focus_changed(*focused) {
              let app_inner = app_for_resize.clone();
              let mgr_inner = Arc::clone(&mgr_for_resize);
              tauri::async_runtime::spawn(async move {
                let status = mgr_inner.app_lock().status();
                after_app_lock_transition(&app_inner, &mgr_inner, false, &status).await;
              });
            }
            if *focused {
              app_lock_gate::emit_foreground(&app_for_resize, "window-focused");
            } else {
              app_lock_gate::emit_background(&app_for_resize, "window-unfocused");
            }
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            if *focused {
              let app_inner = app_for_resize.clone();
              let mgr_inner = Arc::clone(&mgr_for_resize);
              tauri::async_runtime::spawn(async move {
                mgr_inner.trigger_silent_sync_on_focus(&app_inner).await;
                mgr_inner.trigger_cloud_pull_on_resume(&app_inner, 60_000);
              });
            }
          }
          tauri::WindowEvent::CloseRequested { api, .. } => {
            if !QUIT_REQUESTED.load(Ordering::SeqCst) && mgr_for_resize.minimize_to_tray_enabled() {
              api.prevent_close();
              mgr_for_resize.set_main_window_focused(false);
              app_lock_gate::emit_background(&app_for_resize, "close-to-tray");
              if let Some(win) = app_for_resize.get_window("main") {
                let _ = win.hide();
              }
            }
          }
          _ => {}
        });
      }

      #[cfg(mobile)]
      {
        let _ = APP_TITLE;
        let mobile_wv = tauri::WebviewWindowBuilder::new(
          app,
          "manager",
          tauri::WebviewUrl::App("index.html".into()),
        )
        .build()?;
        #[cfg(target_os = "ios")]
        let _ = mobile_wv.set_zoom(session_mgr.ui_zoom_factor());
        let app_for_mobile = app.handle().clone();
        let mgr_for_mobile = Arc::clone(&session_mgr);
        mobile_wv.on_window_event(move |event| {
          if let tauri::WindowEvent::Focused(focused) = event {
            if mgr_for_mobile.app_lock().on_focus_changed(*focused) {
              let app_inner = app_for_mobile.clone();
              let mgr_inner = Arc::clone(&mgr_for_mobile);
              tauri::async_runtime::spawn(async move {
                let status = mgr_inner.app_lock().status();
                after_app_lock_transition(&app_inner, &mgr_inner, false, &status).await;
              });
            }
            if *focused {
              app_lock_gate::emit_foreground(&app_for_mobile, "window-focused");
              mgr_for_mobile.trigger_cloud_pull_on_resume(&app_for_mobile, 60_000);
            } else {
              app_lock_gate::emit_background(&app_for_mobile, "window-unfocused");
            }
          }
        });
      }

      {
        use tauri::Emitter;
        use tauri_plugin_notification::NotificationExt;
        let app_notif = app.handle().clone();
        let mgr_notif = Arc::clone(&session_mgr);
        let _ = app.notification().on_action(move |performed| {
          if performed.action_id() == "dismiss" {
            return;
          }
          #[cfg(desktop)]
          if let Some(win) = app_notif.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
          }
          if let Some(notif_id) = performed.notification().map(|n| n.id()) {
            if let Some(target) = mgr_notif.take_notification_target(notif_id) {
              if mgr_notif.app_lock().is_locked() {
                // Locked: stash the target for replay after unlock and
                // re-assert the lock screen; never jump to content now.
                mgr_notif.stash_pending_notification_target(target);
                app_lock_gate::emit_entry_while_locked(&app_notif, "notification");
              } else {
                let _ = app_notif.emit("notification-open-target", &target);
              }
            }
          }
        });
      }

      if session_mgr.app_lock().status().enabled {
        // Enabled at startup (locked or not): run the transition funnel
        // once so the gate/Android side get the initial state
        // (FLAG_SECURE applies while enabled, not only while locked).
        let app_lock_boot = app.handle().clone();
        let mgr_lock_boot = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          let status = mgr_lock_boot.app_lock().status();
          after_app_lock_transition(&app_lock_boot, &mgr_lock_boot, status.locked, &status).await;
        });
      }
      let app_for_boot = app.handle().clone();
      let mgr_for_boot = Arc::clone(&session_mgr);
      #[cfg(desktop)]
      if matches!(
        std::env::var("MAAM_PROTOCOL_SMOKE_TEST").as_deref(),
        Ok("1") | Ok("cue")
      ) {
        let app_smoke = app.handle().clone();
        let mgr_smoke = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          mgr_smoke.run_protocol_smoke_test(&app_smoke).await;
        });
      }
      // Slim build: no remote site-adapter sync on desktop.
      #[cfg(mobile)]
      if site_adapters::has_server_configured() {
        let adapters_dir = app.path().app_data_dir()?;
        tauri::async_runtime::spawn(async move {
          site_adapters::sync_remote_adapters(adapters_dir).await;
        });
      }
      tauri::async_runtime::spawn(async move {
        mgr_for_boot.run_startup_tasks(&app_for_boot).await;
      });

      Ok(())
    })
    .invoke_handler({
      let handler: Box<dyn Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync> =
        Box::new(tauri::generate_handler![
      get_manager_state,
      select_provider,
      add_account,
      rename_account,
      test_account_proxy,
      update_relay_proxy_settings,
      fetch_subscription_nodes,
      save_proxy_pool,
      rotate_account_proxy_session,
      delete_proxy_pool,
      test_proxy_pool,
      check_accounts_proxy_health,
      copy_account_cookie,
      import_account_cookies,
      start_cue_browser_login,
      import_cue_token_or_cookies,
      refresh_cue_account_status,
      sync_cue_agents,
      select_cue_agent,
      save_cue_custom_role,
      delete_cue_custom_role,
      logout_cue_account,
      start_xiaodou_qr_login,
      poll_xiaodou_qr_login,
      logout_xiaodou_account,
      start_dot_browser_login,
      cancel_dot_browser_login,
      complete_dot_oauth_callback,
      logout_dot_account,
      send_xiaodou_sms_code,
      login_xiaodou_sms_code,
      open_xiaodou_sso_login,
      check_xiaodou_login_status,
      cancel_cue_browser_waiting,
      reopen_hark_browser_login,
      cancel_hark_browser_waiting,
      send_cue_direct_message,
      clear_cue_direct_chat,
      set_account_lightweight_chat,
      prewarm_account,
      set_account_keepalive_pinned,
      confirm_account_logged_in,
      set_android_keepalive_service,
      open_battery_optimization_settings,
      batch_set_lightweight_chat,
      send_direct_message,
      resolve_direct_approval,
      clear_direct_chat,
      cancel_direct_message,
      retry_direct_message,
      export_chat_markdown,
      set_protocol_capture_enabled,
      export_protocol_capture,
      export_crash_log,
      remove_account,
      reorder_accounts,
      reorder_providers,
      reorder_group_chats,
      reload_account,
      clear_account_data,
      reveal_downloaded_file,
      pick_download_directory,
      switch_account,
      set_modal_active,
      set_ui_zoom,
      set_desktop_drawer_open,
      set_desktop_left_pane_width,
      set_app_theme,
      set_app_language,
      open_official_site,
      resolve_uuid_conflict,
      dismiss_notice,
      trigger_quota_sync,
      update_app_settings,
      translate_text,
      test_reply_notification,
      switch_direct_chat_topic,
      delete_direct_chat_topic,
      save_prompt_template,
      delete_prompt_template,
      upsert_note,
      delete_note,
      export_note_markdown,
      set_ai_note_access,
      resolve_ai_note_action,
      undo_ai_note_action,
      add_custom_provider,
      delete_custom_provider,
      update_webdav_auto_sync,
      update_cloud_sync_config,
      export_cloud_sync_config_qr,
      import_cloud_sync_config_uri,
      select_group_chat,
      create_group_chat,
      update_group_chat,
      delete_group_chat,
      send_group_message,
      retry_group_message,
      resolve_group_approval,
      load_cached_media,
      load_chat_history,
      save_cached_media_to_downloads,
      sync_group_message_reply,
      abandon_unconfirmed_group_reply,
      clear_group_messages,
      start_group_new_topic,
      update_group_knowledge,
      append_group_shared_context,
      upsert_external_agent,
      get_external_agent,
      delete_external_agent,
      fetch_openai_models,
      check_desktop_control_permissions,
      open_desktop_permission_settings,
      update_computer_use_settings,
      stop_desktop_control,
      resolve_desktop_approval,
      get_local_mcp_status,
      update_local_mcp_server,
      upsert_mcp_server,
      delete_mcp_server,
      test_mcp_server,
      pick_local_attachment_files,
      pick_composer_media,
      consume_pending_composer_capture,
      update_group_workflow,
      stop_group_relay,
      reset_group_thread_binding,
      get_site_adapters,
      save_site_adapter_overrides,
      reset_site_adapter_overrides,
      check_for_updates,
      download_and_install_update,
      get_community_qr,
      get_special_thanks,
      window_control,
      open_external_url,
      export_sync_bundle,
      import_sync_bundle,
      start_lan_sync_share,
      start_relay_sync_share,
      stop_lan_sync_share,
      pull_lan_sync_share,
      scan_sync_qr_code,
      test_webdav_sync,
      push_webdav_sync,
      pull_webdav_sync,
      test_cloud_sync,
      push_cloud_sync,
      pull_cloud_sync,
      self_hosted_sync_auth,
      self_hosted_sync_login_email_code,
      self_hosted_sync_list_devices,
      self_hosted_sync_revoke_device,
      self_hosted_sync_logout,
      self_hosted_sync_pull_events_now,
      account_auth,
      account_oauth_providers,
      account_auth_capabilities,
      account_oauth_login,
      account_send_email_code,
      account_login_email_code,
      account_bind_email,
      account_oauth_bind,
      account_oauth_unbind,
      account_change_password,
      account_refresh_profile,
      account_upload_avatar,
      account_update_nickname,
      account_submit_feedback,
      account_web_center_token,
      account_list_devices,
      account_revoke_device,
      account_logout,
      account_delete_account,
      account_totp_status,
      account_totp_setup,
      account_totp_enable,
      account_totp_disable,
      pay_config,
      check_app_update,
      pay_create_order,
      pay_order_status,
      get_browser_bridge_status,
      update_browser_bridge_config,
      open_browser_extension_dir,
      get_im_channel_statuses,
      save_im_channel,
      delete_im_channel,
      start_wechat_ilink_qr_login,
      poll_wechat_ilink_qr_login,
      app_lock_status,
      app_lock_set_pin,
      app_lock_disable,
      app_lock_unlock,
      app_lock_lock_now,
      app_lock_set_auto_lock,
      app_lock_send_reset_email_code,
      app_lock_reset_pin,
      app_lock_reset_pin_oauth,
      app_lock_clear_local,
      ]);
      move |invoke: tauri::ipc::Invoke<tauri::Wry>| {
        // PIN-lock gate: default-deny while locked, allowlist in app_lock.
        // Internal background tasks do not go through the invoke layer and
        // are unaffected (sync/keepalive keep running behind the lock).
        if let Some(mgr) = invoke
          .message
          .webview_ref()
          .try_state::<Arc<SessionManager>>()
        {
          if let Err(err) = mgr.app_lock().guard_command(invoke.message.command()) {
            invoke.resolver.reject(err);
            return true;
          }
        }
        handler(invoke)
      }
    })
    .build(tauri::generate_context!())
    .expect("error while building tauri application")
    .run(|app_handle, event| {
      if matches!(event, tauri::RunEvent::Exit) {
        #[cfg(desktop)]
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.flush_pending_persist_on_exit();
          mgr.shutdown_local_services();
        }
        extensions::on_app_exit();
        singbox_sidecar::shutdown_all();
      }
      #[cfg(target_os = "macos")]
      if let tauri::RunEvent::Reopen {
        has_visible_windows: false,
        ..
      } = event
      {
        if let Some(win) = app_handle.get_window("main") {
          let _ = win.unminimize();
          let _ = win.show();
          let _ = win.set_focus();
        }
        app_lock_gate::emit_foreground(app_handle, "macos-reopen");
      }
      #[cfg(mobile)]
      if let tauri::RunEvent::Resumed = event {
        app_lock_gate::emit_foreground(app_handle, "resumed");
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.trigger_cloud_pull_on_resume(app_handle, 60_000);
        }
      }
      #[cfg(all(not(target_os = "macos"), not(mobile)))]
      let _ = app_handle;
    });
}
