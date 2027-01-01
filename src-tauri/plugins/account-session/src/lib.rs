#[cfg(mobile)]
use serde::{Deserialize, Serialize};
#[cfg(mobile)]
use tauri::{
  ipc::Channel,
  plugin::{Builder, PluginHandle, TauriPlugin},
  AppHandle, Manager, Runtime,
};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_account_session);

#[cfg(mobile)]
pub struct MobileSessionBridge<R: Runtime>(pub PluginHandle<R>);

#[cfg(mobile)]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenMobileAccountPayload {
  pub provider_id: String,
  pub provider_name: String,
  pub uuid: String,
  pub alias: String,
  pub auto_alias: bool,
  pub entry_url: String,
  pub allowed_hosts: Vec<String>,
  pub proxy_url: Option<String>,
  pub timezone: Option<String>,
  pub timezone_init_script: Option<String>,
  pub switch_seq: u64,
  pub view_instance_id: u64,
  pub is_cold_start: bool,
  #[serde(default)]
  pub desktop_bridge_script: Option<String>,
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileCapabilitiesResponse {
  pub multi_profile_supported: bool,
  pub profile_names: Vec<String>,
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MobileSessionEvent {
  #[serde(rename_all = "camelCase")]
  PageCommitVisible {
    provider_id: String,
    uuid: String,
    switch_seq: u64,
    view_instance_id: u64,
    url: String,
  },
  #[serde(rename_all = "camelCase")]
  IdentityDetected {
    provider_id: String,
    uuid: String,
    switch_seq: u64,
    view_instance_id: u64,
    identity: String,
    #[serde(default)]
    auth_user: Option<u32>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    quota_text: Option<String>,
    #[serde(default)]
    quota_percent: Option<u8>,
    #[serde(default)]
    quota_detail_json: Option<String>,
  },
  #[serde(rename_all = "camelCase")]
  SessionFailed {
    switch_seq: u64,
    view_instance_id: u64,
    reason: String,
  },
  #[serde(rename_all = "camelCase")]
  ActivityClosed {
    switch_seq: u64,
    view_instance_id: u64,
  },
  #[serde(rename_all = "camelCase")]
  ExternalAuthUnavailable {
    switch_seq: u64,
    view_instance_id: u64,
    reason: String,
    #[serde(default)]
    url: Option<String>,
  },
  #[serde(rename_all = "camelCase")]
  OAuthCallback {
    url: String,
  },
  #[serde(rename_all = "camelCase")]
  RecreateRequested {
    previous_switch_seq: u64,
  },
  #[serde(rename_all = "camelCase")]
  AppForegrounded {},
  /// Android keepalive foreground-service alarm wake: run one
  /// protocol probe tick now (tokio timers do not advance in Doze).
  #[serde(rename_all = "camelCase")]
  KeepaliveWake {},
  #[serde(rename_all = "camelCase")]
  UpdateProgress {
    stage: String,
    downloaded: u64,
    #[serde(default)]
    total: Option<u64>,
    #[serde(default)]
    percent: Option<u8>,
    message: String,
  },
  #[serde(rename_all = "camelCase")]
  SessionLoggedOut {
    provider_id: String,
    uuid: String,
    switch_seq: u64,
    view_instance_id: u64,
  },
  /// Cookie-only (Gemini/ChatGPT): the WebView hit the provider's
  /// sign-in host and was closed natively; Rust marks the account
  /// logged out and signals the Cookie card.
  #[serde(rename_all = "camelCase")]
  CookieOnlyBlocked {
    provider_id: String,
    uuid: String,
    switch_seq: u64,
    view_instance_id: u64,
  },
  #[serde(rename_all = "camelCase")]
  DesktopActionRequested {
    switch_seq: u64,
    view_instance_id: u64,
    request_id: String,
    raw_json: String,
    approved_by_user: bool,
  },
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileFetchTextResponse {
  pub status: u16,
  pub body: String,
}

#[cfg(target_os = "android")]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidInstallApkResponse {
  pub status: String,
  pub message: String,
}

#[cfg(mobile)]
pub fn init<R: Runtime>() -> TauriPlugin<R> {
  Builder::new("account-session")
    .setup(|app, api| {
      #[cfg(target_os = "android")]
      let handle =
        api.register_android_plugin("com.ldjx.accountmanager", "AccountSessionPlugin")?;
      #[cfg(target_os = "ios")]
      let handle = api.register_ios_plugin(init_plugin_account_session)?;
      app.manage(MobileSessionBridge(handle));
      Ok(())
    })
    .build()
}

#[cfg(mobile)]
pub async fn subscribe_events(
  app: &AppHandle,
  channel: Channel<serde_json::Value>,
) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "subscribeEvents",
      serde_json::json!({ "channel": channel }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn set_ui_language(app: &AppHandle, english: bool) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "setUiLanguage",
      serde_json::json!({ "english": english }),
    )
    .await
    .map(|_| ())
    .map_err(|err| err.to_string())
}

#[cfg(mobile)]
pub async fn check_capabilities(app: &AppHandle) -> Result<MobileCapabilitiesResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async("checkCapabilities", serde_json::json!({}))
    .await
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn open_account_session(
  app: &AppHandle,
  payload: OpenMobileAccountPayload,
) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>("openAccountSession", payload)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn update_account_title(
  app: &AppHandle,
  switch_seq: u64,
  title: &str,
) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "updateAccountTitle",
      serde_json::json!({ "switchSeq": switch_seq, "title": title }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn eval_active_webview_js(
  app: &AppHandle,
  switch_seq: u64,
  script: &str,
) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "evalActiveWebviewJs",
      serde_json::json!({ "switchSeq": switch_seq, "script": script }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn close_active_session(app: &AppHandle, switch_seq: u64) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "closeActiveSession",
      serde_json::json!({ "switchSeq": switch_seq }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn delete_profile(app: &AppHandle, uuid: &str) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "deleteProfile",
      serde_json::json!({ "uuid": uuid }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileImportedCookie {
  pub name: String,
  pub value: String,
  pub domain: String,
  pub path: String,
  pub secure: bool,
  pub http_only: bool,
  pub same_site: Option<String>,
  pub max_age_secs: Option<i64>,
}

#[cfg(mobile)]
pub async fn copy_profile_cookie(
  app: &AppHandle,
  uuid: &str,
  url: &str,
  text: Option<String>,
) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "copyProfileCookie",
      serde_json::json!({ "uuid": uuid, "url": url, "text": text }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
pub async fn import_profile_cookies(
  app: &AppHandle,
  uuid: &str,
  url: &str,
  cookies: Vec<String>,
  cookie_specs: Vec<MobileImportedCookie>,
  clear_hosts: Vec<String>,
) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "importProfileCookies",
      serde_json::json!({
        "uuid": uuid,
        "url": url,
        "cookies": cookies,
        "cookieSpecs": cookie_specs,
        "clearHosts": clear_hosts,
      }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileExportedCookie {
  pub name: String,
  pub value: String,
  pub domain: String,
  pub path: String,
  pub secure: bool,
  pub http_only: bool,
  pub same_site: Option<String>,
  pub max_age_secs: Option<i64>,
}

#[cfg(mobile)]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MobileExportCookiesResponse {
  cookies: Vec<MobileExportedCookie>,
}

#[cfg(mobile)]
pub async fn export_profile_cookies(
  app: &AppHandle,
  uuid: &str,
  allowed_hosts: Vec<String>,
  urls: Vec<String>,
) -> Result<Vec<MobileExportedCookie>, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  let resp: MobileExportCookiesResponse = bridge
    .0
    .run_mobile_plugin_async(
      "exportProfileCookies",
      serde_json::json!({ "uuid": uuid, "allowedHosts": allowed_hosts, "urls": urls }),
    )
    .await
    .map_err(|e| e.to_string())?;
  Ok(resp.cookies)
}

#[cfg(mobile)]
pub async fn open_external_url(app: &AppHandle, url: &str) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "openExternalUrl",
      serde_json::json!({ "url": url }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn open_auth_tab(app: &AppHandle, url: &str) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "openAuthTab",
      serde_json::json!({ "url": url }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "ios")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MobileWebAuthResponse {
  callback_url: String,
}

#[cfg(target_os = "ios")]
pub async fn authenticate_web_session(
  app: &AppHandle,
  url: &str,
  callback_scheme: &str,
  ephemeral: bool,
) -> Result<String, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  let resp: MobileWebAuthResponse = bridge
    .0
    .run_mobile_plugin_async(
      "authenticateWebSession",
      serde_json::json!({
        "url": url,
        "callbackScheme": callback_scheme,
        "ephemeral": ephemeral,
      }),
    )
    .await
    .map_err(|e| e.to_string())?;
  Ok(resp.callback_url)
}

#[cfg(mobile)]
pub async fn fetch_text(
  app: &AppHandle,
  url: &str,
  user_agent: &str,
  accept: Option<&str>,
) -> Result<MobileFetchTextResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async(
      "fetchText",
      serde_json::json!({
        "url": url,
        "userAgent": user_agent,
        "accept": accept,
      }),
    )
    .await
    .map_err(|e| e.to_string())
}

/// Split a request body into chunks safely under Jackson's
/// default 20M-char single-string limit (Android Tauri bridge
/// `parseArgs`): a >20 MB snapshot body in one JSON string is
/// rejected before the request is even sent. Chunks split on
/// char boundaries; Kotlin concatenates them back verbatim.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn chunk_http_body(body: &str, max_chunk_bytes: usize) -> Vec<String> {
  let mut chunks = Vec::new();
  let mut start = 0usize;
  while start < body.len() {
    let mut end = (start + max_chunk_bytes).min(body.len());
    while end < body.len() && !body.is_char_boundary(end) {
      end -= 1;
    }
    if end == start {
      end = start + body[start..].chars().next().map_or(1, |c| c.len_utf8());
    }
    chunks.push(body[start..end].to_string());
    start = end;
  }
  chunks
}

#[cfg(mobile)]
pub async fn http_request(
  app: &AppHandle,
  method: &str,
  url: &str,
  headers: std::collections::HashMap<String, String>,
  body: Option<String>,
) -> Result<MobileFetchTextResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  // Android: large bodies go as bodyChunks (<8 MiB each) so no
  // single JSON string hits Jackson's limit; small bodies keep
  // the legacy `body` field. iOS has no such limit and keeps
  // `body` (its args struct does not know bodyChunks).
  #[cfg(target_os = "android")]
  let args = {
    // Move chunk strings into the Value tree; json! would clone
    // every chunk (another full copy of a multi-MB body).
    let mut map = serde_json::Map::new();
    map.insert("method".to_string(), serde_json::Value::String(method.to_string()));
    map.insert("url".to_string(), serde_json::Value::String(url.to_string()));
    map.insert(
      "headers".to_string(),
      serde_json::to_value(headers).unwrap_or(serde_json::Value::Null),
    );
    match body {
      Some(b) if b.len() > 4 * 1024 * 1024 => {
        map.insert("body".to_string(), serde_json::Value::Null);
        map.insert(
          "bodyChunks".to_string(),
          serde_json::Value::Array(
            chunk_http_body(&b, 4 * 1024 * 1024)
              .into_iter()
              .map(serde_json::Value::String)
              .collect(),
          ),
        );
      }
      other => {
        map.insert(
          "body".to_string(),
          other.map_or(serde_json::Value::Null, serde_json::Value::String),
        );
      }
    }
    serde_json::Value::Object(map)
  };
  #[cfg(not(target_os = "android"))]
  let args = serde_json::json!({
    "method": method,
    "url": url,
    "headers": headers,
    "body": body,
  });
  bridge
    .0
    .run_mobile_plugin_async("httpRequest", args)
    .await
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileDeviceIdentity {
  pub device_id: String,
  pub device_name: String,
}

#[cfg(mobile)]
pub async fn get_device_identity(app: &AppHandle) -> Result<MobileDeviceIdentity, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async("getDeviceIdentity", serde_json::json!({}))
    .await
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MobileScanQrResponse {
  pub content: String,
  pub cancelled: bool,
}

#[cfg(target_os = "android")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalNetworkPermissionResponse {
  granted: bool,
}

#[cfg(mobile)]
pub async fn ensure_local_network_permission(app: &AppHandle) -> Result<bool, String> {
  #[cfg(target_os = "android")]
  {
    let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
    let resp: LocalNetworkPermissionResponse = bridge
      .0
      .run_mobile_plugin_async("ensureLocalNetworkPermission", serde_json::json!({}))
      .await
      .map_err(|e| e.to_string())?;
    Ok(resp.granted)
  }
  #[cfg(target_os = "ios")]
  {
    let _ = app;
    Ok(true)
  }
}

#[cfg(mobile)]
pub async fn scan_qr_code(app: &AppHandle) -> Result<MobileScanQrResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async("scanQrCode", serde_json::json!({}))
    .await
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn save_download(
  app: &AppHandle,
  source: &std::path::Path,
  filename: &str,
  mime_type: &str,
) -> Result<String, String> {
  #[derive(Deserialize)]
  struct SavedDownload {
    location: String,
  }

  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  let saved: SavedDownload = bridge
    .0
    .run_mobile_plugin_async(
      "saveDownload",
      serde_json::json!({ "source": source, "filename": filename, "mimeType": mime_type }),
    )
    .await
    .map_err(|err| err.to_string())?;
  Ok(saved.location)
}

#[cfg(target_os = "android")]
pub async fn download_and_install_apk(
  app: &AppHandle,
  url: &str,
  sha256: Option<&str>,
  filename: &str,
  user_agent: &str,
) -> Result<AndroidInstallApkResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async(
      "downloadAndInstallApk",
      serde_json::json!({
        "url": url,
        "sha256": sha256,
        "filename": filename,
        "userAgent": user_agent,
      }),
    )
    .await
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn set_keepalive_service(app: &AppHandle, enabled: bool) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "setKeepaliveService",
      serde_json::json!({ "enabled": enabled }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "android")]
pub async fn open_battery_optimization_settings(app: &AppHandle) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "openBatteryOptimizationSettings",
      serde_json::json!({}),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposerMediaItem {
  pub name: String,
  pub mime_type: String,
  pub size: u64,
  pub is_binary: bool,
  #[serde(default)]
  pub text_content: Option<String>,
  #[serde(default)]
  pub data_base64: Option<String>,
  #[serde(default)]
  pub preview_data_url: Option<String>,
  #[serde(default)]
  pub local_path: Option<String>,
}

#[cfg(mobile)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposerMediaResponse {
  #[serde(default)]
  pub items: Vec<ComposerMediaItem>,
  #[serde(default)]
  pub errors: Vec<String>,
}

/// Composer "+" menu media picker: source is "camera" (system camera,
/// single photo) or "album" (system photo picker, up to max_count).
/// Images come back compressed (long edge <= 2048, JPEG 85, EXIF
/// orientation applied, metadata stripped). User cancellation resolves
/// with empty items and no errors.
#[cfg(mobile)]
pub async fn pick_composer_media(
  app: &AppHandle,
  source: &str,
  max_count: usize,
) -> Result<ComposerMediaResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async(
      "pickComposerMedia",
      serde_json::json!({ "source": source, "maxCount": max_count }),
    )
    .await
    .map_err(|e| e.to_string())
}

/// Recover a camera capture whose process was reclaimed while the
/// system camera was open. Returns 0 or 1 items; the pending record
/// is cleared either way once consumed.
#[cfg(mobile)]
pub async fn consume_pending_composer_capture(
  app: &AppHandle,
) -> Result<ComposerMediaResponse, String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async("consumePendingComposerCapture", serde_json::json!({}))
    .await
    .map_err(|e| e.to_string())
}

/// App lock (PIN): push enabled/locked to Android so it can apply or
/// clear FLAG_SECURE on the main and account activities and gate the
/// account page behind a lock overlay while locked.
#[cfg(target_os = "android")]
pub async fn set_app_lock_state(app: &AppHandle, enabled: bool, locked: bool) -> Result<(), String> {
  let bridge = app.state::<MobileSessionBridge<tauri::Wry>>();
  bridge
    .0
    .run_mobile_plugin_async::<serde_json::Value>(
      "setAppLockState",
      serde_json::json!({ "enabled": enabled, "locked": locked }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod chunk_tests {
  use super::chunk_http_body;

  #[test]
  fn chunks_stay_under_cap_and_reassemble_verbatim() {
    let body = "x".repeat(21_000_000);
    let chunks = chunk_http_body(&body, 4 * 1024 * 1024);
    assert!(chunks.len() >= 6);
    assert!(chunks.iter().all(|c| c.len() <= 4 * 1024 * 1024));
    assert_eq!(chunks.concat(), body);
  }

  #[test]
  fn chunks_respect_char_boundaries() {
    let body = "同步快照".repeat(1000);
    let chunks = chunk_http_body(&body, 7);
    assert!(chunks.iter().all(|c| c.len() <= 7));
    assert_eq!(chunks.concat(), body);
    assert!(chunk_http_body("", 7).is_empty());
    assert_eq!(chunk_http_body("ab", 7), vec!["ab".to_string()]);
  }
}
