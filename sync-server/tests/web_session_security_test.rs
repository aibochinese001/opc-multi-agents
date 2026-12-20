// Web user-center session security: one-time code binding/atomicity/
// revocation, single rotating web session with reduced scope.
use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "test-admin-token";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!(
    "diehao-web-session-test-{tag}-{}",
    Uuid::new_v4().simple()
  ))
}

async fn spawn(dir: PathBuf) -> String {
  let cfg = ServerConfig {
    data_dir: dir,
    allow_register: RegisterMode::True,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: Some(ADMIN_TOKEN.to_string()),
    public_base_url: Some("https://ai.example.test".to_string()),
    settings_encryption_key: Some("test-settings-key".to_string()),
    email_dev_echo_code: true,
  };
  let state = AppState::new(cfg).expect("init state");
  let app = build_router(state);
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let addr = listener.local_addr().expect("addr");
  tokio::spawn(async move {
    let _ = axum::serve(listener, app).await;
  });
  format!("http://{addr}")
}

async fn post(http: &reqwest::Client, url: String, body: Value) -> (u16, Value) {
  let resp = http.post(url).json(&body).send().await.unwrap();
  (resp.status().as_u16(), resp.json().await.unwrap_or(json!({})))
}

async fn post_auth(
  http: &reqwest::Client,
  url: String,
  token: &str,
  body: Value,
) -> (u16, Value) {
  let resp = http
    .post(url)
    .bearer_auth(token)
    .json(&body)
    .send()
    .await
    .unwrap();
  (resp.status().as_u16(), resp.json().await.unwrap_or(json!({})))
}

async fn get_auth(http: &reqwest::Client, url: String, token: &str) -> (u16, Value) {
  let resp = http.get(url).bearer_auth(token).send().await.unwrap();
  (resp.status().as_u16(), resp.json().await.unwrap_or(json!({})))
}

async fn register(http: &reqwest::Client, base: &str, username: &str) -> (String, String) {
  let email = format!("{username}@example.com");
  let (status, sent) = post(
    http,
    format!("{base}/v1/auth/email/code"),
    json!({ "email": email, "purpose": "register" }),
  )
  .await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, body) = post(
    http,
    format!("{base}/v1/auth/register"),
    json!({ "username": username, "password": "password123", "email": email, "emailCode": code, "deviceName": "Test PC", "platform": "windows" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  (
    body["userId"].as_str().unwrap().to_string(),
    body["accessToken"].as_str().unwrap().to_string(),
  )
}

async fn login(http: &reqwest::Client, base: &str, username: &str, password: &str) -> String {
  let (status, body) = post(
    http,
    format!("{base}/v1/auth/login"),
    json!({ "username": username, "password": password, "deviceName": "Test PC", "platform": "windows" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  body["accessToken"].as_str().unwrap().to_string()
}

async fn mint_code(http: &reqwest::Client, base: &str, token: &str) -> String {
  let (status, body) = post_auth(
    http,
    format!("{base}/v1/auth/web-session"),
    token,
    json!({}),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  body["code"].as_str().unwrap().to_string()
}

async fn exchange(http: &reqwest::Client, base: &str, code: &str) -> (u16, Value) {
  post(
    http,
    format!("{base}/v1/auth/web-session/exchange"),
    json!({ "code": code }),
  )
  .await
}

#[tokio::test]
async fn web_session_single_rotating_reduced_scope() {
  let dir = temp_data_dir("scope");
  let base = spawn(dir).await;
  let http = reqwest::Client::new();
  let (_user_id, token) = register(&http, &base, "alice").await;

  // Exchange once: web token works for profile, code cannot replay.
  let code = mint_code(&http, &base, &token).await;
  let (status, body) = exchange(&http, &base, &code).await;
  assert_eq!(status, 200, "{body}");
  let web_token = body["token"].as_str().unwrap().to_string();
  assert!(body["expiresAtMs"].as_i64().unwrap() > 0);
  let (status, _) = exchange(&http, &base, &code).await;
  assert_eq!(status, 401, "code replay must fail");
  let (status, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &web_token).await;
  assert_eq!(status, 200, "{profile}");

  // Reduced scope: no sync write, no device list, no minting codes.
  let resp = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&web_token)
    .json(&json!({ "revision": 1, "payload": "x" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 403, "web token must not write snapshot");
  let (status, _) = get_auth(&http, format!("{base}/v1/auth/devices"), &web_token).await;
  assert_eq!(status, 403, "web token must not list devices");
  let (status, _) = post_auth(
    &http,
    format!("{base}/v1/auth/web-session"),
    &web_token,
    json!({}),
  )
  .await;
  assert_eq!(status, 403, "web token must not mint web codes");
  // Export (snapshot read) stays available.
  let (status, _) = get_auth(&http, format!("{base}/v1/snapshot"), &web_token).await;
  assert_ne!(status, 403, "web token keeps snapshot export");

  // Second entry rotates the single web session: old token dies and
  // the device list shows exactly one labeled web row.
  let code2 = mint_code(&http, &base, &token).await;
  let (status, body) = exchange(&http, &base, &code2).await;
  assert_eq!(status, 200, "{body}");
  let web_token2 = body["token"].as_str().unwrap().to_string();
  assert_ne!(web_token, web_token2);
  let (status, _) = get_auth(&http, format!("{base}/v1/auth/profile"), &web_token).await;
  assert_eq!(status, 401, "rotated-out web token must be dead");
  let (status, devices) = get_auth(&http, format!("{base}/v1/auth/devices"), &token).await;
  assert_eq!(status, 200, "{devices}");
  let web_rows: Vec<&Value> = devices["devices"]
    .as_array()
    .unwrap()
    .iter()
    .filter(|d| d["kind"] == json!("web"))
    .collect();
  assert_eq!(web_rows.len(), 1, "{devices}");
  assert_eq!(web_rows[0]["deviceName"], json!("网页用户中心"));
  assert!(web_rows[0]["expiresAtMs"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn web_code_revoked_by_logout_password_change_and_disable() {
  let dir = temp_data_dir("revoke");
  let base = spawn(dir).await;
  let http = reqwest::Client::new();
  let (user_id, token) = register(&http, &base, "bob").await;

  // Logout of the issuing device revokes its unredeemed code.
  let code = mint_code(&http, &base, &token).await;
  let (status, _) = post_auth(&http, format!("{base}/v1/auth/logout"), &token, json!({})).await;
  assert_eq!(status, 200);
  let (status, _) = exchange(&http, &base, &code).await;
  assert_eq!(status, 401, "code must die with issuing session");

  // Password change revokes unredeemed codes.
  let token = login(&http, &base, "bob", "password123").await;
  let code = mint_code(&http, &base, &token).await;
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "oldPassword": "password123", "newPassword": "newpassword456" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  let (status, _) = exchange(&http, &base, &code).await;
  assert_eq!(status, 401, "code must die on password change");

  // Admin disable revokes codes and live web sessions.
  let code = mint_code(&http, &base, &token).await;
  let (status, body) = exchange(&http, &base, &code).await;
  assert_eq!(status, 200, "{body}");
  let web_token = body["token"].as_str().unwrap().to_string();
  let code2 = mint_code(&http, &base, &token).await;
  let (status, _) = post_auth(
    &http,
    format!("{base}/v1/admin/users/{user_id}/disable"),
    ADMIN_TOKEN,
    json!({}),
  )
  .await;
  assert_eq!(status, 200);
  let (status, _) = exchange(&http, &base, &code2).await;
  assert!(status == 401 || status == 403, "disabled account code must fail, got {status}");
  let (status, _) = get_auth(&http, format!("{base}/v1/auth/profile"), &web_token).await;
  assert!(status == 401 || status == 403, "disabled account web session must fail, got {status}");
}
