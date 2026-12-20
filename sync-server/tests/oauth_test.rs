use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "oauth-admin-token";

async fn spawn() -> String {
  let dir: PathBuf =
    std::env::temp_dir().join(format!("diehao-oauth-test-{}", Uuid::new_v4().simple()));
  let cfg = ServerConfig {
    data_dir: dir,
    allow_register: RegisterMode::True,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: Some(ADMIN_TOKEN.to_string()),
    public_base_url: Some("https://ai.example.test".to_string()),
    settings_encryption_key: None,
    email_dev_echo_code: false,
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

#[tokio::test]
async fn oauth_providers_hidden_until_configured_and_admin_roundtrip() {
  let base = spawn().await;
  let http = reqwest::Client::new();

  // Nothing configured: no provider is advertised, start is rejected.
  let providers: Value = http
    .get(format!("{base}/v1/auth/oauth/providers"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(providers["providers"].as_array().unwrap().len(), 0);
  let resp = http
    .post(format!("{base}/v1/auth/oauth/start"))
    .json(&json!({ "provider": "github" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 403);

  // Admin configures GitHub + SMTP; secret is write-only in responses.
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({
      "oauthProviders": {
        "github": { "enabled": true, "clientId": "gh-client-id", "clientSecret": "gh-secret" },
        "google": { "enabled": true, "clientId": "g-client-id" }
      },
      "smtp": { "enabled": true, "host": "smtp.qq.com", "port": 465, "username": "a@qq.com", "password": "auth-code", "from": "a@qq.com", "secure": "ssl" }
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let settings: Value = resp.json().await.unwrap();
  assert_eq!(settings["oauthProviders"]["github"]["configured"], json!(true));
  assert_eq!(settings["oauthProviders"]["github"]["clientSecretSet"], json!(true));
  assert!(settings["oauthProviders"]["github"].get("clientSecret").is_none());
  assert_eq!(settings["oauthProviders"]["google"]["configured"], json!(false));
  assert_eq!(settings["smtp"]["host"], json!("smtp.qq.com"));
  assert_eq!(settings["smtp"]["passwordSet"], json!(true));
  assert!(settings["smtp"].get("password").is_none());

  // Only the fully configured provider is advertised.
  let providers: Value = http
    .get(format!("{base}/v1/auth/oauth/providers"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let list = providers["providers"].as_array().unwrap();
  assert_eq!(list.len(), 1);
  assert_eq!(list[0]["id"], json!("github"));

  // Start returns a GitHub authorize URL with our callback + PKCE, and
  // polling before authorization reports pending.
  let resp = http
    .post(format!("{base}/v1/auth/oauth/start"))
    .json(&json!({ "provider": "github", "deviceName": "Test PC", "platform": "windows" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let started: Value = resp.json().await.unwrap();
  let authorize_url = started["authorizeUrl"].as_str().unwrap();
  assert!(authorize_url.starts_with("https://github.com/login/oauth/authorize?"));
  assert!(authorize_url.contains("client_id=gh-client-id"));
  assert!(authorize_url.contains(
    "redirect_uri=https%3A%2F%2Fai.example.test%2Fv1%2Fauth%2Foauth%2Fgithub%2Fcallback"
  ));
  assert!(authorize_url.contains("code_challenge_method=S256"));
  let poll_token = started["pollToken"].as_str().unwrap().to_string();
  let poll: Value = http
    .post(format!("{base}/v1/auth/oauth/poll"))
    .json(&json!({ "pollToken": poll_token }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(poll["status"], json!("pending"));

  // Unknown poll token / bad provider / bad callback state are rejected.
  let resp = http
    .post(format!("{base}/v1/auth/oauth/poll"))
    .json(&json!({ "pollToken": "nope" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 404);
  let resp = http
    .post(format!("{base}/v1/auth/oauth/start"))
    .json(&json!({ "provider": "wechat" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 400);
  let body = http
    .get(format!(
      "{base}/v1/auth/oauth/github/callback?code=x&state=bogus"
    ))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  assert!(body.contains("授权登录失败"));

  // Admin page carries the 授权登录 tab with secondary tabs + guides.
  let admin = http
    .get(format!("{base}/admin"))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  for needle in [
    "授权登录",
    "data-subtab=\"github\"",
    "data-subtab=\"google\"",
    "data-subtab=\"microsoft\"",
    "data-subtab=\"smtp\"",
    "GitHub 操作指引",
    "谷歌操作指引",
    "微软操作指引",
    "邮箱 SMTP 操作指引",
  ] {
    assert!(admin.contains(needle), "admin page missing {needle}");
  }
}
