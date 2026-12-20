use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "personal-admin-token";

async fn spawn(mode: RegisterMode, public_base_url: Option<&str>) -> (String, PathBuf) {
  let dir: PathBuf =
    std::env::temp_dir().join(format!("diehao-admin-personal-test-{}", Uuid::new_v4().simple()));
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: mode,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: Some(ADMIN_TOKEN.to_string()),
    public_base_url: public_base_url.map(ToString::to_string),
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
  (format!("http://{addr}"), dir)
}

#[tokio::test]
async fn personal_instance_admin_overview_mode_and_callbacks() {
  // No PUBLIC_BASE_URL: callback URLs must follow the current domain.
  let (base, dir) = spawn(RegisterMode::FirstOnly, None).await;
  let http = reqwest::Client::new();

  let health: Value = http
    .get(format!("{base}/health"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(health["instanceMode"], json!("first_only"));

  // Overview requires admin auth.
  let resp = http
    .get(format!("{base}/v1/admin/overview"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);

  // Seed one user + device + snapshot + event + blob.
  let registered: Value = http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({
      "username": "alice",
      "password": "secret123",
      "deviceName": "MacBook",
      "platform": "macos"
    }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let token = registered["accessToken"].as_str().unwrap().to_string();
  let resp = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&token)
    .json(&json!({ "payload": "enc-snap-1", "expectedRevision": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let resp = http
    .post(format!("{base}/v1/events"))
    .bearer_auth(&token)
    .json(&json!({
      "events": [{ "eventId": "ev-1", "kind": "k", "entityId": "e-1", "ciphertext": "ct-1" }]
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let blob_data = b"encrypted-blob-bytes".to_vec();
  let blob_hash = format!("{:x}", Sha256::digest(&blob_data));
  let resp = http
    .put(format!("{base}/v1/blobs/{blob_hash}"))
    .bearer_auth(&token)
    .body(blob_data.clone())
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  let overview: Value = http
    .get(format!("{base}/v1/admin/overview"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(overview["instanceMode"], json!("first_only"));
  assert_eq!(overview["userCount"], json!(1));
  assert_eq!(overview["deviceCount"], json!(1));
  let devices = overview["devices"].as_array().unwrap();
  assert_eq!(devices.len(), 1);
  assert_eq!(devices[0]["name"], json!("MacBook"));
  assert_eq!(devices[0]["platform"], json!("macos"));
  assert_eq!(devices[0]["username"], json!("alice"));
  assert!(devices[0]["lastActiveMs"].as_i64().unwrap() > 0);
  assert_eq!(overview["sync"]["snapshotCount"], json!(1));
  assert_eq!(overview["sync"]["eventCount"], json!(1));
  assert_eq!(overview["sync"]["blobCount"], json!(1));
  assert_eq!(
    overview["sync"]["blobBytes"],
    json!(blob_data.len() as i64)
  );
  assert!(overview["sync"]["lastSyncAtMs"].as_i64().unwrap() > 0);
  assert!(overview["databaseSizeBytes"].as_i64().unwrap() > 0);
  assert!(overview["database"]["dbSizeBytes"].as_i64().unwrap() > 0);

  // Settings carry the mode and per-provider callbacks on this domain.
  let settings: Value = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(settings["instanceMode"], json!("first_only"));
  assert_eq!(settings["publicBaseUrl"], json!(base));
  for provider in ["github", "google", "microsoft"] {
    let expected = format!("{base}/v1/auth/oauth/{provider}/callback");
    assert_eq!(settings["oauthCallbackUrls"][provider], json!(expected));
    assert_eq!(
      settings["oauthProviders"][provider]["callbackUrl"],
      json!(expected)
    );
  }

  // Saving only 授权登录 fields (what the personal panel sends) works and
  // the PUT response carries the same mode/callback shape as GET.
  let saved: Value = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({
      "oauthProviders": {
        "github": { "enabled": true, "clientId": "gh-id", "clientSecret": "gh-secret" }
      }
    }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(saved["instanceMode"], json!("first_only"));
  assert_eq!(saved["oauthProviders"]["github"]["configured"], json!(true));
  assert_eq!(
    saved["oauthCallbackUrls"]["github"],
    json!(format!("{base}/v1/auth/oauth/github/callback"))
  );

  // Panel: overview + 安全 (password; no authenticator TOTP), commercial tabs marked for
  // hiding on first_only, personal title wiring present.
  let admin = http
    .get(format!("{base}/admin"))
    .send()
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
  for needle in [
    "data-tab=\"overview\"",
    "概览",
    "设备列表",
    "个人版",
    "data-commercial=\"1\"",
    "授权登录",
    "data-tab=\"auth\"",
    "instanceMode",
    "oauthCallbackUrls",
  ] {
    assert!(admin.contains(needle), "admin page missing {needle}");
  }

  let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn open_instance_reports_open_mode_and_configured_domain_callbacks() {
  let (base, dir) = spawn(RegisterMode::True, Some("https://ai.example.test")).await;
  let http = reqwest::Client::new();

  let health: Value = http
    .get(format!("{base}/health"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(health["instanceMode"], json!("open"));

  let overview: Value = http
    .get(format!("{base}/v1/admin/overview"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(overview["instanceMode"], json!("open"));
  assert_eq!(overview["userCount"], json!(0));
  assert_eq!(overview["devices"].as_array().unwrap().len(), 0);
  assert_eq!(overview["sync"]["lastSyncAtMs"], Value::Null);

  let settings: Value = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(settings["instanceMode"], json!("open"));
  assert_eq!(
    settings["oauthCallbackUrls"]["google"],
    json!("https://ai.example.test/v1/auth/oauth/google/callback")
  );

  let _ = std::fs::remove_dir_all(dir);
}
