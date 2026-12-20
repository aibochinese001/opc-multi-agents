use diehao_sync_server::{build_router, totp_current_code, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!("diehao-totp-test-{tag}-{}", Uuid::new_v4().simple()))
}

async fn spawn(mode: RegisterMode, admin_token: Option<&str>) -> (String, PathBuf) {
  let dir = temp_data_dir("srv");
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: mode,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: admin_token.map(ToString::to_string),
    public_base_url: None,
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

async fn register(http: &reqwest::Client, base: &str, username: &str) -> String {
  let resp = http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({ "username": username, "password": "secret123" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  body["accessToken"].as_str().unwrap().to_string()
}

async fn login(http: &reqwest::Client, base: &str, extra: Value) -> (u16, Value) {
  let mut body = json!({ "username": "alice", "password": "secret123" });
  if let (Some(obj), Some(extra_obj)) = (body.as_object_mut(), extra.as_object()) {
    for (k, v) in extra_obj {
      obj.insert(k.clone(), v.clone());
    }
  }
  let resp = http
    .post(format!("{base}/v1/auth/login"))
    .json(&body)
    .send()
    .await
    .unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

fn wrong_code(secret: &str) -> String {
  let live = totp_current_code(secret).unwrap();
  if live == "000000" {
    "111111".to_string()
  } else {
    "000000".to_string()
  }
}

#[tokio::test]
async fn personal_instance_totp_full_flow() {
  let (base, dir) = spawn(RegisterMode::FirstOnly, None).await;
  let http = reqwest::Client::new();
  let token = register(&http, &base, "alice").await;

  // Status before setup.
  let resp = http
    .get(format!("{base}/v1/auth/totp/status"))
    .bearer_auth(&token)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["enabled"], json!(false));
  assert_eq!(body["pending"], json!(false));

  // Setup: pending only, login still works without a code.
  let resp = http
    .post(format!("{base}/v1/auth/totp/setup"))
    .bearer_auth(&token)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let setup: Value = resp.json().await.unwrap();
  assert_eq!(setup["enabled"], json!(false));
  assert_eq!(setup["pending"], json!(true));
  let secret = setup["secret"].as_str().unwrap().to_string();
  assert!(setup["otpauthUrl"]
    .as_str()
    .unwrap()
    .starts_with("otpauth://totp/"));
  assert!(setup["otpauthUrl"].as_str().unwrap().contains(&secret));
  let recovery: Vec<String> = serde_json::from_value(setup["recoveryCodes"].clone()).unwrap();
  assert_eq!(recovery.len(), 8);
  let (status, _) = login(&http, &base, json!({})).await;
  assert_eq!(status, 200, "pending TOTP must not gate login");

  // Enable with a wrong code fails; with the live code succeeds.
  let resp = http
    .post(format!("{base}/v1/auth/totp/enable"))
    .bearer_auth(&token)
    .json(&json!({ "totpCode": wrong_code(&secret) }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);
  let resp = http
    .post(format!("{base}/v1/auth/totp/enable"))
    .bearer_auth(&token)
    .json(&json!({ "totpCode": totp_current_code(&secret).unwrap() }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["enabled"], json!(true));
  assert_eq!(body["recoveryCodesRemaining"], json!(8));

  // Re-setup while enabled is rejected.
  let resp = http
    .post(format!("{base}/v1/auth/totp/setup"))
    .bearer_auth(&token)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 409);

  // Login without code: totpRequired, no token issued.
  let (status, body) = login(&http, &base, json!({})).await;
  assert_eq!(status, 401);
  assert_eq!(body["error"], json!("totp_required"));
  assert_eq!(body["totpRequired"], json!(true));
  assert!(body.get("accessToken").is_none());

  // Wrong code rejected; correct code issues a token.
  let (status, body) = login(&http, &base, json!({ "totpCode": wrong_code(&secret) })).await;
  assert_eq!(status, 401);
  assert_eq!(body["error"], json!("invalid_totp_code"));
  let (status, body) = login(
    &http,
    &base,
    json!({ "totpCode": totp_current_code(&secret).unwrap() }),
  )
  .await;
  assert_eq!(status, 200);
  assert!(body["accessToken"].as_str().is_some());
  assert_eq!(body["totpEnabled"], json!(true));

  // Recovery code works exactly once.
  let (status, _) = login(&http, &base, json!({ "totpCode": recovery[0] })).await;
  assert_eq!(status, 200);
  let (status, _) = login(&http, &base, json!({ "totpCode": recovery[0] })).await;
  assert_eq!(status, 401, "recovery code must be one-time");
  let resp = http
    .get(format!("{base}/v1/auth/totp/status"))
    .bearer_auth(&token)
    .send()
    .await
    .unwrap();
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["enabled"], json!(true));
  assert_eq!(body["recoveryCodesRemaining"], json!(7));

  // Disable needs password + code.
  let resp = http
    .post(format!("{base}/v1/auth/totp/disable"))
    .bearer_auth(&token)
    .json(&json!({
      "password": "wrong-password",
      "totpCode": totp_current_code(&secret).unwrap()
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);
  let resp = http
    .post(format!("{base}/v1/auth/totp/disable"))
    .bearer_auth(&token)
    .json(&json!({
      "password": "secret123",
      "totpCode": totp_current_code(&secret).unwrap()
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  // Back to password-only login.
  let (status, body) = login(&http, &base, json!({})).await;
  assert_eq!(status, 200);
  assert_eq!(body["totpEnabled"], json!(false));

  let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn commercial_instance_totp_disabled() {
  let (base, dir) = spawn(RegisterMode::True, Some("admin-secret-token")).await;
  let http = reqwest::Client::new();
  let token = register(&http, &base, "alice").await;

  for (method, path) in [
    ("GET", "/v1/auth/totp/status"),
    ("POST", "/v1/auth/totp/setup"),
    ("POST", "/v1/auth/totp/enable"),
    ("POST", "/v1/auth/totp/disable"),
  ] {
    let req = if method == "GET" {
      http.get(format!("{base}{path}"))
    } else {
      http.post(format!("{base}{path}")).json(&json!({}))
    };
    let resp = req.bearer_auth(&token).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 403, "{method} {path}");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], json!("totp_disabled"));
  }

  // Admin TOTP endpoints closed too; admin auth itself unaffected.
  let resp = http
    .post(format!("{base}/v1/admin/totp/setup"))
    .bearer_auth("admin-secret-token")
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 403);
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["totpInstanceEnabled"], json!(false));
  assert_eq!(body["adminTotpEnabled"], json!(false));

  // Login never asks for a code on the commercial instance.
  let (status, body) = login(&http, &base, json!({})).await;
  assert_eq!(status, 200);
  assert_eq!(body["totpEnabled"], json!(false));

  let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn admin_totp_optional_on_personal_instance() {
  let (base, dir) = spawn(RegisterMode::FirstOnly, Some("admin-secret-token")).await;
  let http = reqwest::Client::new();

  // Unbound: admin auth unchanged.
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["totpInstanceEnabled"], json!(true));
  assert_eq!(body["adminTotpEnabled"], json!(false));

  // Bind: setup (pending) then enable with a live code.
  let resp = http
    .post(format!("{base}/v1/admin/totp/setup"))
    .bearer_auth("admin-secret-token")
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let setup: Value = resp.json().await.unwrap();
  let secret = setup["secret"].as_str().unwrap().to_string();
  let recovery: Vec<String> = serde_json::from_value(setup["recoveryCodes"].clone()).unwrap();
  assert_eq!(recovery.len(), 8);

  // Pending does not gate admin calls yet.
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  let resp = http
    .post(format!("{base}/v1/admin/totp/enable"))
    .bearer_auth("admin-secret-token")
    .json(&json!({ "totpCode": totp_current_code(&secret).unwrap() }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  // Enabled: missing header -> admin_totp_required; wrong -> invalid;
  // correct -> ok; recovery code works once via the header.
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["error"], json!("admin_totp_required"));
  assert_eq!(body["totpRequired"], json!(true));

  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .header("X-Admin-Totp", wrong_code(&secret))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);

  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .header("X-Admin-Totp", totp_current_code(&secret).unwrap())
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["adminTotpEnabled"], json!(true));

  let resp = http
    .get(format!("{base}/v1/admin/totp/status"))
    .bearer_auth("admin-secret-token")
    .header("X-Admin-Totp", &recovery[0])
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["enabled"], json!(true));
  assert_eq!(body["recoveryCodesRemaining"], json!(7));

  // Same recovery code again: rejected.
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .header("X-Admin-Totp", &recovery[0])
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);

  // Disable: header proves the factor, body re-checks the password.
  let resp = http
    .post(format!("{base}/v1/admin/totp/disable"))
    .bearer_auth("admin-secret-token")
    .header("X-Admin-Totp", totp_current_code(&secret).unwrap())
    .json(&json!({ "password": "admin-secret-token" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("admin-secret-token")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200, "unbound again: no header needed");

  let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn migration_adds_totp_columns_to_old_database() {
  let dir = temp_data_dir("migrate");
  std::fs::create_dir_all(&dir).unwrap();
  {
    // Pre-TOTP schema: only the original users columns.
    let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
    conn
      .execute_batch(
        "CREATE TABLE users (
           id TEXT PRIMARY KEY,
           username TEXT UNIQUE NOT NULL,
           password_hash TEXT NOT NULL,
           created_at_ms INTEGER NOT NULL
         );
         INSERT INTO users (id, username, password_hash, created_at_ms)
         VALUES ('u1', 'alice', 'v1$AAAA$BBBB', 1);",
      )
      .unwrap();
  }
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: RegisterMode::FirstOnly,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: None,
    public_base_url: None,
    settings_encryption_key: None,
    email_dev_echo_code: false,
  };
  let _state = AppState::new(cfg).expect("init state migrates old db");
  let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
  let mut stmt = conn.prepare("PRAGMA table_info(users)").unwrap();
  let cols: Vec<String> = stmt
    .query_map([], |r| r.get::<_, String>(1))
    .unwrap()
    .flatten()
    .collect();
  for expected in ["totp_secret_enc", "totp_enabled", "recovery_codes_hash"] {
    assert!(cols.iter().any(|c| c == expected), "missing column {expected}");
  }
  let enabled: i64 = conn
    .query_row("SELECT totp_enabled FROM users WHERE id = 'u1'", [], |r| r.get(0))
    .unwrap();
  assert_eq!(enabled, 0, "existing users default to TOTP disabled");
  let _ = std::fs::remove_dir_all(dir);
}
