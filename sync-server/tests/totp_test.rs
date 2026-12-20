use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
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

async fn login(http: &reqwest::Client, base: &str) -> (u16, Value) {
  let resp = http
    .post(format!("{base}/v1/auth/login"))
    .json(&json!({ "username": "alice", "password": "secret123" }))
    .send()
    .await
    .unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

async fn assert_totp_disabled(mode: RegisterMode) {
  let (base, dir) = spawn(mode, Some("admin-secret-token")).await;
  let http = reqwest::Client::new();
  let token = register(&http, &base, "alice").await;

  for (method, path, credential) in [
    ("GET", "/v1/auth/totp/status", token.as_str()),
    ("POST", "/v1/auth/totp/setup", token.as_str()),
    ("POST", "/v1/auth/totp/enable", token.as_str()),
    ("POST", "/v1/auth/totp/disable", token.as_str()),
    ("GET", "/v1/admin/totp/status", "admin-secret-token"),
    ("POST", "/v1/admin/totp/setup", "admin-secret-token"),
    ("POST", "/v1/admin/totp/enable", "admin-secret-token"),
    ("POST", "/v1/admin/totp/disable", "admin-secret-token"),
  ] {
    let req = if method == "GET" {
      http.get(format!("{base}{path}"))
    } else {
      http.post(format!("{base}{path}")).json(&json!({}))
    };
    let resp = req.bearer_auth(credential).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 403, "{method} {path}");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], json!("totp_disabled"), "{method} {path}");
  }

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

  let (status, body) = login(&http, &base).await;
  assert_eq!(status, 200);
  assert!(body["accessToken"].as_str().is_some());
  assert_eq!(body["totpEnabled"], json!(false));

  let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn personal_instance_totp_disabled() {
  assert_totp_disabled(RegisterMode::FirstOnly).await;
}

#[tokio::test]
async fn commercial_instance_totp_disabled() {
  assert_totp_disabled(RegisterMode::True).await;
}

#[test]
fn migration_adds_totp_columns_to_old_database() {
  let dir = temp_data_dir("migrate");
  std::fs::create_dir_all(&dir).unwrap();
  {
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
