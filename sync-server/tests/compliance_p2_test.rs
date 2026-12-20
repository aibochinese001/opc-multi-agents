use diehao_sync_server::{
  build_router, run_data_retention_cleanup, AppState, RegisterMode, ServerConfig,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "p2-test-admin-token-0123456789";

async fn spawn() -> (String, PathBuf) {
  let dir = std::env::temp_dir().join(format!("diehao-p2-test-{}", Uuid::new_v4().simple()));
  let cfg = ServerConfig {
    data_dir: dir.clone(),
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
  (format!("http://{addr}"), dir)
}

#[tokio::test]
async fn announcement_and_audit_flow() {
  let (base, _dir) = spawn().await;
  let http = reqwest::Client::new();

  // Empty by default.
  let v: Value = http
    .get(format!("{base}/v1/app/announcement"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(v["announcement"], "");

  // Admin sets announcement via settings.
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "announcement": "维护通知：今晚升级" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let settings: Value = resp.json().await.unwrap();
  assert_eq!(settings["announcement"], "维护通知：今晚升级");
  assert!(settings["announcementUpdatedAtMs"].as_i64().unwrap() > 0);

  // Public endpoint + pay config both expose it.
  let v: Value = http
    .get(format!("{base}/v1/app/announcement"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(v["announcement"], "维护通知：今晚升级");
  let pay: Value = http
    .get(format!("{base}/v1/pay/config"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(pay["announcement"], "维护通知：今晚升级");

  // Audit log recorded the settings change (field names, not values).
  let audit: Value = http
    .get(format!("{base}/v1/admin/audit-logs"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let items = audit["items"].as_array().unwrap();
  assert!(items.iter().any(|a| a["action"] == "settings_update"
    && a["detail"].as_str().unwrap().contains("announcement")));
  assert!(!audit.to_string().contains("维护通知"));

  // Unauthenticated audit access is rejected.
  let resp = http
    .get(format!("{base}/v1/admin/audit-logs"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);
}

#[tokio::test]
async fn retention_cleanup_removes_old_rows_only() {
  let (_base, dir) = spawn().await;
  let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
  let now: i64 = 1_800_000_000_000;
  let old = now - 181 * 86_400_000;
  let fresh = now - 10 * 86_400_000;
  conn
    .execute(
      "INSERT INTO users (id, username, password_hash, created_at_ms) VALUES ('u1','alice','x',?1)",
      [fresh],
    )
    .unwrap();
  for (id, ts) in [("f-old", old), ("f-new", fresh)] {
    conn
      .execute(
        "INSERT INTO feedback (id, user_id, username, content, created_at_ms) VALUES (?1,'u1','alice','hi',?2)",
        rusqlite::params![id, ts],
      )
      .unwrap();
  }
  for (id, ts) in [("d-old", old), ("d-new", fresh)] {
    conn
      .execute(
        "INSERT INTO devices (id, user_id, name, platform, token_hash, created_at_ms, last_seen_ms)
         VALUES (?1,'u1','pc','windows',?1,?2,?2)",
        rusqlite::params![id, ts],
      )
      .unwrap();
  }
  conn
    .execute(
      "INSERT INTO orders (id, out_trade_no, user_id, amount_cents, method, epay_type, status, notify_raw, created_at_ms)
       VALUES ('o1','SO1','u1',9900,'wxpay','wxpay','paid','raw-secret-payload',?1)",
      [old],
    )
    .unwrap();

  let report = run_data_retention_cleanup(&conn, now);
  assert_eq!(report.feedback_deleted, 1);
  assert_eq!(report.devices_deleted, 1);
  assert_eq!(report.notify_raw_cleared, 1);

  // Fresh rows and the order itself survive; only notify_raw is cleared.
  let fb: i64 = conn
    .query_row("SELECT COUNT(*) FROM feedback", [], |r| r.get(0))
    .unwrap();
  assert_eq!(fb, 1);
  let notify: Option<String> = conn
    .query_row("SELECT notify_raw FROM orders WHERE id='o1'", [], |r| r.get(0))
    .unwrap();
  assert!(notify.is_none());
}
