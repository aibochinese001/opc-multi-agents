use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

// sha256("hello")
const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!(
    "diehao-delete-test-{tag}-{}",
    Uuid::new_v4().simple()
  ))
}

fn cfg(dir: PathBuf) -> ServerConfig {
  ServerConfig {
    data_dir: dir,
    allow_register: RegisterMode::True,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: None,
    settings_encryption_key: None,
    email_dev_echo_code: false,
    public_base_url: Some("https://ai.example.test".to_string()),
  }
}

async fn spawn() -> (String, PathBuf) {
  let dir = temp_data_dir("srv");
  let state = AppState::new(cfg(dir.clone())).expect("init state");
  let app = build_router(state);
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let addr = listener.local_addr().expect("addr");
  tokio::spawn(async move {
    let _ = axum::serve(listener, app).await;
  });
  (format!("http://{addr}"), dir)
}

fn db(dir: &PathBuf) -> rusqlite::Connection {
  rusqlite::Connection::open(dir.join("sync.db")).expect("open db")
}

fn count(conn: &rusqlite::Connection, sql: &str, user_id: &str) -> i64 {
  conn
    .query_row(sql, rusqlite::params![user_id], |r| r.get(0))
    .unwrap()
}

#[tokio::test]
async fn consent_recorded_and_delete_account_cascades() {
  let (base, dir) = spawn().await;
  let http = reqwest::Client::new();

  // Register WITH consent version.
  let reg: Value = http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({
      "username": "deluser1",
      "password": "secret123",
      "privacyConsentVersion": "2026-12-20"
    }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let user_id = reg["userId"].as_str().unwrap().to_string();
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  {
    let conn = db(&dir);
    let (at, ver): (Option<i64>, Option<String>) = conn
      .query_row(
        "SELECT privacy_consent_at, privacy_consent_version FROM users WHERE id = ?1",
        rusqlite::params![user_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .unwrap();
    assert!(at.is_some() && at.unwrap() > 0);
    assert_eq!(ver.as_deref(), Some("2026-12-20"));
  }

  // Old client without the field still registers; consent stays NULL.
  let reg2: Value = http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({ "username": "deluser2", "password": "secret123" }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let user2 = reg2["userId"].as_str().unwrap().to_string();
  {
    let conn = db(&dir);
    let ver: Option<String> = conn
      .query_row(
        "SELECT privacy_consent_version FROM users WHERE id = ?1",
        rusqlite::params![user2],
        |r| r.get(0),
      )
      .unwrap();
    assert_eq!(ver, None);
  }

  // Seed sync data: snapshot, event, blob (+file), feedback, paid order.
  let snap = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&tok)
    .json(&json!({ "payload": "enc-snap", "expectedRevision": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(snap.status().as_u16(), 200);
  let ev = http
    .post(format!("{base}/v1/events"))
    .bearer_auth(&tok)
    .json(&json!({ "events": [
      { "eventId": "ev-1", "kind": "group_message_upsert", "entityId": "g1", "ciphertext": "ct" }
    ] }))
    .send()
    .await
    .unwrap();
  assert_eq!(ev.status().as_u16(), 200);
  let blob = http
    .put(format!("{base}/v1/blobs/{HELLO_SHA256}"))
    .bearer_auth(&tok)
    .body("hello")
    .send()
    .await
    .unwrap();
  assert_eq!(blob.status().as_u16(), 200);
  let blob_file = dir.join("blobs").join(&user_id).join(HELLO_SHA256);
  assert!(blob_file.exists(), "blob file should exist before delete");
  let fb = http
    .post(format!("{base}/v1/feedback"))
    .bearer_auth(&tok)
    .json(&json!({ "content": "hi", "contact": "wx: abc" }))
    .send()
    .await
    .unwrap();
  assert_eq!(fb.status().as_u16(), 200);
  {
    let conn = db(&dir);
    conn
      .execute(
        "INSERT INTO orders (id, out_trade_no, user_id, amount_cents, method, epay_type, status, trade_no, notify_raw, created_at_ms, paid_at_ms)
         VALUES ('ord-1', 'SO1', ?1, 9900, 'wxpay', 'wxpay', 'paid', 'trade-1', 'raw-callback', 1000, 2000)",
        rusqlite::params![user_id],
      )
      .unwrap();
  }

  // Unauthenticated and wrong-password attempts are rejected, data intact.
  let no_auth = http
    .post(format!("{base}/v1/auth/delete-account"))
    .json(&json!({ "password": "secret123" }))
    .send()
    .await
    .unwrap();
  assert_eq!(no_auth.status().as_u16(), 401);
  let wrong = http
    .post(format!("{base}/v1/auth/delete-account"))
    .bearer_auth(&tok)
    .json(&json!({ "password": "wrong-pass" }))
    .send()
    .await
    .unwrap();
  assert_eq!(wrong.status().as_u16(), 403);
  let wrong_body: Value = wrong.json().await.unwrap();
  assert_eq!(wrong_body["error"], json!("password_incorrect"));
  {
    let conn = db(&dir);
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM users WHERE id = ?1", &user_id), 1);
  }

  // Correct password deletes everything; order anonymized but retained.
  let del = http
    .post(format!("{base}/v1/auth/delete-account"))
    .bearer_auth(&tok)
    .json(&json!({ "password": "secret123" }))
    .send()
    .await
    .unwrap();
  assert_eq!(del.status().as_u16(), 200);
  let del_body: Value = del.json().await.unwrap();
  assert_eq!(del_body["ok"], json!(true));
  assert_eq!(del_body["deleted"], json!(true));
  {
    let conn = db(&dir);
    for table in ["users", "devices", "snapshots", "events", "blobs", "feedback"] {
      let col = if table == "users" { "id" } else { "user_id" };
      assert_eq!(
        count(&conn, &format!("SELECT COUNT(*) FROM {table} WHERE {col} = ?1"), &user_id),
        0,
        "{table} rows should be deleted"
      );
    }
    let (uid, amount, status, notify, created): (
      Option<String>,
      i64,
      String,
      Option<String>,
      i64,
    ) = conn
      .query_row(
        "SELECT user_id, amount_cents, status, notify_raw, created_at_ms FROM orders WHERE id = 'ord-1'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
      )
      .unwrap();
    assert_eq!(uid, None, "order user link anonymized");
    assert_eq!(amount, 9900);
    assert_eq!(status, "paid");
    assert_eq!(notify, None, "raw gateway callback dropped");
    assert_eq!(created, 1000);
    // The other user is untouched.
    assert_eq!(count(&conn, "SELECT COUNT(*) FROM users WHERE id = ?1", &user2), 1);
  }
  assert!(!blob_file.exists(), "blob file should be removed");
  assert!(!dir.join("blobs").join(&user_id).exists(), "blob dir removed");

  // Token is dead and login fails after deletion.
  let after = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap();
  assert_eq!(after.status().as_u16(), 401);
  let login = http
    .post(format!("{base}/v1/auth/login"))
    .json(&json!({ "username": "deluser1", "password": "secret123" }))
    .send()
    .await
    .unwrap();
  assert_eq!(login.status().as_u16(), 401);
}

#[tokio::test]
async fn legacy_db_migration_adds_consent_and_nullable_orders() {
  let dir = temp_data_dir("legacy");
  std::fs::create_dir_all(&dir).unwrap();
  {
    // Pre-consent, pre-anonymize schema (orders.user_id NOT NULL + CASCADE).
    let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
    conn
      .execute_batch(
        r#"
        CREATE TABLE users (
          id TEXT PRIMARY KEY,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          created_at_ms INTEGER NOT NULL
        );
        CREATE TABLE orders (
          id TEXT PRIMARY KEY,
          out_trade_no TEXT UNIQUE NOT NULL,
          user_id TEXT NOT NULL,
          amount_cents INTEGER NOT NULL,
          method TEXT NOT NULL,
          epay_type TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          trade_no TEXT,
          notify_raw TEXT,
          created_at_ms INTEGER NOT NULL,
          paid_at_ms INTEGER,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        INSERT INTO users VALUES ('u1', 'legacy1', 'v1$x$y', 1000);
        INSERT INTO orders VALUES ('o1', 'SO9', 'u1', 9900, 'alipay', 'alipay', 'paid', 't1', 'raw', 1000, 2000);
        "#,
      )
      .unwrap();
  }
  let _state = AppState::new(cfg(dir.clone())).expect("migrate legacy db");
  let conn = db(&dir);
  let cols: Vec<String> = {
    let mut stmt = conn.prepare("PRAGMA table_info(users)").unwrap();
    let rows = stmt.query_map([], |r| r.get::<_, String>(1)).unwrap();
    rows.flatten().collect()
  };
  assert!(cols.iter().any(|c| c == "privacy_consent_at"));
  assert!(cols.iter().any(|c| c == "privacy_consent_version"));
  let notnull: i64 = conn
    .query_row(
      "SELECT \"notnull\" FROM pragma_table_info('orders') WHERE name = 'user_id'",
      [],
      |r| r.get(0),
    )
    .unwrap();
  assert_eq!(notnull, 0, "orders.user_id must become nullable");
  // Existing order survived the rebuild and can now be anonymized.
  conn
    .execute("UPDATE orders SET user_id = NULL WHERE id = 'o1'", [])
    .unwrap();
  let amount: i64 = conn
    .query_row("SELECT amount_cents FROM orders WHERE id = 'o1'", [], |r| r.get(0))
    .unwrap();
  assert_eq!(amount, 9900);
  // Idempotent: second init is a no-op.
  drop(conn);
  let _state2 = AppState::new(cfg(dir.clone())).expect("re-init migrated db");
}
