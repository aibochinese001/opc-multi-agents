use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "admin-users-test-token";

async fn spawn() -> (String, PathBuf) {
  let dir: PathBuf =
    std::env::temp_dir().join(format!("diehao-admin-users-test-{}", Uuid::new_v4().simple()));
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: RegisterMode::True,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: Some(ADMIN_TOKEN.to_string()),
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

async fn register(http: &reqwest::Client, base: &str, username: &str) -> Value {
  http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({
      "username": username,
      "password": "secret123",
      "deviceName": "MacBook",
      "platform": "macos"
    }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap()
}

async fn admin_get(http: &reqwest::Client, base: &str, path: &str) -> Value {
  http
    .get(format!("{base}{path}"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap()
}

fn db(dir: &PathBuf) -> rusqlite::Connection {
  rusqlite::Connection::open(dir.join("sync.db")).expect("open db")
}

#[tokio::test]
async fn admin_user_state_search_pagination_and_grant_guardrails() {
  let (base, dir) = spawn().await;
  let http = reqwest::Client::new();

  let alice = register(&http, &base, "alice").await;
  let alice_id = alice["userId"].as_str().unwrap().to_string();
  let bob = register(&http, &base, "bob").await;
  let bob_id = bob["userId"].as_str().unwrap().to_string();
  let carol = register(&http, &base, "carol").await;
  let carol_id = carol["userId"].as_str().unwrap().to_string();

  // alice: verified bound email. bob: OAuth-style account — unverified
  // provider email in users.email, no password set, google identity.
  // carol: permanent buyout plan.
  {
    let conn = db(&dir);
    conn
      .execute(
        "UPDATE users SET email = 'alice@example.com', email_verified = 1, nickname = 'Alice L' WHERE id = ?1",
        rusqlite::params![alice_id],
      )
      .unwrap();
    conn
      .execute(
        "UPDATE users SET email = 'bob@gmail.com', email_verified = 0, password_set = 0 WHERE id = ?1",
        rusqlite::params![bob_id],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, created_at_ms) VALUES ('google', 'g-1', ?1, 'bob@gmail.com', 'Bob G', 1)",
        rusqlite::params![bob_id],
      )
      .unwrap();
    conn
      .execute(
        "UPDATE users SET plan = 'buyout' WHERE id = ?1",
        rusqlite::params![carol_id],
      )
      .unwrap();
  }

  // List: newest first, total counts all matches, page size honored.
  let page1 = admin_get(&http, &base, "/v1/admin/users?limit=2&offset=0").await;
  assert_eq!(page1["total"], json!(3));
  assert_eq!(page1["users"].as_array().unwrap().len(), 2);
  assert_eq!(page1["users"][0]["username"], json!("carol"));
  let page2 = admin_get(&http, &base, "/v1/admin/users?limit=2&offset=2").await;
  assert_eq!(page2["users"].as_array().unwrap().len(), 1);
  assert_eq!(page2["users"][0]["username"], json!("alice"));

  // True state: alice bound, bob unverified + provider email separate.
  let alice_row = &page2["users"][0];
  assert_eq!(alice_row["email"], json!("alice@example.com"));
  assert_eq!(alice_row["emailBound"], json!(true));
  assert_eq!(alice_row["passwordSet"], json!(true));

  let bob_search = admin_get(&http, &base, "/v1/admin/users?q=bob@gmail.com").await;
  assert_eq!(bob_search["total"], json!(1));
  let bob_row = &bob_search["users"][0];
  assert_eq!(bob_row["username"], json!("bob"));
  assert_eq!(bob_row["email"], Value::Null);
  assert_eq!(bob_row["emailBound"], json!(false));
  assert_eq!(bob_row["unverifiedEmail"], json!("bob@gmail.com"));
  assert_eq!(bob_row["passwordSet"], json!(false));
  let google = bob_row["oauthIdentities"]
    .as_array()
    .unwrap()
    .iter()
    .find(|i| i["provider"] == json!("google"))
    .unwrap()
    .clone();
  assert_eq!(google["bound"], json!(true));
  assert_eq!(google["email"], json!("bob@gmail.com"));

  // Search by nickname and bound email too.
  let by_nick = admin_get(&http, &base, "/v1/admin/users?q=Alice%20L").await;
  assert_eq!(by_nick["total"], json!(1));
  let by_email = admin_get(&http, &base, "/v1/admin/users?q=alice@example.com").await;
  assert_eq!(by_email["total"], json!(1));

  // Grant with expectedPaidUntilMs: first succeeds, replay conflicts
  // instead of stacking another period.
  let grant = http
    .post(format!("{base}/v1/admin/users/{alice_id}/grant-buyout"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "expectedPaidUntilMs": null }))
    .send()
    .await
    .unwrap();
  assert_eq!(grant.status().as_u16(), 200);
  let grant_body: Value = grant.json().await.unwrap();
  let paid_until = grant_body["user"]["paidUntilMs"].as_i64().unwrap();
  assert!(paid_until > 0);

  let replay = http
    .post(format!("{base}/v1/admin/users/{alice_id}/grant-buyout"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "expectedPaidUntilMs": null }))
    .send()
    .await
    .unwrap();
  assert_eq!(replay.status().as_u16(), 409);

  // Deliberate renewal with the fresh expectation still works.
  let renew = http
    .post(format!("{base}/v1/admin/users/{alice_id}/grant-buyout"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "expectedPaidUntilMs": paid_until }))
    .send()
    .await
    .unwrap();
  assert_eq!(renew.status().as_u16(), 200);
  let renew_body: Value = renew.json().await.unwrap();
  assert!(renew_body["user"]["paidUntilMs"].as_i64().unwrap() > paid_until);

  // Permanent buyout account can never be granted (no downgrade).
  let carol_grant = http
    .post(format!("{base}/v1/admin/users/{carol_id}/grant-buyout"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "expectedPaidUntilMs": null }))
    .send()
    .await
    .unwrap();
  assert_eq!(carol_grant.status().as_u16(), 409);
  let carol_after = admin_get(&http, &base, "/v1/admin/users?q=carol").await;
  assert_eq!(carol_after["users"][0]["plan"], json!("buyout"));
}

#[tokio::test]
async fn admin_rescue_reset_password_and_unbind_oauth() {
  let (base, dir) = spawn().await;
  let http = reqwest::Client::new();

  let dave = register(&http, &base, "dave").await;
  let dave_id = dave["userId"].as_str().unwrap().to_string();
  let dave_token = dave["accessToken"].as_str().unwrap().to_string();

  // dave: google identity is his only login method (no password set,
  // no bound email) — unbind must be refused.
  {
    let conn = db(&dir);
    conn
      .execute(
        "UPDATE users SET password_set = 0 WHERE id = ?1",
        rusqlite::params![dave_id],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, created_at_ms) VALUES ('google', 'g-2', ?1, 'dave@gmail.com', 1)",
        rusqlite::params![dave_id],
      )
      .unwrap();
  }
  let unbind = http
    .post(format!("{base}/v1/admin/users/{dave_id}/unbind-oauth"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "provider": "google" }))
    .send()
    .await
    .unwrap();
  assert_eq!(unbind.status().as_u16(), 409);

  // Reset password: temporary password issued once, old session dead,
  // temp password logs in, audit log records it without the password.
  let reset = http
    .post(format!("{base}/v1/admin/users/{dave_id}/reset-password"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(reset.status().as_u16(), 200);
  let reset_body: Value = reset.json().await.unwrap();
  let temp_password = reset_body["temporaryPassword"].as_str().unwrap().to_string();
  assert_eq!(temp_password.chars().count(), 16);
  assert_eq!(reset_body["user"]["passwordSet"], json!(true));
  assert_eq!(reset_body["user"]["deviceCount"], json!(0));

  let old_session = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&dave_token)
    .send()
    .await
    .unwrap();
  assert!(old_session.status().as_u16() >= 400);

  let login = http
    .post(format!("{base}/v1/auth/login"))
    .json(&json!({
      "username": "dave",
      "password": temp_password,
      "deviceName": "MacBook",
      "platform": "macos"
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(login.status().as_u16(), 200);

  // Now password login exists, so unbind is allowed.
  let unbind2 = http
    .post(format!("{base}/v1/admin/users/{dave_id}/unbind-oauth"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "provider": "google" }))
    .send()
    .await
    .unwrap();
  assert_eq!(unbind2.status().as_u16(), 200);
  let unbind_body: Value = unbind2.json().await.unwrap();
  let google = unbind_body["user"]["oauthIdentities"]
    .as_array()
    .unwrap()
    .iter()
    .find(|i| i["provider"] == json!("google"))
    .unwrap()
    .clone();
  assert_eq!(google["bound"], json!(false));

  // Unbinding again: not bound.
  let unbind3 = http
    .post(format!("{base}/v1/admin/users/{dave_id}/unbind-oauth"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "provider": "google" }))
    .send()
    .await
    .unwrap();
  assert_eq!(unbind3.status().as_u16(), 404);

  // Audit trail has both rescue actions and never the temp password.
  let audit = admin_get(&http, &base, "/v1/admin/audit-logs?limit=50").await;
  let items = audit["items"].as_array().unwrap();
  assert!(items.iter().any(|a| a["action"] == json!("user_password_reset")));
  assert!(items.iter().any(|a| a["action"] == json!("user_oauth_unbind")));
  assert!(!serde_json::to_string(&audit).unwrap().contains(&temp_password));
}
