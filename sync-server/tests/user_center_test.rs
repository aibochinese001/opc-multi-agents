// User-center server APIs: profile OAuth binding state, bind-start,
// unbind guard, change password (old password / email code), reset
// password (forgot), password_set backfill.
use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "test-admin-token";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!(
    "diehao-user-center-test-{tag}-{}",
    Uuid::new_v4().simple()
  ))
}

async fn spawn(dir: PathBuf, dev_echo: bool) -> String {
  let cfg = ServerConfig {
    data_dir: dir,
    allow_register: RegisterMode::True,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: Some(ADMIN_TOKEN.to_string()),
    public_base_url: Some("https://ai.example.test".to_string()),
    settings_encryption_key: Some("test-settings-key".to_string()),
    email_dev_echo_code: dev_echo,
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
  (resp.status().as_u16(), resp.json().await.unwrap())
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
  (resp.status().as_u16(), resp.json().await.unwrap())
}

async fn get_auth(http: &reqwest::Client, url: String, token: &str) -> (u16, Value) {
  let resp = http.get(url).bearer_auth(token).send().await.unwrap();
  (resp.status().as_u16(), resp.json().await.unwrap())
}

async fn send_code(
  http: &reqwest::Client,
  base: &str,
  email: &str,
  purpose: &str,
  token: Option<&str>,
) -> (u16, Value) {
  let url = format!("{base}/v1/auth/email/code");
  let body = json!({ "email": email, "purpose": purpose });
  match token {
    Some(t) => post_auth(http, url, t, body).await,
    None => post(http, url, body).await,
  }
}

/// Register alice@example.com / alice / password123 (dev-echo codes on).
async fn register_alice(http: &reqwest::Client, base: &str) -> (String, String) {
  let (status, sent) = send_code(http, base, "alice@example.com", "register", None).await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, body) = post(
    http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "alice",
      "password": "password123",
      "email": "alice@example.com",
      "emailCode": code,
      "deviceName": "Test PC",
      "platform": "windows"
    }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  (
    body["userId"].as_str().unwrap().to_string(),
    body["accessToken"].as_str().unwrap().to_string(),
  )
}

fn db(dir: &PathBuf) -> rusqlite::Connection {
  rusqlite::Connection::open(dir.join("sync.db")).expect("open db")
}

fn identity<'a>(profile: &'a Value, provider: &str) -> &'a Value {
  profile["oauthIdentities"]
    .as_array()
    .unwrap()
    .iter()
    .find(|e| e["provider"] == json!(provider))
    .unwrap_or_else(|| panic!("no {provider} entry in {profile}"))
}

#[tokio::test]
async fn profile_bind_start_and_unbind_guard() {
  let dir = temp_data_dir("bind");
  let base = spawn(dir.clone(), true).await;
  let http = reqwest::Client::new();
  let (user_id, token) = register_alice(&http, &base).await;

  // Profile lists all three providers, unbound and unconfigured.
  let (status, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200, "{profile}");
  assert_eq!(profile["oauthIdentities"].as_array().unwrap().len(), 3);
  for provider in ["github", "google", "microsoft"] {
    assert_eq!(identity(&profile, provider)["bound"], json!(false));
    assert_eq!(identity(&profile, provider)["configured"], json!(false));
    assert_eq!(identity(&profile, provider)["nickname"], Value::Null);
  }
  assert_eq!(profile["passwordSet"], json!(true));
  assert_eq!(profile["hasPassword"], json!(true));

  // Bind-start requires login; unconfigured provider is rejected.
  let (status, _) = post(
    &http,
    format!("{base}/v1/auth/oauth/bind/start"),
    json!({ "provider": "github" }),
  )
  .await;
  assert_eq!(status, 401);
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/oauth/bind/start"),
    &token,
    json!({ "provider": "github" }),
  )
  .await;
  assert_eq!(status, 403, "{body}");

  // Configure GitHub; bind-start now returns authorize URL + poll token.
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({
      "oauthProviders": {
        "github": { "enabled": true, "clientId": "gh-client-id", "clientSecret": "gh-secret" }
      }
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let (status, started) = post_auth(
    &http,
    format!("{base}/v1/auth/oauth/bind/start"),
    &token,
    json!({ "provider": "github" }),
  )
  .await;
  assert_eq!(status, 200, "{started}");
  assert_eq!(started["mode"], json!("bind"));
  assert!(started["authorizeUrl"]
    .as_str()
    .unwrap()
    .starts_with("https://github.com/login/oauth/authorize?"));
  let poll_token = started["pollToken"].as_str().unwrap().to_string();
  let (status, poll) = post(
    &http,
    format!("{base}/v1/auth/oauth/poll"),
    json!({ "pollToken": poll_token }),
  )
  .await;
  assert_eq!(status, 200);
  assert_eq!(poll["status"], json!("pending"));

  // Simulate the completed callback by inserting the identity row.
  db(&dir)
    .execute(
      "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('github', '42', ?1, 'alice@gh.example', 'Alice GH', NULL, 1700000000000, NULL)",
      rusqlite::params![user_id],
    )
    .unwrap();
  let (_, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  let gh = identity(&profile, "github");
  assert_eq!(gh["bound"], json!(true));
  assert_eq!(gh["configured"], json!(true));
  assert_eq!(gh["nickname"], json!("Alice GH"));
  assert_eq!(gh["email"], json!("alice@gh.example"));
  assert_eq!(gh["boundAtMs"], json!(1700000000000i64));

  // Already bound: bind-start conflicts; unbind of unbound provider 404s.
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/oauth/bind/start"),
    &token,
    json!({ "provider": "github" }),
  )
  .await;
  assert_eq!(status, 409, "{body}");
  assert_eq!(body["error"], json!("oauth_already_bound"));
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/oauth/unbind"),
    &token,
    json!({ "provider": "google" }),
  )
  .await;
  assert_eq!(status, 404, "{body}");
  assert_eq!(body["error"], json!("oauth_not_bound"));

  // Password + email remain, so unbind succeeds (POST and DELETE forms).
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/oauth/unbind"),
    &token,
    json!({ "provider": "github" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  assert_eq!(body["ok"], json!(true));
  let (_, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(identity(&profile, "github")["bound"], json!(false));

  // OAuth-only account simulation: no password, no email, one identity
  // -> unbind must refuse (last login method).
  {
    let conn = db(&dir);
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('github', '42', ?1, NULL, 'Alice GH', NULL, 1700000000000, NULL)",
        rusqlite::params![user_id],
      )
      .unwrap();
    conn
      .execute(
        "UPDATE users SET password_set = 0, email = NULL WHERE id = ?1",
        rusqlite::params![user_id],
      )
      .unwrap();
  }
  let resp = http
    .delete(format!("{base}/v1/auth/oauth/github"))
    .bearer_auth(&token)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 409);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["error"], json!("last_login_method"));

  // A bound email (codes deliverable via dev echo) counts as a method.
  db(&dir)
    .execute(
      "UPDATE users SET email = 'alice@example.com' WHERE id = ?1",
      rusqlite::params![user_id],
    )
    .unwrap();
  let resp = http
    .delete(format!("{base}/v1/auth/oauth/github"))
    .bearer_auth(&token)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
}

#[tokio::test]
async fn unbind_email_not_counted_when_codes_undeliverable() {
  // No dev echo, no SMTP: a bound email cannot receive login codes, so
  // it must not count as a remaining login method.
  let dir = temp_data_dir("unbind-nosmtp");
  let base = spawn(dir.clone(), false).await;
  let http = reqwest::Client::new();
  // Registration without email is allowed while email auth is unusable.
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({ "username": "bob", "password": "password123" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  let user_id = body["userId"].as_str().unwrap().to_string();
  let token = body["accessToken"].as_str().unwrap().to_string();
  {
    let conn = db(&dir);
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('google', 'g-1', ?1, 'bob@example.com', 'Bob', NULL, 1700000000000, NULL)",
        rusqlite::params![user_id],
      )
      .unwrap();
    conn
      .execute(
        "UPDATE users SET password_set = 0, email = 'bob@example.com' WHERE id = ?1",
        rusqlite::params![user_id],
      )
      .unwrap();
  }
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/oauth/unbind"),
    &token,
    json!({ "provider": "google" }),
  )
  .await;
  assert_eq!(status, 409, "{body}");
  assert_eq!(body["error"], json!("last_login_method"));
}

#[tokio::test]
async fn change_and_reset_password() {
  let dir = temp_data_dir("password");
  let base = spawn(dir.clone(), true).await;
  let http = reqwest::Client::new();
  let (_user_id, token) = register_alice(&http, &base).await;

  // Second device session, to prove change revokes other devices only.
  let (status, login2) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "alice", "password": "password123", "deviceName": "Phone", "platform": "android" }),
  )
  .await;
  assert_eq!(status, 200, "{login2}");
  let token2 = login2["accessToken"].as_str().unwrap().to_string();

  // Neither old password nor code -> 400; wrong old -> 403; same -> 400.
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "newPassword": "newpassword456" }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("password_verification_required"));
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "oldPassword": "wrong-password", "newPassword": "newpassword456" }),
  )
  .await;
  assert_eq!(status, 403, "{body}");
  assert_eq!(body["error"], json!("password_incorrect"));
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "oldPassword": "password123", "newPassword": "password123" }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("same_password"));

  // Correct old password: change succeeds, other device revoked,
  // current device stays, old password no longer logs in.
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "oldPassword": "password123", "newPassword": "newpassword456" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  assert_eq!(body["passwordSet"], json!(true));
  assert_eq!(body["revokedOtherDevices"], json!(1));
  let (status, _) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200);
  let (status, _) = get_auth(&http, format!("{base}/v1/auth/profile"), &token2).await;
  assert_eq!(status, 401);
  let (status, _) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "alice", "password": "password123" }),
  )
  .await;
  assert_eq!(status, 401);
  let (status, _) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "alice", "password": "newpassword456" }),
  )
  .await;
  assert_eq!(status, 200);

  // Change via email code (logged in, own bound email only).
  let (status, body) = send_code(
    &http,
    &base,
    "other@example.com",
    "reset_password",
    Some(&token),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("email_not_bound"));
  let (status, sent) = send_code(
    &http,
    &base,
    "alice@example.com",
    "reset_password",
    Some(&token),
  )
  .await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "emailCode": code, "newPassword": "thirdpassword789" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");

  // Forgot-password reset: anonymous code + reset revokes all devices.
  // Backdate the logged-in reset code so the 60s resend cooldown does
  // not make this test timing-dependent on a fast machine.
  db(&dir)
    .execute(
      "UPDATE email_codes SET created_at_ms = created_at_ms - 61000 WHERE purpose = 'reset_password'",
      [],
    )
    .unwrap();
  let (status, body) = send_code(&http, &base, "nobody@example.com", "reset_password", None).await;
  assert_eq!(status, 404, "{body}");
  let (status, sent) =
    send_code(&http, &base, "alice@example.com", "reset_password", None).await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/password/reset"),
    json!({ "email": "alice@example.com", "code": "000000", "newPassword": "fourthpassword0" }),
  )
  .await;
  // 000000 could theoretically be the issued code; accept either path
  // only when it really was.
  if code != "000000" {
    assert_eq!(status, 400, "{body}");
    let (status, body) = post(
      &http,
      format!("{base}/v1/auth/password/reset"),
      json!({ "email": "alice@example.com", "code": code, "newPassword": "fourthpassword0" }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
  }
  let (status, _) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 401);
  let (status, _) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "alice", "password": "fourthpassword0" }),
  )
  .await;
  assert_eq!(status, 200);
}

#[tokio::test]
async fn password_set_backfill_for_preexisting_oauth_accounts() {
  let dir = temp_data_dir("backfill");
  let base = spawn(dir.clone(), true).await;
  let http = reqwest::Client::new();
  let (user_id, token) = register_alice(&http, &base).await;
  {
    let conn = db(&dir);
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('microsoft', 'm-1', ?1, NULL, 'Alice MS', NULL, 1700000000000, NULL)",
        rusqlite::params![user_id],
      )
      .unwrap();
    // Simulate a database created before password_set existed.
    conn
      .execute("ALTER TABLE users DROP COLUMN password_set", [])
      .unwrap();
  }
  // A fresh server instance on the same data dir runs the migration.
  let base2 = spawn(dir.clone(), true).await;
  let (status, profile) = get_auth(&http, format!("{base2}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200, "{profile}");
  assert_eq!(profile["passwordSet"], json!(false));
  assert_eq!(identity(&profile, "microsoft")["bound"], json!(true));

  // Old-password change still verifies against the hash and flips the
  // flag back to set.
  let (status, body) = post_auth(
    &http,
    format!("{base2}/v1/auth/password/change"),
    &token,
    json!({ "oldPassword": "password123", "newPassword": "newpassword456" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  let (_, profile) = get_auth(&http, format!("{base2}/v1/auth/profile"), &token).await;
  assert_eq!(profile["passwordSet"], json!(true));
}
