// Account-semantics regression tests (2026-12-20 fix batch).
//
// Correct semantics being encoded:
// - users.email only holds a user-verified bound email. An OAuth
//   provider email lives in oauth_identities and does not make the
//   account email "bound", nor usable for email-code login/reset.
// - passwordSet/hasPassword ride along in every auth response
//   (register / password login / email-code login), so clients never
//   guess whether an account has a password.
// - OAuth-created accounts (password_set=0) set a first password via
//   email code after binding an email; no old password is required.
// - Registering or binding with an email code marks email_verified.
// - An existing verified email stays bound and usable.
// - planExpiresAtMs is never null in auth responses.
//
// Note: the OAuth callback itself cannot be exercised here (provider
// endpoints are hard-coded, no mock hook), so post-OAuth account state
// is seeded directly in the DB, matching the existing test style.
use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "test-admin-token";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!(
    "diehao-account-semantics-test-{tag}-{}",
    Uuid::new_v4().simple()
  ))
}

async fn spawn(dir: PathBuf, mode: RegisterMode, dev_echo: bool) -> String {
  let cfg = ServerConfig {
    data_dir: dir,
    allow_register: mode,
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

/// Every auth response must say whether a password is set and must
/// never ship a null planExpiresAtMs (client u64 parse failure).
fn assert_auth_shape(body: &Value, password_set: bool) {
  assert_eq!(
    body["passwordSet"],
    json!(password_set),
    "passwordSet missing/wrong in {body}"
  );
  assert_eq!(
    body["hasPassword"],
    json!(password_set),
    "hasPassword missing/wrong in {body}"
  );
  assert!(
    body["planExpiresAtMs"].is_number(),
    "planExpiresAtMs must be a number, got {} in {body}",
    body["planExpiresAtMs"]
  );
}

/// Register alice@example.com / alice / password123 (dev-echo codes on).
/// Returns (user_id, access_token, register_body).
async fn register_alice(http: &reqwest::Client, base: &str) -> (String, String, Value) {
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
    body,
  )
}

#[tokio::test]
async fn auth_responses_carry_password_set_and_non_null_plan_expiry() {
  let dir = temp_data_dir("auth-shape");
  let base = spawn(dir.clone(), RegisterMode::True, true).await;
  let http = reqwest::Client::new();

  // Register response.
  let (_user_id, _token, reg) = register_alice(&http, &base).await;
  assert_auth_shape(&reg, true);
  assert_eq!(reg["emailBound"], json!(true));

  // Password login response.
  let (status, login) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "alice", "password": "password123" }),
  )
  .await;
  assert_eq!(status, 200, "{login}");
  assert_auth_shape(&login, true);

  // Email-code login response.
  let (status, sent) = send_code(&http, &base, "alice@example.com", "login", None).await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, login) = post(
    &http,
    format!("{base}/v1/auth/email/login"),
    json!({ "email": "alice@example.com", "code": code }),
  )
  .await;
  assert_eq!(status, 200, "{login}");
  assert_auth_shape(&login, true);
  assert_eq!(login["emailBound"], json!(true));
}

#[tokio::test]
async fn buyout_first_user_auth_response_plan_expiry_not_null() {
  // Personal instance: first user is buyout/exempt, paid_until is NULL,
  // which used to ship planExpiresAtMs: null and break client parsing.
  let dir = temp_data_dir("buyout");
  let base = spawn(dir.clone(), RegisterMode::FirstOnly, false).await;
  let http = reqwest::Client::new();
  let (status, reg) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({ "username": "owner", "password": "password123" }),
  )
  .await;
  assert_eq!(status, 200, "{reg}");
  assert_auth_shape(&reg, true);
  assert_eq!(reg["planExpiresAtMs"], json!(0));
}

#[tokio::test]
async fn oauth_created_account_provider_bound_but_email_unbound() {
  let dir = temp_data_dir("oauth-profile");
  let base = spawn(dir.clone(), RegisterMode::True, true).await;
  let http = reqwest::Client::new();
  let (user_id, token, _reg) = register_alice(&http, &base).await;

  // Seed the state an OAuth-created account should be in: no password,
  // no bound account email, provider identity carrying its own email.
  {
    let conn = db(&dir);
    conn
      .execute(
        "UPDATE users SET password_set = 0, email = NULL, email_verified = 0 WHERE id = ?1",
        rusqlite::params![user_id],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('google', 'g-1', ?1, 'alice@google.example', 'Alice G', NULL, 1700000000000, NULL)",
        rusqlite::params![user_id],
      )
      .unwrap();
  }

  let (status, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200, "{profile}");
  // Provider shows bound with its email...
  let google = identity(&profile, "google");
  assert_eq!(google["bound"], json!(true));
  assert_eq!(google["email"], json!("alice@google.example"));
  // ...while the account email is honestly unbound, and no password.
  assert_eq!(profile["email"], Value::Null);
  assert_eq!(profile["emailBound"], json!(false));
  assert_eq!(profile["passwordSet"], json!(false));
  assert_eq!(profile["hasPassword"], json!(false));
}

#[tokio::test]
async fn unverified_provider_email_not_usable_and_bindable_by_owner() {
  // Legacy state (e.g. Microsoft OAuth): provider email was copied into
  // users.email without verification. It must not count as bound, must
  // not receive login/reset codes, and the owner must still be able to
  // bind that same email properly with a code.
  let dir = temp_data_dir("unverified-provider-email");
  let base = spawn(dir.clone(), RegisterMode::True, true).await;
  let http = reqwest::Client::new();
  let (user_id, token, _reg) = register_alice(&http, &base).await;
  {
    let conn = db(&dir);
    conn
      .execute(
        "UPDATE users SET password_set = 0, email = 'alice@ms.example', email_verified = 0 WHERE id = ?1",
        rusqlite::params![user_id],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('microsoft', 'm-1', ?1, 'alice@ms.example', 'Alice MS', NULL, 1700000000000, NULL)",
        rusqlite::params![user_id],
      )
      .unwrap();
  }

  // Profile: provider bound, account email NOT bound.
  let (status, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200, "{profile}");
  assert_eq!(identity(&profile, "microsoft")["bound"], json!(true));
  assert_eq!(
    profile["emailBound"],
    json!(false),
    "unverified provider email must not count as bound: {profile}"
  );

  // No login code for an unverified email.
  let (status, body) = send_code(&http, &base, "alice@ms.example", "login", None).await;
  assert_ne!(status, 200, "login code sent to unverified email: {body}");
  assert!(body.get("devCode").is_none(), "{body}");

  // No anonymous reset code either (account-takeover path).
  let (status, body) =
    send_code(&http, &base, "alice@ms.example", "reset_password", None).await;
  assert_ne!(status, 200, "reset code sent to unverified email: {body}");
  assert!(body.get("devCode").is_none(), "{body}");

  // The owner can still bind that same email with a code, turning it
  // into a genuinely verified bound email.
  let (status, sent) = send_code(
    &http,
    &base,
    "alice@ms.example",
    "bind",
    Some(&token),
  )
  .await;
  assert_eq!(status, 200, "bind code for own provider email: {sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, bound) = post_auth(
    &http,
    format!("{base}/v1/auth/email/bind"),
    &token,
    json!({ "email": "alice@ms.example", "code": code }),
  )
  .await;
  assert_eq!(status, 200, "{bound}");
  assert_eq!(bound["emailBound"], json!(true));
  let verified: i64 = db(&dir)
    .query_row(
      "SELECT email_verified FROM users WHERE id = ?1",
      rusqlite::params![user_id],
      |r| r.get(0),
    )
    .unwrap();
  assert_eq!(verified, 1, "bind with code must mark email_verified");
}

#[tokio::test]
async fn verified_bound_email_remains_bound_and_usable() {
  // Existing account whose email is verified (e.g. Google OAuth account
  // migrated as bound, or code-registered): semantics change must not
  // unbind it or break email-code login.
  let dir = temp_data_dir("verified-email");
  let base = spawn(dir.clone(), RegisterMode::True, true).await;
  let http = reqwest::Client::new();
  let (user_id, token, _reg) = register_alice(&http, &base).await;
  db(&dir)
    .execute(
      "UPDATE users SET email_verified = 1 WHERE id = ?1",
      rusqlite::params![user_id],
    )
    .unwrap();

  let (status, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200, "{profile}");
  assert_eq!(profile["email"], json!("alice@example.com"));
  assert_eq!(profile["emailBound"], json!(true));

  let (status, sent) = send_code(&http, &base, "alice@example.com", "login", None).await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, login) = post(
    &http,
    format!("{base}/v1/auth/email/login"),
    json!({ "email": "alice@example.com", "code": code }),
  )
  .await;
  assert_eq!(status, 200, "{login}");
  assert_eq!(login["emailBound"], json!(true));
  assert_auth_shape(&login, true);
}

#[tokio::test]
async fn oauth_account_sets_first_password_via_email_code() {
  let dir = temp_data_dir("set-first-password");
  let base = spawn(dir.clone(), RegisterMode::True, true).await;
  let http = reqwest::Client::new();
  let (user_id, token, _reg) = register_alice(&http, &base).await;

  // OAuth-created state: no password, no bound email, Google identity.
  {
    let conn = db(&dir);
    conn
      .execute(
        "UPDATE users SET password_set = 0, email = NULL, email_verified = 0 WHERE id = ?1",
        rusqlite::params![user_id],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES ('google', 'g-1', ?1, 'alice@google.example', 'Alice G', NULL, 1700000000000, NULL)",
        rusqlite::params![user_id],
      )
      .unwrap();
  }

  // Neither old password nor code: still rejected (no free password set).
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/password/change"),
    &token,
    json!({ "newPassword": "firstpassword123" }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("password_verification_required"));

  // Bind an email first (the designed path to a first password).
  let (status, sent) = send_code(
    &http,
    &base,
    "alice@example.com",
    "bind",
    Some(&token),
  )
  .await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, bound) = post_auth(
    &http,
    format!("{base}/v1/auth/email/bind"),
    &token,
    json!({ "email": "alice@example.com", "code": code }),
  )
  .await;
  assert_eq!(status, 200, "{bound}");
  assert_eq!(bound["emailBound"], json!(true));
  let verified: i64 = db(&dir)
    .query_row(
      "SELECT email_verified FROM users WHERE id = ?1",
      rusqlite::params![user_id],
      |r| r.get(0),
    )
    .unwrap();
  assert_eq!(verified, 1, "bind with code must mark email_verified");

  // Set the first password with a reset_password code, no old password.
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
    json!({ "emailCode": code, "newPassword": "firstpassword123" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");
  assert_eq!(body["passwordSet"], json!(true));

  // Profile and password login now report a set password.
  let (status, profile) = get_auth(&http, format!("{base}/v1/auth/profile"), &token).await;
  assert_eq!(status, 200, "{profile}");
  assert_eq!(profile["passwordSet"], json!(true));
  let (status, login) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "alice", "password": "firstpassword123" }),
  )
  .await;
  assert_eq!(status, 200, "{login}");
  assert_auth_shape(&login, true);
}

#[tokio::test]
async fn register_with_email_code_marks_email_verified() {
  let dir = temp_data_dir("register-verified");
  let base = spawn(dir.clone(), RegisterMode::True, true).await;
  let http = reqwest::Client::new();
  let (user_id, _token, _reg) = register_alice(&http, &base).await;
  let verified: i64 = db(&dir)
    .query_row(
      "SELECT email_verified FROM users WHERE id = ?1",
      rusqlite::params![user_id],
      |r| r.get(0),
    )
    .unwrap();
  assert_eq!(
    verified, 1,
    "registering with an email code must mark email_verified"
  );
}
