use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "email-auth-admin-token";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!(
    "diehao-email-auth-test-{tag}-{}",
    Uuid::new_v4().simple()
  ))
}

struct SpawnOpts {
  mode: RegisterMode,
  dev_echo: bool,
  encryption_key: Option<String>,
}

async fn spawn(opts: SpawnOpts) -> (String, PathBuf) {
  let dir = temp_data_dir("srv");
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: opts.mode,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: Some(ADMIN_TOKEN.to_string()),
    public_base_url: Some("https://ai.example.test".to_string()),
    settings_encryption_key: opts.encryption_key,
    email_dev_echo_code: opts.dev_echo,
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

fn dev_spawn() -> SpawnOpts {
  SpawnOpts {
    mode: RegisterMode::True,
    dev_echo: true,
    encryption_key: Some("test-settings-key".to_string()),
  }
}

async fn post(http: &reqwest::Client, url: String, body: Value) -> (u16, Value) {
  let resp = http.post(url).json(&body).send().await.unwrap();
  (resp.status().as_u16(), resp.json().await.unwrap())
}

async fn post_auth(http: &reqwest::Client, url: String, token: &str, body: Value) -> (u16, Value) {
  let resp = http
    .post(url)
    .bearer_auth(token)
    .json(&body)
    .send()
    .await
    .unwrap();
  (resp.status().as_u16(), resp.json().await.unwrap())
}

async fn send_code(http: &reqwest::Client, base: &str, email: &str, purpose: &str) -> (u16, Value) {
  post(
    http,
    format!("{base}/v1/auth/email/code"),
    json!({ "email": email, "purpose": purpose }),
  )
  .await
}

fn db(dir: &PathBuf) -> rusqlite::Connection {
  rusqlite::Connection::open(dir.join("sync.db")).expect("open db")
}

#[tokio::test]
async fn register_with_email_code_then_email_login_and_profile() {
  let (base, _dir) = spawn(dev_spawn()).await;
  let http = reqwest::Client::new();

  // Dev echo returns the code (only because the test enabled the switch).
  let (status, sent) = send_code(&http, &base, "Alice@Example.com", "register").await;
  assert_eq!(status, 200, "{sent}");
  assert_eq!(sent["devEcho"], json!(true));
  let code = sent["devCode"].as_str().unwrap().to_string();
  assert_eq!(code.len(), 6);

  // Wrong code is rejected and burns an attempt.
  let wrong = if code == "000000" { "000001" } else { "000000" };
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "alice", "password": "secret123",
      "email": "alice@example.com", "nickname": "爱丽丝", "emailCode": wrong
    }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("email_code_incorrect"));

  // Correct code registers with email + nickname bound.
  let (status, reg) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "alice", "password": "secret123",
      "email": "alice@example.com", "nickname": "爱丽丝", "emailCode": code
    }),
  )
  .await;
  assert_eq!(status, 200, "{reg}");
  assert_eq!(reg["email"], json!("alice@example.com"));
  assert_eq!(reg["nickname"], json!("爱丽丝"));
  assert_eq!(reg["emailBound"], json!(true));
  let token = reg["accessToken"].as_str().unwrap().to_string();

  // Profile reflects email/nickname/emailBound.
  let resp = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&token)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let profile: Value = resp.json().await.unwrap();
  assert_eq!(profile["email"], json!("alice@example.com"));
  assert_eq!(profile["nickname"], json!("爱丽丝"));
  assert_eq!(profile["emailBound"], json!(true));

  // Code is single-use: replaying it for login fails (purpose differs and
  // the register code is consumed).
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/email/login"),
    json!({ "email": "alice@example.com", "code": code }),
  )
  .await;
  assert_eq!(status, 400, "{body}");

  // Email-code login issues a session.
  let (status, sent) = send_code(&http, &base, "alice@example.com", "login").await;
  assert_eq!(status, 200, "{sent}");
  let login_code = sent["devCode"].as_str().unwrap().to_string();
  let (status, login) = post(
    &http,
    format!("{base}/v1/auth/email/login"),
    json!({ "email": "alice@example.com", "code": login_code, "deviceName": "Test", "platform": "test" }),
  )
  .await;
  assert_eq!(status, 200, "{login}");
  assert_eq!(login["username"], json!("alice"));
  assert_eq!(login["emailBound"], json!(true));
  assert!(login["accessToken"].as_str().is_some());

  // Registering the same email again is a conflict at code-send time.
  let (status, body) = send_code(&http, &base, "alice@example.com", "register").await;
  assert_eq!(status, 409, "{body}");
  assert_eq!(body["error"], json!("email_taken"));
}

#[tokio::test]
async fn register_requires_email_once_email_auth_ready() {
  let (base, _dir) = spawn(dev_spawn()).await;
  let http = reqwest::Client::new();
  // Email auth usable (dev echo) + open registration => email mandatory.
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({ "username": "bob", "password": "secret123" }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("email_required"));
  // Email without code is rejected too.
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({ "username": "bob", "password": "secret123", "email": "bob@example.com" }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("email_code_required"));
}

#[tokio::test]
async fn legacy_register_and_login_without_smtp_still_work() {
  // No SMTP, no dev echo: nobody is locked out; send-code fails loudly.
  let (base, _dir) = spawn(SpawnOpts {
    mode: RegisterMode::True,
    dev_echo: false,
    encryption_key: None,
  })
  .await;
  let http = reqwest::Client::new();

  let (status, body) = send_code(&http, &base, "carol@example.com", "register").await;
  assert_eq!(status, 503, "{body}");
  assert_eq!(body["error"], json!("smtp_not_configured"));
  assert!(body.get("devCode").is_none());

  let (status, reg) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({ "username": "carol", "password": "secret123" }),
  )
  .await;
  assert_eq!(status, 200, "{reg}");
  assert_eq!(reg["email"], Value::Null);
  assert_eq!(reg["emailBound"], json!(false));
  let token = reg["accessToken"].as_str().unwrap().to_string();

  let resp = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&token)
    .send()
    .await
    .unwrap();
  let profile: Value = resp.json().await.unwrap();
  assert_eq!(profile["emailBound"], json!(false));
  assert_eq!(profile["nickname"], Value::Null);

  // Password login still works for the unbound legacy account.
  let (status, login) = post(
    &http,
    format!("{base}/v1/auth/login"),
    json!({ "username": "carol", "password": "secret123" }),
  )
  .await;
  assert_eq!(status, 200, "{login}");
  assert_eq!(login["emailBound"], json!(false));

  // Health advertises email auth state.
  let health: Value = http
    .get(format!("{base}/health"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(health["emailAuth"]["smtpConfigured"], json!(false));
  assert_eq!(
    health["emailAuth"]["emailRequiredForRegister"],
    json!(false)
  );
}

#[tokio::test]
async fn resend_cooldown_and_daily_limit() {
  let (base, dir) = spawn(dev_spawn()).await;
  let http = reqwest::Client::new();

  let (status, _) = send_code(&http, &base, "dave@example.com", "register").await;
  assert_eq!(status, 200);
  // Immediate resend hits the 60s cooldown.
  let (status, body) = send_code(&http, &base, "dave@example.com", "register").await;
  assert_eq!(status, 429, "{body}");
  assert_eq!(body["error"], json!("email_code_resend_too_soon"));

  // Backdate rows to simulate a day of sends, then the daily cap applies.
  {
    let conn = db(&dir);
    let now = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_millis() as i64;
    for i in 0..10 {
      conn
        .execute(
          "INSERT INTO email_codes (id, email, purpose, code_hash, attempts, created_at_ms, expires_at_ms, consumed_at_ms) VALUES (?1, 'erin@example.com', 'register', 'v1$x$y', 0, ?2, ?3, ?2)",
          rusqlite::params![format!("seed-{i}"), now - 3_600_000 - i * 61_000, now + 600_000],
        )
        .unwrap();
    }
  }
  let (status, body) = send_code(&http, &base, "erin@example.com", "register").await;
  assert_eq!(status, 429, "{body}");
  assert_eq!(body["error"], json!("email_code_daily_limit"));
}

#[tokio::test]
async fn expired_code_and_attempt_limit() {
  let (base, dir) = spawn(dev_spawn()).await;
  let http = reqwest::Client::new();

  let (status, sent) = send_code(&http, &base, "frank@example.com", "register").await;
  assert_eq!(status, 200);
  let code = sent["devCode"].as_str().unwrap().to_string();
  // Expire it directly in the DB.
  {
    let conn = db(&dir);
    conn
      .execute(
        "UPDATE email_codes SET expires_at_ms = 1 WHERE email = 'frank@example.com'",
        [],
      )
      .unwrap();
  }
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "frank", "password": "secret123",
      "email": "frank@example.com", "emailCode": code
    }),
  )
  .await;
  assert_eq!(status, 400, "{body}");
  assert_eq!(body["error"], json!("email_code_expired"));

  // Five wrong attempts kill the code even for the right value afterwards.
  let (status, sent) = send_code(&http, &base, "grace@example.com", "register").await;
  assert_eq!(status, 200);
  let code = sent["devCode"].as_str().unwrap().to_string();
  let wrong = if code == "000000" { "000001" } else { "000000" };
  for _ in 0..5 {
    let (status, _) = post(
      &http,
      format!("{base}/v1/auth/register"),
      json!({
        "username": "grace", "password": "secret123",
        "email": "grace@example.com", "emailCode": wrong
      }),
    )
    .await;
    assert_eq!(status, 400);
  }
  let (status, body) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "grace", "password": "secret123",
      "email": "grace@example.com", "emailCode": code
    }),
  )
  .await;
  assert_eq!(status, 429, "{body}");
  assert_eq!(body["error"], json!("email_code_attempts_exceeded"));
}

#[tokio::test]
async fn bind_email_for_legacy_account() {
  let (base, _dir) = spawn(dev_spawn()).await;
  let http = reqwest::Client::new();

  // Register with email first so a second account exists to clash with.
  let (_, sent) = send_code(&http, &base, "heidi@example.com", "register").await;
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, reg) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "heidi", "password": "secret123",
      "email": "heidi@example.com", "emailCode": code
    }),
  )
  .await;
  assert_eq!(status, 200, "{reg}");

  // Simulate a legacy account: register then clear email in DB is not
  // possible via API; instead bind flow is exercised by registering ivan
  // with one email and rebinding to another after clearing via DB is out
  // of scope — here ivan registers with email, then tries to bind heidi's.
  let (_, sent) = send_code(&http, &base, "ivan@example.com", "register").await;
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, reg) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "ivan", "password": "secret123",
      "email": "ivan@example.com", "emailCode": code
    }),
  )
  .await;
  assert_eq!(status, 200, "{reg}");
  let ivan_token = reg["accessToken"].as_str().unwrap().to_string();

  // Bind requires auth.
  let (status, _) = send_code(&http, &base, "ivan2@example.com", "bind").await;
  assert_eq!(status, 401);

  // Binding someone else's email conflicts before any code is sent.
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/auth/email/code"),
    &ivan_token,
    json!({ "email": "heidi@example.com", "purpose": "bind" }),
  )
  .await;
  assert_eq!(status, 409, "{body}");
  assert_eq!(body["error"], json!("email_taken"));

  // Happy-path rebind to a fresh email (+ nickname update).
  let (status, sent) = post_auth(
    &http,
    format!("{base}/v1/auth/email/code"),
    &ivan_token,
    json!({ "email": "ivan2@example.com", "purpose": "bind" }),
  )
  .await;
  assert_eq!(status, 200, "{sent}");
  let code = sent["devCode"].as_str().unwrap().to_string();
  let (status, bound) = post_auth(
    &http,
    format!("{base}/v1/auth/email/bind"),
    &ivan_token,
    json!({ "email": "ivan2@example.com", "code": code, "nickname": "伊万" }),
  )
  .await;
  assert_eq!(status, 200, "{bound}");
  assert_eq!(bound["email"], json!("ivan2@example.com"));
  assert_eq!(bound["nickname"], json!("伊万"));
  assert_eq!(bound["emailBound"], json!(true));

  // Old email no longer logs in; new one does.
  let (status, body) = send_code(&http, &base, "ivan@example.com", "login").await;
  assert_eq!(status, 404, "{body}");
  let (status, _) = send_code(&http, &base, "ivan2@example.com", "login").await;
  assert_eq!(status, 200);

  // PUT profile updates nickname.
  let resp = http
    .put(format!("{base}/v1/auth/profile"))
    .bearer_auth(&ivan_token)
    .json(&json!({ "nickname": "小伊万" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let profile: Value = resp.json().await.unwrap();
  assert_eq!(profile["nickname"], json!("小伊万"));
  assert_eq!(profile["email"], json!("ivan2@example.com"));
}

#[tokio::test]
async fn smtp_admin_settings_encrypt_password_and_test_endpoint() {
  let (base, dir) = spawn(SpawnOpts {
    mode: RegisterMode::True,
    dev_echo: false,
    encryption_key: Some("test-settings-key".to_string()),
  })
  .await;
  let http = reqwest::Client::new();

  // Test endpoint before configuration: explicit 503, no fake success.
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/admin/smtp/test"),
    ADMIN_TOKEN,
    json!({}),
  )
  .await;
  assert_eq!(status, 503, "{body}");
  assert_eq!(body["error"], json!("smtp_not_configured"));

  // Save SMTP settings including password.
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({
      "smtpHost": "smtp.example.com",
      "smtpPort": 465,
      "smtpUsername": "noreply@example.com",
      "smtpPassword": "auth-code-123",
      "smtpFrom": "noreply@example.com",
      "smtpSecurity": "ssl"
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let saved: Value = resp.json().await.unwrap();
  assert_eq!(saved["smtpConfigured"], json!(true));
  assert_eq!(saved["smtpPasswordSet"], json!(true));
  assert_eq!(saved["smtpPasswordMasked"], json!("********"));
  assert!(saved.get("smtpPassword").is_none());

  // Stored value is encrypted, never the plaintext.
  {
    let conn = db(&dir);
    let stored: String = conn
      .query_row(
        "SELECT value FROM settings WHERE key = 'smtp_password_enc'",
        [],
        |r| r.get(0),
      )
      .unwrap();
    assert!(stored.starts_with("v1:"), "{stored}");
    assert!(!stored.contains("auth-code-123"));
  }

  // Invalid security mode rejected; previous config untouched.
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "smtpSecurity": "bogus" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 400);

  // Health now requires email for open registration.
  let health: Value = http
    .get(format!("{base}/health"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(health["emailAuth"]["smtpConfigured"], json!(true));
  assert_eq!(health["emailAuth"]["emailRequiredForRegister"], json!(true));
}

#[tokio::test]
async fn smtp_password_refused_without_encryption_key() {
  let (base, _dir) = spawn(SpawnOpts {
    mode: RegisterMode::True,
    dev_echo: false,
    encryption_key: None,
  })
  .await;
  let http = reqwest::Client::new();
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({
      "smtpHost": "smtp.example.com",
      "smtpUsername": "noreply@example.com",
      "smtpPassword": "auth-code-123",
      "smtpFrom": "noreply@example.com"
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 400);
  let body: Value = resp.json().await.unwrap();
  assert_eq!(body["error"], json!("settings_encryption_key_missing"));
}

// --- Fake SMTP server: verifies the hand-rolled client end to end ---

fn b64_decode(input: &str) -> Vec<u8> {
  let mut table = [255u8; 256];
  for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    .iter()
    .enumerate()
  {
    table[*c as usize] = i as u8;
  }
  let mut out = Vec::new();
  let mut acc: u32 = 0;
  let mut bits = 0;
  for &c in input.as_bytes() {
    if c == b'=' || c == b'\r' || c == b'\n' {
      continue;
    }
    let v = table[c as usize];
    if v == 255 {
      continue;
    }
    acc = (acc << 6) | v as u32;
    bits += 6;
    if bits >= 8 {
      bits -= 8;
      out.push((acc >> bits) as u8);
    }
  }
  out
}

#[tokio::test]
async fn smtp_send_via_fake_server_delivers_code() {
  use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let smtp_port = listener.local_addr().unwrap().port();
  let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4);
  tokio::spawn(async move {
    // Serve two connections: admin test mail + verification code mail.
    for _ in 0..2 {
      let Ok((stream, _)) = listener.accept().await else {
        return;
      };
      let tx = tx.clone();
      tokio::spawn(async move {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut captured = String::new();
        let _ = write_half.write_all(b"220 fake ESMTP\r\n").await;
        let mut in_data = false;
        loop {
          let mut line = String::new();
          match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            _ => {}
          }
          captured.push_str(&line);
          let upper = line.to_ascii_uppercase();
          let reply: &[u8] = if in_data {
            if line.trim_end() == "." {
              in_data = false;
              b"250 queued\r\n"
            } else {
              continue;
            }
          } else if upper.starts_with("EHLO") {
            b"250-fake\r\n250 AUTH LOGIN\r\n"
          } else if upper.starts_with("AUTH LOGIN") {
            b"334 VXNlcm5hbWU6\r\n"
          } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
            b"250 ok\r\n"
          } else if upper.starts_with("DATA") {
            in_data = true;
            b"354 end with .\r\n"
          } else if upper.starts_with("QUIT") {
            let _ = write_half.write_all(b"221 bye\r\n").await;
            break;
          } else {
            // AUTH username/password base64 lines.
            if captured.matches("AUTH LOGIN").count() == 1
              && !upper.starts_with("MAIL")
            {
              // First credential line -> password prompt; second -> 235.
              let auth_lines = captured
                .lines()
                .filter(|l| {
                  !l.to_ascii_uppercase().starts_with("EHLO")
                    && !l.to_ascii_uppercase().starts_with("AUTH")
                })
                .count();
              if auth_lines <= 1 {
                b"334 UGFzc3dvcmQ6\r\n"
              } else {
                b"235 authenticated\r\n"
              }
            } else {
              b"250 ok\r\n"
            }
          };
          let _ = write_half.write_all(reply).await;
        }
        let _ = tx.send(captured).await;
      });
    }
  });

  let (base, _dir) = spawn(SpawnOpts {
    mode: RegisterMode::True,
    dev_echo: false,
    encryption_key: Some("test-settings-key".to_string()),
  })
  .await;
  let http = reqwest::Client::new();
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({
      "smtpHost": "127.0.0.1",
      "smtpPort": smtp_port,
      "smtpUsername": "noreply@example.com",
      "smtpPassword": "auth-code-123",
      "smtpFrom": "noreply@example.com",
      "smtpSecurity": "none"
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  // Admin test mail succeeds against the fake server.
  let (status, body) = post_auth(
    &http,
    format!("{base}/v1/admin/smtp/test"),
    ADMIN_TOKEN,
    json!({ "to": "judy@example.com" }),
  )
  .await;
  assert_eq!(status, 200, "{body}");

  // Verification code mail: no devCode in response, code arrives by mail.
  let (status, sent) = send_code(&http, &base, "judy@example.com", "register").await;
  assert_eq!(status, 200, "{sent}");
  assert!(sent.get("devCode").is_none());

  let mut mails = Vec::new();
  for _ in 0..2 {
    let mail = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
      .await
      .expect("mail within timeout")
      .expect("mail captured");
    mails.push(mail);
  }
  let decode_body = |mail: &str| -> String {
    let body_b64 = mail
      .split("\r\n\r\n")
      .nth(1)
      .unwrap_or("")
      .split("\r\n.\r\n")
      .next()
      .unwrap_or("");
    String::from_utf8_lossy(&b64_decode(body_b64)).to_string()
  };
  let code_mail = mails
    .iter()
    .find(|m| decode_body(m).contains("验证码为"))
    .expect("code mail captured");
  // AUTH LOGIN credentials were sent base64-encoded.
  assert!(code_mail.contains("AUTH LOGIN"));
  // Decode the base64 body and extract the 6-digit code.
  let body_text = decode_body(code_mail);
  let code: String = body_text
    .chars()
    .collect::<Vec<_>>()
    .windows(6)
    .find(|w| w.iter().all(|c| c.is_ascii_digit()))
    .map(|w| w.iter().collect())
    .expect("6-digit code in mail body");

  let (status, reg) = post(
    &http,
    format!("{base}/v1/auth/register"),
    json!({
      "username": "judy", "password": "secret123",
      "email": "judy@example.com", "nickname": "朱迪", "emailCode": code
    }),
  )
  .await;
  assert_eq!(status, 200, "{reg}");
  assert_eq!(reg["emailBound"], json!(true));
}
