use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "test-admin-token";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!(
    "diehao-feedback-test-{tag}-{}",
    Uuid::new_v4().simple()
  ))
}

async fn spawn(mode: RegisterMode, admin_token: Option<&str>) -> (String, PathBuf) {
  let dir = temp_data_dir("srv");
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: mode,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: admin_token.map(|s| s.to_string()),
    settings_encryption_key: None,
    email_dev_echo_code: false,
    public_base_url: Some("https://ai.example.test".to_string()),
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

async fn register(http: &reqwest::Client, base: &str, username: &str) -> (u16, Value) {
  let resp = http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({ "username": username, "password": "secret123" }))
    .send()
    .await
    .unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

async fn submit(
  http: &reqwest::Client,
  base: &str,
  token: Option<&str>,
  body: Value,
) -> (u16, Value) {
  let mut req = http.post(format!("{base}/v1/feedback")).json(&body);
  if let Some(tok) = token {
    req = req.bearer_auth(tok);
  }
  let resp = req.send().await.unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

async fn admin_get(http: &reqwest::Client, base: &str, path: &str) -> (u16, Value) {
  let resp = http
    .get(format!("{base}{path}"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

#[tokio::test]
async fn feedback_submit_and_admin_flow() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  // Unauthenticated submission is rejected.
  let (status, _) = submit(&http, &base, None, json!({ "content": "hello" })).await;
  assert_eq!(status, 401);
  let (status, _) = submit(&http, &base, Some("bogus"), json!({ "content": "hello" })).await;
  assert_eq!(status, 401);

  let (status, reg) = register(&http, &base, "fbuser1").await;
  assert_eq!(status, 200);
  let tok = reg["accessToken"].as_str().unwrap().to_string();

  // Validation: empty / missing / overlong content, overlong contact/version.
  for body in [
    json!({ "content": "   " }),
    json!({ "contact": "a@b.c" }),
    json!({ "content": "反".repeat(2001) }),
    json!({ "content": "ok", "contact": "x".repeat(201) }),
    json!({ "content": "ok", "clientVersion": "v".repeat(65) }),
    json!({ "content": 42 }),
  ] {
    let (status, resp) = submit(&http, &base, Some(&tok), body).await;
    assert_eq!(status, 400, "{resp}");
    assert_eq!(resp["error"], json!("invalid_feedback"));
  }

  // Two successful submissions (minute limit is 2); content is trimmed.
  let (status, first) = submit(
    &http,
    &base,
    Some(&tok),
    json!({ "content": "  群聊偶尔卡顿  ", "contact": "wx: abc", "clientVersion": "0.9.13" }),
  )
  .await;
  assert_eq!(status, 200, "{first}");
  assert_eq!(first["ok"], json!(true));
  let first_id = first["id"].as_str().unwrap().to_string();
  let (status, second) = submit(
    &http,
    &base,
    Some(&tok),
    json!({ "content": "<script>alert(1)</script>" }),
  )
  .await;
  assert_eq!(status, 200, "{second}");
  let second_id = second["id"].as_str().unwrap().to_string();

  // Admin endpoints reject missing / wrong admin token.
  for path in ["/v1/admin/feedback"] {
    let resp = http.get(format!("{base}{path}")).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let resp = http
      .get(format!("{base}{path}"))
      .bearer_auth("wrong-token")
      .send()
      .await
      .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
  }
  let resp = http
    .post(format!("{base}/v1/admin/feedback/{first_id}/read"))
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);
  let resp = http
    .delete(format!("{base}/v1/admin/feedback/{first_id}"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 401);

  // Admin list: newest first, both unread.
  let (status, list) = admin_get(&http, &base, "/v1/admin/feedback").await;
  assert_eq!(status, 200);
  assert_eq!(list["unreadCount"], json!(2));
  let items = list["items"].as_array().unwrap();
  assert_eq!(items.len(), 2);
  assert_eq!(items[0]["id"], json!(second_id));
  assert_eq!(items[0]["content"], json!("<script>alert(1)</script>"));
  assert_eq!(items[0]["contact"], json!(""));
  assert_eq!(items[0]["read"], json!(false));
  assert_eq!(items[0]["readAtMs"], Value::Null);
  assert_eq!(items[1]["id"], json!(first_id));
  assert_eq!(items[1]["username"], json!("fbuser1"));
  assert_eq!(items[1]["content"], json!("群聊偶尔卡顿"));
  assert_eq!(items[1]["contact"], json!("wx: abc"));
  assert_eq!(items[1]["clientVersion"], json!("0.9.13"));
  assert!(items[1]["createdAtMs"].as_i64().unwrap() > 0);

  // Unread filter + limit.
  let (status, unread) = admin_get(&http, &base, "/v1/admin/feedback?unread=1&limit=1").await;
  assert_eq!(status, 200);
  assert_eq!(unread["items"].as_array().unwrap().len(), 1);
  assert_eq!(unread["unreadCount"], json!(2));

  // Mark read (idempotent, keeps first read time).
  let resp = http
    .post(format!("{base}/v1/admin/feedback/{first_id}/read"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let marked: Value = resp.json().await.unwrap();
  assert_eq!(marked["ok"], json!(true));
  let read_at = marked["readAtMs"].as_i64().unwrap();
  assert!(read_at > 0);
  let resp = http
    .post(format!("{base}/v1/admin/feedback/{first_id}/read"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let marked2: Value = resp.json().await.unwrap();
  assert_eq!(marked2["readAtMs"], json!(read_at));

  let (_, list) = admin_get(&http, &base, "/v1/admin/feedback?unread=1").await;
  assert_eq!(list["unreadCount"], json!(1));
  assert_eq!(list["items"].as_array().unwrap().len(), 1);
  assert_eq!(list["items"][0]["id"], json!(second_id));

  // Marking a missing id is 404.
  let resp = http
    .post(format!("{base}/v1/admin/feedback/nope/read"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 404);

  // Delete, then deleting again is 404.
  let resp = http
    .delete(format!("{base}/v1/admin/feedback/{second_id}"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let resp = http
    .delete(format!("{base}/v1/admin/feedback/{second_id}"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 404);
  let (_, list) = admin_get(&http, &base, "/v1/admin/feedback").await;
  assert_eq!(list["items"].as_array().unwrap().len(), 1);
  assert_eq!(list["unreadCount"], json!(0));

  // Admin page carries the feedback card.
  let page = http.get(format!("{base}/admin")).send().await.unwrap();
  assert_eq!(page.status().as_u16(), 200);
  let html = page.text().await.unwrap();
  assert!(html.contains("意见反馈"));
  assert!(html.contains("feedbackBody"));
  assert!(html.contains("loadFeedback"));

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn feedback_rate_limited() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  let (status, reg) = register(&http, &base, "fbuser2").await;
  assert_eq!(status, 200);
  let tok = reg["accessToken"].as_str().unwrap().to_string();

  // Minute limit: 2 allowed, the 3rd within a minute is 429.
  for i in 0..2 {
    let (status, resp) =
      submit(&http, &base, Some(&tok), json!({ "content": format!("msg {i}") })).await;
    assert_eq!(status, 200, "{resp}");
  }
  let (status, resp) = submit(&http, &base, Some(&tok), json!({ "content": "msg 3" })).await;
  assert_eq!(status, 429);
  assert_eq!(resp["error"], json!("feedback_rate_limited"));

  // Another user is unaffected.
  let (status, reg) = register(&http, &base, "fbuser3").await;
  assert_eq!(status, 200);
  let tok3 = reg["accessToken"].as_str().unwrap().to_string();
  let (status, _) = submit(&http, &base, Some(&tok3), json!({ "content": "hi" })).await;
  assert_eq!(status, 200);

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn feedback_trial_expired_allowed_disabled_rejected() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  // Zero-day trial: entitlement already expired at registration.
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "trialDays": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let (status, reg) = register(&http, &base, "fbexpired").await;
  assert_eq!(status, 200);
  assert_eq!(reg["entitlementStatus"], json!("trial_expired"));
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  let user_id = reg["userId"].as_str().unwrap().to_string();

  // Boundary lengths (2000 / 200 / 64 chars) are accepted even when expired.
  let (status, resp) = submit(
    &http,
    &base,
    Some(&tok),
    json!({
      "content": "反".repeat(2000),
      "contact": "x".repeat(200),
      "clientVersion": "v".repeat(64),
    }),
  )
  .await;
  assert_eq!(status, 200, "{resp}");

  // Disabled accounts are rejected by authentication.
  let resp = http
    .post(format!("{base}/v1/admin/users/{user_id}/disable"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let (status, _) = submit(&http, &base, Some(&tok), json!({ "content": "again" })).await;
  assert_eq!(status, 403);

  let _ = std::fs::remove_dir_all(&dir);
}
