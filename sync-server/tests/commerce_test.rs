use diehao_sync_server::{build_router, epay_sign, AppState, RegisterMode, ServerConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "test-admin-token";

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!("diehao-commerce-test-{tag}-{}", Uuid::new_v4().simple()))
}

async fn spawn(mode: RegisterMode, admin_token: Option<&str>) -> (String, PathBuf) {
  spawn_in(temp_data_dir("srv"), mode, admin_token).await
}

async fn spawn_in(dir: PathBuf, mode: RegisterMode, admin_token: Option<&str>) -> (String, PathBuf) {
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: mode,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: admin_token.map(ToString::to_string),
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

async fn login(http: &reqwest::Client, base: &str, username: &str) -> (u16, Value) {
  let resp = http
    .post(format!("{base}/v1/auth/login"))
    .json(&json!({ "username": username, "password": "secret123" }))
    .send()
    .await
    .unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

async fn admin_put_settings(http: &reqwest::Client, base: &str, body: Value) -> (u16, Value) {
  let resp = http
    .put(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&body)
    .send()
    .await
    .unwrap();
  let status = resp.status().as_u16();
  (status, resp.json().await.unwrap())
}

#[tokio::test]
async fn open_register_grants_trial_and_pay_config_defaults() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  let (status, reg) = register(&http, &base, "buyer1").await;
  assert_eq!(status, 200);
  assert_eq!(reg["plan"], json!("trial"));
  assert_eq!(reg["entitlementStatus"], json!("trial"));
  assert_eq!(reg["restricted"], json!(false));
  assert_eq!(reg["paidAtMs"], Value::Null);
  let expires = reg["trialExpiresAtMs"].as_i64().unwrap();
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_millis() as i64;
  // Default trial is 1 day.
  assert!(expires > now + 23 * 3_600_000 && expires < now + 25 * 3_600_000);
  let tok = reg["accessToken"].as_str().unwrap().to_string();

  // Trial user can sync.
  let snap = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&tok)
    .json(&json!({ "payload": "enc-1", "expectedRevision": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(snap.status().as_u16(), 200);

  // Public pay config: 99 CNY, wxpay/alipay listed, ecny/usdt hidden
  // (type empty), no pid/key leakage, not pay-ready before epay setup.
  let cfg_resp = http.get(format!("{base}/v1/pay/config")).send().await.unwrap();
  let cfg_text = cfg_resp.text().await.unwrap();
  assert!(!cfg_text.contains("epayKey") && !cfg_text.contains("epayPid"));
  let cfg: Value = serde_json::from_str(&cfg_text).unwrap();
  assert_eq!(cfg["priceCents"], json!(9900));
  assert_eq!(cfg["originalPriceCents"], json!(28000));
  assert_eq!(cfg["serviceYears"], json!(3));
  assert_eq!(cfg["money"], json!("99.00"));
  assert_eq!(cfg["trialDays"], json!(1));
  assert_eq!(cfg["payReady"], json!(false));
  assert_eq!(cfg["enabledMethods"], json!(["wxpay", "alipay"]));
  // Download link defaults empty (landing shows "下载即将开放").
  assert_eq!(cfg["downloadUrl"], json!(""));
  // Invalid download URL is rejected and does not clobber settings.
  let (status, _) = admin_put_settings(&http, &base, json!({ "downloadUrl": "not a url" })).await;
  assert_eq!(status, 400);
  let (status, saved) = admin_put_settings(
    &http,
    &base,
    json!({ "downloadUrlAndroid": "https://example.com/app.apk",
      "downloadUrlWindows": "https://example.com/app.exe" }),
  )
  .await;
  assert_eq!(status, 200);
  assert_eq!(saved["downloadUrl"], json!("https://example.com/app.apk"));
  let cfg2: Value = http
    .get(format!("{base}/v1/pay/config"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(cfg2["downloadUrl"], json!("https://example.com/app.apk"));

  // Order before epay is configured -> epay_not_configured.
  let order = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "wxpay" }))
    .send()
    .await
    .unwrap();
  assert_eq!(order.status().as_u16(), 503);
  let order_json: Value = order.json().await.unwrap();
  assert_eq!(order_json["error"], json!("epay_not_configured"));

  // ecny has no type yet -> unavailable even before epay setup checks.
  let order2 = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "ecny" }))
    .send()
    .await
    .unwrap();
  assert_eq!(order2.status().as_u16(), 400);
  assert_eq!(
    order2.json::<Value>().await.unwrap()["error"],
    json!("pay_method_unavailable")
  );

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn trial_expired_restricts_sync_but_allows_profile_and_pay() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  // Zero-day trial: registration succeeds, entitlement already expired.
  let (status, _) = admin_put_settings(&http, &base, json!({ "trialDays": 0 })).await;
  assert_eq!(status, 200);
  let (status, reg) = register(&http, &base, "expired1").await;
  assert_eq!(status, 200);
  assert_eq!(reg["plan"], json!("trial"));
  assert_eq!(reg["restricted"], json!(true));
  assert_eq!(reg["entitlementStatus"], json!("trial_expired"));
  let tok = reg["accessToken"].as_str().unwrap().to_string();

  // Sync endpoints reject with trial_expired + plan info.
  for (method, path) in [
    ("GET", "/v1/snapshot"),
    ("GET", "/v1/events?since=0"),
    ("GET", "/v1/auth/devices"),
  ] {
    let resp = http
      .request(method.parse().unwrap(), format!("{base}{path}"))
      .bearer_auth(&tok)
      .send()
      .await
      .unwrap();
    assert_eq!(resp.status().as_u16(), 403, "{method} {path}");
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], json!("trial_expired"));
    assert_eq!(body["plan"], json!("trial"));
    assert!(body["trialExpiresAtMs"].as_i64().is_some());
  }

  // Profile and pay config stay usable.
  let profile = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap();
  assert_eq!(profile.status().as_u16(), 200);
  let profile: Value = profile.json().await.unwrap();
  assert_eq!(profile["entitlementStatus"], json!("trial_expired"));

  // Login returns restricted 403 but still carries a usable token.
  let (status, login_body) = login(&http, &base, "expired1").await;
  assert_eq!(status, 403);
  assert_eq!(login_body["error"], json!("trial_expired"));
  let tok2 = login_body["accessToken"].as_str().unwrap().to_string();
  let profile2 = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&tok2)
    .send()
    .await
    .unwrap();
  assert_eq!(profile2.status().as_u16(), 200);

  // Admin extends trial -> sync works again.
  let user_id = reg["userId"].as_str().unwrap().to_string();
  let ext = http
    .post(format!("{base}/v1/admin/users/{user_id}/extend-trial"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({ "days": 7 }))
    .send()
    .await
    .unwrap();
  assert_eq!(ext.status().as_u16(), 200);
  let (status, login_body) = login(&http, &base, "expired1").await;
  assert_eq!(status, 200);
  assert_eq!(login_body["restricted"], json!(false));

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn disabled_user_cannot_login_or_use_token() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let (_, reg) = register(&http, &base, "victim1").await;
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  let user_id = reg["userId"].as_str().unwrap().to_string();

  let resp = http
    .post(format!("{base}/v1/admin/users/{user_id}/disable"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  assert_eq!(
    resp.json::<Value>().await.unwrap()["user"]["disabled"],
    json!(true)
  );

  let (status, body) = login(&http, &base, "victim1").await;
  assert_eq!(status, 403);
  assert_eq!(body["error"], json!("account_disabled"));
  assert!(body.get("accessToken").is_none());

  let profile = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap();
  assert_eq!(profile.status().as_u16(), 403);
  assert_eq!(
    profile.json::<Value>().await.unwrap()["error"],
    json!("account_disabled")
  );

  let resp = http
    .post(format!("{base}/v1/admin/users/{user_id}/enable"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let (status, _) = login(&http, &base, "victim1").await;
  assert_eq!(status, 200);

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn first_only_first_user_is_buyout_and_exempt() {
  let (base, dir) = spawn(RegisterMode::FirstOnly, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  let (status, reg) = register(&http, &base, "owner").await;
  assert_eq!(status, 200);
  assert_eq!(reg["plan"], json!("buyout"));
  assert_eq!(reg["exempt"], json!(true));
  assert_eq!(reg["trialExpiresAtMs"], Value::Null);
  assert!(reg["paidAtMs"].as_i64().is_some());
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  let user_id = reg["userId"].as_str().unwrap().to_string();

  // Even after an admin revoke, the first_only first user stays exempt:
  // login and sync keep working (personal instance protection).
  let resp = http
    .post(format!("{base}/v1/admin/users/{user_id}/revoke"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let revoked: Value = resp.json().await.unwrap();
  assert_eq!(revoked["user"]["exempt"], json!(true));
  assert_eq!(revoked["user"]["restricted"], json!(false));

  let (status, body) = login(&http, &base, "owner").await;
  assert_eq!(status, 200);
  assert_eq!(body["effectivePlan"], json!("buyout"));

  let snap = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&tok)
    .json(&json!({ "payload": "enc-owner", "expectedRevision": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(snap.status().as_u16(), 200);

  // Buyout/exempt users cannot create payment orders.
  let order = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "wxpay" }))
    .send()
    .await
    .unwrap();
  assert_eq!(order.status().as_u16(), 409);
  assert_eq!(
    order.json::<Value>().await.unwrap()["error"],
    json!("already_buyout")
  );

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn epay_order_notify_activates_service_idempotently_and_renews() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let (_, reg) = register(&http, &base, "payer1").await;
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  let (_, reg2) = register(&http, &base, "payer2").await;
  let tok2 = reg2["accessToken"].as_str().unwrap().to_string();

  // Configure epay + ecny/usdt channel types via admin.
  let (status, settings) = admin_put_settings(
    &http,
    &base,
    json!({
      "epayApiUrl": "https://pay.example.test/",
      "epayPid": "1001",
      "epayKey": "testkey123",
      "payMethods": {
        "wxpay": { "enabled": true, "type": "wxpay" },
        "alipay": { "enabled": true, "type": "alipay" },
        "ecny": { "enabled": true, "type": "ecnypay" },
        "usdt": { "enabled": false, "type": "usdtpay" }
      }
    }),
  )
  .await;
  assert_eq!(status, 200);
  assert_eq!(settings["epayKeySet"], json!(true));
  assert_eq!(settings["epayKeyMasked"], json!("********"));
  assert!(!settings.to_string().contains("testkey123"));

  let cfg: Value = http
    .get(format!("{base}/v1/pay/config"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(cfg["payReady"], json!(true));
  assert_eq!(cfg["enabledMethods"], json!(["wxpay", "alipay", "ecny"]));

  // Disabled method rejected.
  let bad = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "usdt" }))
    .send()
    .await
    .unwrap();
  assert_eq!(bad.status().as_u16(), 400);

  // Create order: submit.php URL with signed params.
  let order_resp = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "wxpay" }))
    .send()
    .await
    .unwrap();
  assert_eq!(order_resp.status().as_u16(), 200);
  let order: Value = order_resp.json().await.unwrap();
  assert_eq!(order["status"], json!("pending"));
  assert_eq!(order["amountCents"], json!(9900));
  let order_id = order["orderId"].as_str().unwrap().to_string();
  let out_trade_no = order["outTradeNo"].as_str().unwrap().to_string();
  let pay_url = order["payUrl"].as_str().unwrap().to_string();
  assert!(pay_url.starts_with("https://pay.example.test/submit.php?"), "{pay_url}");
  assert!(pay_url.contains("money=99.00"), "{pay_url}");
  assert!(pay_url.contains("sign_type=MD5"), "{pay_url}");
  assert!(
    pay_url.contains("notify_url=https%3A%2F%2Fai.example.test%2Fv1%2Fpay%2Fnotify"),
    "{pay_url}"
  );

  // Another user cannot see the order.
  let other = http
    .get(format!("{base}/v1/pay/orders/{order_id}"))
    .bearer_auth(&tok2)
    .send()
    .await
    .unwrap();
  assert_eq!(other.status().as_u16(), 404);

  let notify_params = |money: &str, key: &str| -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = [
      ("pid", "1001"),
      ("trade_no", "EPAY20261220001"),
      ("out_trade_no", out_trade_no.as_str()),
      ("type", "wxpay"),
      ("name", "账号与数据管理服务 3 年"),
      ("money", money),
      ("trade_status", "TRADE_SUCCESS"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let sign = epay_sign(&params, key);
    params.push(("sign".to_string(), sign));
    params.push(("sign_type".to_string(), "MD5".to_string()));
    params
  };

  // Bad signature -> fail, still trial.
  let resp = http
    .post(format!("{base}/v1/pay/notify"))
    .form(&notify_params("99.00", "wrong-key"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.text().await.unwrap(), "fail");

  // Wrong amount with valid signature -> fail, still pending.
  let resp = http
    .post(format!("{base}/v1/pay/notify"))
    .form(&notify_params("0.01", "testkey123"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.text().await.unwrap(), "fail");
  let check: Value = http
    .get(format!("{base}/v1/pay/orders/{order_id}"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(check["status"], json!("pending"));
  assert_eq!(check["plan"], json!("trial"));

  // Correct notify (GET style) -> success + 3-year service activation.
  let resp = http
    .get(format!("{base}/v1/pay/notify"))
    .query(&notify_params("99.00", "testkey123"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.text().await.unwrap(), "success");
  let check: Value = http
    .get(format!("{base}/v1/pay/orders/{order_id}"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(check["status"], json!("paid"));
  assert_eq!(check["plan"], json!("paid"));
  assert_eq!(check["effectivePlan"], json!("buyout"));
  assert_eq!(check["entitlementStatus"], json!("paid"));
  let paid_at = check["paidAt"].as_i64().unwrap();
  let paid_until = check["paidUntilMs"].as_i64().unwrap();
  assert!(paid_until > paid_at + 2 * 365 * 86_400_000);
  assert!(paid_until < paid_at + 4 * 365 * 86_400_000);

  // Repeat notify -> success again, paid_at unchanged (idempotent).
  let resp = http
    .post(format!("{base}/v1/pay/notify"))
    .form(&notify_params("99.00", "testkey123"))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.text().await.unwrap(), "success");
  let check2: Value = http
    .get(format!("{base}/v1/pay/orders/{order_id}"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(check2["paidAt"].as_i64().unwrap(), paid_at);
  assert_eq!(check2["paidUntilMs"].as_i64().unwrap(), paid_until);

  // Active paid users may renew; the new term stacks on paid_until.
  let renew_resp = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "wxpay" }))
    .send()
    .await
    .unwrap();
  assert_eq!(renew_resp.status().as_u16(), 200);
  let renew_order: Value = renew_resp.json().await.unwrap();
  let renew_id = renew_order["orderId"].as_str().unwrap().to_string();
  let renew_no = renew_order["outTradeNo"].as_str().unwrap().to_string();
  let mut renew_params: Vec<(String, String)> = [
    ("pid", "1001"),
    ("trade_no", "EPAY20261220002"),
    ("out_trade_no", renew_no.as_str()),
    ("type", "wxpay"),
    ("name", "账号与数据管理服务 3 年"),
    ("money", "99.00"),
    ("trade_status", "TRADE_SUCCESS"),
  ]
  .iter()
  .map(|(k, v)| (k.to_string(), v.to_string()))
  .collect();
  let renew_sign = epay_sign(&renew_params, "testkey123");
  renew_params.push(("sign".to_string(), renew_sign));
  renew_params.push(("sign_type".to_string(), "MD5".to_string()));
  let resp = http
    .post(format!("{base}/v1/pay/notify"))
    .form(&renew_params)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.text().await.unwrap(), "success");
  let renewed: Value = http
    .get(format!("{base}/v1/pay/orders/{renew_id}"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert!(renewed["paidUntilMs"].as_i64().unwrap() > paid_until + 2 * 365 * 86_400_000);

  // Admin order list + manual mark-paid idempotency.
  let orders: Value = http
    .get(format!("{base}/v1/admin/orders?status=paid"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(orders["total"], json!(2));
  let mark = http
    .post(format!("{base}/v1/admin/orders/{order_id}/mark-paid"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(mark.status().as_u16(), 200);
  assert_eq!(mark.json::<Value>().await.unwrap()["alreadyPaid"], json!(true));

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_auth_required_and_admin_disabled_without_token() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  let page = http.get(format!("{base}/admin")).send().await.unwrap();
  assert_eq!(page.status().as_u16(), 200);
  assert!(page.text().await.unwrap().contains("管理后台"));

  for token in [None, Some("wrong-token")] {
    let mut req = http.get(format!("{base}/v1/admin/users"));
    if let Some(t) = &token {
      req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    assert_eq!(
      resp.json::<Value>().await.unwrap()["error"],
      json!("admin_unauthorized")
    );
  }
  let ok = http
    .get(format!("{base}/v1/admin/users"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  assert_eq!(ok.status().as_u16(), 200);

  // Settings key never echoes: set then read back masked only.
  let (status, _) = admin_put_settings(&http, &base, json!({ "epayKey": "super-secret-key" })).await;
  assert_eq!(status, 200);
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  let text = resp.text().await.unwrap();
  assert!(!text.contains("super-secret-key"), "{text}");
  let settings: Value = serde_json::from_str(&text).unwrap();
  assert_eq!(settings["epayKeySet"], json!(true));

  // Empty key on save keeps the stored key.
  let (status, settings) = admin_put_settings(&http, &base, json!({ "epayKey": "", "trialDays": 3 })).await;
  assert_eq!(status, 200);
  assert_eq!(settings["epayKeySet"], json!(true));
  assert_eq!(settings["trialDays"], json!(3));

  let _ = std::fs::remove_dir_all(&dir);

  // Without ADMIN_TOKEN the panel and API are disabled with a clear error.
  let (base2, dir2) = spawn(RegisterMode::FirstOnly, None).await;
  let page = http.get(format!("{base2}/admin")).send().await.unwrap();
  assert_eq!(page.status().as_u16(), 503);
  assert!(page.text().await.unwrap().contains("ADMIN_TOKEN"));
  let resp = http
    .get(format!("{base2}/v1/admin/users"))
    .bearer_auth("anything")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 503);
  assert_eq!(
    resp.json::<Value>().await.unwrap()["error"],
    json!("admin_disabled")
  );
  let _ = std::fs::remove_dir_all(&dir2);
}

#[tokio::test]
async fn legacy_database_users_are_grandfathered_buyout() {
  // Build a pre-commerce database (old users schema, one existing user),
  // then boot the new server on it in open mode: the legacy user must be
  // migrated to buyout, never locked into an expired trial.
  let dir = temp_data_dir("legacy");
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
         VALUES ('legacy-user-1', 'legacy', 'v1$invalid$invalid', 1700000000000);",
      )
      .unwrap();
  }
  let (base, dir) = spawn_in(dir, RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let users: Value = http
    .get(format!("{base}/v1/admin/users"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(users["total"], json!(1));
  assert_eq!(users["users"][0]["username"], json!("legacy"));
  assert_eq!(users["users"][0]["plan"], json!("buyout"));
  assert_eq!(users["users"][0]["restricted"], json!(false));
  assert_eq!(users["users"][0]["paidAtMs"], json!(1700000000000i64));

  // New registrations on the migrated DB still get a normal trial.
  let (status, reg) = register(&http, &base, "newcomer").await;
  assert_eq!(status, 200);
  assert_eq!(reg["plan"], json!("trial"));

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_hardening_avatar_settings_atomicity_and_duplicate_notify() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let (_, reg) = register(&http, &base, "hardening1").await;
  let tok = reg["accessToken"].as_str().unwrap().to_string();

  // Avatar payloads that are not real images of the declared kind fail.
  for bad in [
    "data:image/png;base64,\"><script>alert(1)</script>",
    "data:image/png;base64,/9j/4AAQSkZJRg==",
    "data:image/webp;base64,iVBORw0KGgo=",
  ] {
    let resp = http
      .put(format!("{base}/v1/auth/avatar"))
      .bearer_auth(&tok)
      .json(&json!({ "avatarUrl": bad }))
      .send()
      .await
      .unwrap();
    assert_eq!(resp.status().as_u16(), 400, "{bad}");
  }

  // Admin settings: a rejected field must not leave earlier fields saved.
  let (status, _) = admin_put_settings(
    &http,
    &base,
    json!({ "trialDays": 9, "priceCents": 0 }),
  )
  .await;
  assert_eq!(status, 400);
  let settings: Value = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(settings["trialDays"], json!(1), "trialDays must be unchanged");

  // LIKE wildcards in the admin user search are literal, not patterns.
  let users: Value = http
    .get(format!("{base}/v1/admin/users"))
    .query(&[("q", "%")])
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(users["total"], json!(0));

  // Duplicate callback keys are rejected even with an otherwise valid
  // signature over the duplicated parameter set.
  let (status, _) = admin_put_settings(
    &http,
    &base,
    json!({
      "epayApiUrl": "https://pay.example.test",
      "epayPid": "1001",
      "epayKey": "testkey123"
    }),
  )
  .await;
  assert_eq!(status, 200);
  let order: Value = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "wxpay" }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let out_trade_no = order["outTradeNo"].as_str().unwrap().to_string();
  let mut params: Vec<(String, String)> = [
    ("pid", "1001"),
    ("trade_no", "EPAYDUP001"),
    ("out_trade_no", out_trade_no.as_str()),
    ("type", "wxpay"),
    ("money", "99.00"),
    ("money", ""),
    ("trade_status", "TRADE_SUCCESS"),
  ]
  .iter()
  .map(|(k, v)| (k.to_string(), v.to_string()))
  .collect();
  let sign = epay_sign(&params, "testkey123");
  params.push(("sign".to_string(), sign));
  params.push(("sign_type".to_string(), "MD5".to_string()));
  let resp = http
    .post(format!("{base}/v1/pay/notify"))
    .form(&params)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.text().await.unwrap(), "fail");
  let profile: Value = http
    .get(format!("{base}/v1/auth/profile"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(profile["plan"], json!("trial"));

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_password_change_replaces_env_token() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let change = |token: Option<String>, body: Value| {
    let http = http.clone();
    let url = format!("{base}/v1/admin/password");
    async move {
      let mut req = http.post(url).json(&body);
      if let Some(t) = &token {
        req = req.bearer_auth(t);
      }
      let resp = req.send().await.unwrap();
      (resp.status().as_u16(), resp.json::<Value>().await.unwrap())
    }
  };

  // Unauthenticated change is rejected; env token works initially.
  let (status, _) = change(
    None::<String>,
    json!({ "newPassword": "new-admin-pass", "confirmPassword": "new-admin-pass" }),
  )
  .await;
  assert_eq!(status, 401);
  let (status, _) = change(
    Some(ADMIN_TOKEN.to_string()),
    json!({ "newPassword": "short", "confirmPassword": "short" }),
  )
  .await;
  assert_eq!(status, 400);
  let (status, body) = change(
    Some(ADMIN_TOKEN.to_string()),
    json!({ "newPassword": "new-admin-pass", "confirmPassword": "different-pass" }),
  )
  .await;
  assert_eq!(status, 400);
  assert_eq!(body["error"], json!("password_mismatch"));

  let (status, body) = change(
    Some(ADMIN_TOKEN.to_string()),
    json!({ "newPassword": "new-admin-pass", "confirmPassword": "new-admin-pass" }),
  )
  .await;
  assert_eq!(status, 200);
  assert_eq!(body["adminPasswordSet"], json!(true));

  // Old env token is dead; new password authenticates and reports set.
  let old = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  assert_eq!(old.status().as_u16(), 401);
  let resp = http
    .get(format!("{base}/v1/admin/settings"))
    .bearer_auth("new-admin-pass")
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  assert_eq!(
    resp.json::<Value>().await.unwrap()["adminPasswordSet"],
    json!(true)
  );

  // Restart on the same data dir without ADMIN_TOKEN: DB password rules.
  let (base2, dir) = spawn_in(dir, RegisterMode::True, None).await;
  let page = http.get(format!("{base2}/admin")).send().await.unwrap();
  assert_eq!(page.status().as_u16(), 200);
  let ok = http
    .get(format!("{base2}/v1/admin/users"))
    .bearer_auth("new-admin-pass")
    .send()
    .await
    .unwrap();
  assert_eq!(ok.status().as_u16(), 200);
  let old = http
    .get(format!("{base2}/v1/admin/users"))
    .bearer_auth(ADMIN_TOKEN)
    .send()
    .await
    .unwrap();
  assert_eq!(old.status().as_u16(), 401);

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn app_version_defaults_and_admin_update() {
  let (base, _dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();

  // Defaults: nothing published, no force update.
  let v: Value = http
    .get(format!("{base}/v1/app/version"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(v["latestVersion"], json!(""));
  assert_eq!(v["downloadUrl"], json!(""));
  assert_eq!(v["downloadUrlAndroid"], json!(""));
  assert_eq!(v["downloadUrlWindows"], json!(""));
  assert_eq!(v["changelog"], json!(""));
  assert_eq!(v["forceUpdate"], json!(false));

  // Invalid version rejected, settings untouched.
  let (status, _) = admin_put_settings(&http, &base, json!({ "latestVersion": "abc" })).await;
  assert_eq!(status, 400);

  // Publish an update (leading v is normalized away).
  let (status, saved) = admin_put_settings(
    &http,
    &base,
    json!({
      "latestVersion": "v0.9.15",
      "changelog": "修复若干问题",
      "forceUpdate": true,
      "downloadUrlAndroid": "https://example.com/app.apk",
      "downloadUrlWindows": "https://example.com/app.exe"
    }),
  )
  .await;
  assert_eq!(status, 200);
  assert_eq!(saved["latestVersion"], json!("0.9.15"));
  assert_eq!(saved["changelog"], json!("修复若干问题"));
  assert_eq!(saved["forceUpdate"], json!(true));

  let v2: Value = http
    .get(format!("{base}/v1/app/version"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(v2["latestVersion"], json!("0.9.15"));
  assert_eq!(v2["downloadUrlAndroid"], json!("https://example.com/app.apk"));
  assert_eq!(v2["downloadUrlWindows"], json!("https://example.com/app.exe"));
  // No snake_case twins: duplicate names break client serde alias parsing.
  assert!(v2.get("latest_version").is_none());
  assert!(v2.get("download_url").is_none());
  assert_eq!(v2["changelog"], json!("修复若干问题"));
  assert_eq!(v2["forceUpdate"], json!(true));

  // Old clients read only downloadUrl: platform picked by User-Agent.
  let va: Value = http
    .get(format!("{base}/v1/app/version"))
    .header("user-agent", "Mozilla/5.0 (Linux; Android 14)")
    .send().await.unwrap().json().await.unwrap();
  assert_eq!(va["downloadUrl"], json!("https://example.com/app.apk"));
  let vw: Value = http
    .get(format!("{base}/v1/app/version"))
    .header("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
    .send().await.unwrap().json().await.unwrap();
  assert_eq!(vw["downloadUrl"], json!("https://example.com/app.exe"));

  // Clearing the version stops the update push.
  let (status, _) = admin_put_settings(
    &http,
    &base,
    json!({ "latestVersion": "", "forceUpdate": false }),
  )
  .await;
  assert_eq!(status, 200);
  let v3: Value = http
    .get(format!("{base}/v1/app/version"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(v3["latestVersion"], json!(""));
  assert_eq!(v3["forceUpdate"], json!(false));
}


#[tokio::test]
async fn expired_service_data_deleted_after_grace() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let (_, reg) = register(&http, &base, "grace1").await;
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  let user_id = reg["userId"].as_str().unwrap().to_string();
  let snap = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&tok)
    .json(&json!({ "payload": "ciphertext", "expectedRevision": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(snap.status().as_u16(), 200);
  let grant = http
    .post(format!("{base}/v1/admin/users/{user_id}/grant-buyout"))
    .bearer_auth(ADMIN_TOKEN)
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(grant.status().as_u16(), 200);

  // Simulate service expiry 31 days ago (past the 30-day grace),
  // with a linked order and a blob row + file.
  let blob_dir = dir.join("blobs").join(&user_id);
  std::fs::create_dir_all(&blob_dir).unwrap();
  std::fs::write(blob_dir.join("abc123"), b"cipher").unwrap();
  {
    let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
    let now = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_millis() as i64;
    conn
      .execute(
        "UPDATE users SET paid_until_ms = ?1, trial_expires_at_ms = ?1 WHERE id = ?2",
        rusqlite::params![now - 31 * 86_400_000, user_id],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO orders (id, out_trade_no, user_id, amount_cents, method, epay_type, status, notify_raw, created_at_ms, paid_at_ms) VALUES ('o1','SO1',?1,9900,'wxpay','wxpay','paid','raw',?2,?2)",
        rusqlite::params![user_id, now - 40 * 86_400_000],
      )
      .unwrap();
    conn
      .execute(
        "INSERT INTO blobs (user_id, sha256, size_bytes, created_at_ms) VALUES (?1,'abc123',6,?2)",
        rusqlite::params![user_id, now],
      )
      .unwrap();
  }

  // Restarting (new router) runs the retention sweep immediately.
  let (_base2, _dir2) = spawn_in(dir.clone(), RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let mut cleaned = false;
  for _ in 0..50 {
    let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
    let snapshots: i64 = conn
      .query_row("SELECT COUNT(*) FROM snapshots WHERE user_id = ?1", [&user_id], |r| r.get(0))
      .unwrap();
    if snapshots == 0 {
      cleaned = true;
      let blobs: i64 = conn
        .query_row("SELECT COUNT(*) FROM blobs WHERE user_id = ?1", [&user_id], |r| r.get(0))
        .unwrap();
      assert_eq!(blobs, 0);
      let (order_user, notify_raw): (Option<String>, Option<String>) = conn
        .query_row("SELECT user_id, notify_raw FROM orders WHERE id = 'o1'", [], |r| {
          Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
      assert_eq!(order_user, None);
      assert_eq!(notify_raw, None);
      let users: i64 = conn
        .query_row("SELECT COUNT(*) FROM users WHERE id = ?1", [&user_id], |r| r.get(0))
        .unwrap();
      assert_eq!(users, 1, "account remains for renewal");
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
  }
  assert!(cleaned, "sync ciphertext deleted after grace period");
  assert!(!blob_dir.exists(), "blob files removed");
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn list_my_orders_for_web_user_center() {
  let (base, dir) = spawn(RegisterMode::True, Some(ADMIN_TOKEN)).await;
  let http = reqwest::Client::new();
  let (_, reg) = register(&http, &base, "orderlister").await;
  let tok = reg["accessToken"].as_str().unwrap().to_string();
  let (_, reg2) = register(&http, &base, "orderother").await;
  let tok2 = reg2["accessToken"].as_str().unwrap().to_string();

  // Unauthenticated list is rejected.
  let anon = http
    .get(format!("{base}/v1/pay/orders"))
    .send()
    .await
    .unwrap();
  assert_eq!(anon.status().as_u16(), 401);

  // Empty before any order.
  let empty: Value = http
    .get(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(empty["orders"], json!([]));

  let (status, _) = admin_put_settings(
    &http,
    &base,
    json!({
      "epayApiUrl": "https://pay.example.test/",
      "epayPid": "1001",
      "epayKey": "testkey123",
      "payMethods": {
        "wxpay": { "enabled": true, "type": "wxpay" },
        "alipay": { "enabled": true, "type": "alipay" },
        "ecny": { "enabled": false, "type": "" },
        "usdt": { "enabled": false, "type": "" }
      }
    }),
  )
  .await;
  assert_eq!(status, 200);

  let order: Value = http
    .post(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .json(&json!({ "method": "alipay" }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let order_id = order["orderId"].as_str().unwrap().to_string();

  // Owner sees the pending order with display fields.
  let mine: Value = http
    .get(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let orders = mine["orders"].as_array().unwrap();
  assert_eq!(orders.len(), 1);
  assert_eq!(orders[0]["orderId"], json!(order_id));
  assert_eq!(orders[0]["status"], json!("pending"));
  assert_eq!(orders[0]["method"], json!("alipay"));
  assert_eq!(orders[0]["methodLabel"], json!("支付宝"));
  assert_eq!(orders[0]["amountCents"], json!(9900));
  assert_eq!(orders[0]["money"], json!("99.00"));
  assert!(orders[0]["createdAtMs"].as_i64().unwrap() > 0);
  assert_eq!(orders[0]["paidAtMs"], Value::Null);

  // Another user sees none of it.
  let theirs: Value = http
    .get(format!("{base}/v1/pay/orders"))
    .bearer_auth(&tok2)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(theirs["orders"], json!([]));

  // Official pay icons are served; unknown names 404.
  let icon = http
    .get(format!("{base}/logos/pay-alipay.png"))
    .send()
    .await
    .unwrap();
  assert_eq!(icon.status().as_u16(), 200);
  assert_eq!(
    icon.headers()[reqwest::header::CONTENT_TYPE],
    "image/png"
  );
  let missing = http
    .get(format!("{base}/logos/pay-nope.png"))
    .send()
    .await
    .unwrap();
  assert_eq!(missing.status().as_u16(), 404);

  let _ = std::fs::remove_dir_all(dir);
}
