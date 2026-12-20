//! OAuth2 authorization-code login (GitHub / Google / Microsoft) plus
//! admin "授权登录" settings (per-provider credentials + SMTP reserve).
//!
//! Flow for the desktop/mobile client (no deep link needed):
//!   1. POST /v1/auth/oauth/start  -> { authorizeUrl, pollToken }
//!   2. Client opens authorizeUrl in the system browser.
//!   3. Provider redirects to GET /v1/auth/oauth/<provider>/callback,
//!      the server exchanges the code, finds/creates the account and
//!      stores the resulting session in the oauth_sessions row.
//!   4. Client polls POST /v1/auth/oauth/poll { pollToken } until the
//!      auth result is delivered exactly once.
//!
//! Client secrets are stored AES-256-GCM encrypted in settings (same
//! mechanism as epay_key; SETTINGS_ENCRYPTION_KEY lives outside the DB).
//! A provider whose credentials are missing or disabled is invisible to
//! clients (not listed by /providers, start rejected).

use super::*;

pub const OAUTH_PROVIDERS: [(&str, &str); 3] = [
  ("github", "GitHub"),
  ("google", "谷歌"),
  ("microsoft", "微软"),
];

const OAUTH_SESSION_TTL_MS: i64 = 10 * 60 * 1000;

fn provider_label(provider: &str) -> Option<&'static str> {
  OAUTH_PROVIDERS
    .iter()
    .find(|(id, _)| *id == provider)
    .map(|(_, label)| *label)
}

pub fn init_schema(conn: &Connection) -> Result<(), String> {
  // users.email / nickname / email_verified: shared with the email-code
  // registration flow; column-existence checked so either lane can land
  // first without breaking the other.
  let existing_cols: HashSet<String> = conn
    .prepare("PRAGMA table_info(users)")
    .and_then(|mut stmt| {
      let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
      Ok(cols.flatten().collect::<HashSet<String>>())
    })
    .unwrap_or_default();
  for (col, ddl) in [
    ("email", "ALTER TABLE users ADD COLUMN email TEXT"),
    ("nickname", "ALTER TABLE users ADD COLUMN nickname TEXT"),
    (
      "email_verified",
      "ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0",
    ),
  ] {
    if !existing_cols.contains(col) {
      conn
        .execute(ddl, [])
        .map_err(|e| format!("failed to migrate users.{col}: {e}"))?;
    }
  }
  conn
    .execute_batch(
      r#"
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email
        ON users(email) WHERE email IS NOT NULL AND email <> '';

      CREATE TABLE IF NOT EXISTS oauth_identities (
        provider TEXT NOT NULL,
        provider_user_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        email TEXT,
        nickname TEXT,
        avatar_url TEXT,
        created_at_ms INTEGER NOT NULL,
        last_login_at_ms INTEGER,
        PRIMARY KEY(provider, provider_user_id),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_oauth_identities_user
        ON oauth_identities(user_id);

      CREATE TABLE IF NOT EXISTS oauth_sessions (
        id TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        state_hash TEXT UNIQUE NOT NULL,
        poll_token_hash TEXT UNIQUE NOT NULL,
        code_verifier TEXT NOT NULL,
        device_id TEXT,
        device_name TEXT,
        platform TEXT,
        privacy_consent_version TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        result_json TEXT,
        error_message TEXT,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      "#,
    )
    .map_err(|e| format!("failed to initialize oauth schema: {e}"))?;
  // Bind-mode sessions (user center): bind_user_id NULL = login flow,
  // non-NULL = attach the authorized identity to that existing account
  // instead of finding/creating one.
  let session_cols: HashSet<String> = conn
    .prepare("PRAGMA table_info(oauth_sessions)")
    .and_then(|mut stmt| {
      let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
      Ok(cols.flatten().collect::<HashSet<String>>())
    })
    .unwrap_or_default();
  if !session_cols.contains("bind_user_id") {
    conn
      .execute("ALTER TABLE oauth_sessions ADD COLUMN bind_user_id TEXT", [])
      .map_err(|e| format!("failed to migrate oauth_sessions.bind_user_id: {e}"))?;
  }
  // users.password_set: 0 for OAuth-created accounts (their password_hash
  // is a random unusable value), so profile, the unbind guard and
  // change-password can tell whether password login actually exists.
  // Backfill when the column is first added: accounts holding an OAuth
  // identity are conservatively marked unset. A password-registered
  // account that later linked OAuth therefore shows unset until its next
  // password change; old-password verification still checks the hash
  // regardless of this flag, so nobody is locked out by the backfill.
  if !existing_cols.contains("password_set") {
    conn
      .execute(
        "ALTER TABLE users ADD COLUMN password_set INTEGER NOT NULL DEFAULT 1",
        [],
      )
      .map_err(|e| format!("failed to migrate users.password_set: {e}"))?;
    conn
      .execute(
        "UPDATE users SET password_set = 0 WHERE EXISTS \
         (SELECT 1 FROM oauth_identities WHERE oauth_identities.user_id = users.id)",
        [],
      )
      .map_err(|e| format!("failed to backfill users.password_set: {e}"))?;
  }
  Ok(())
}

// ----- provider configuration (settings key-value) -----

struct ProviderConfig {
  enabled: bool,
  client_id: String,
  client_secret: String,
}

impl ProviderConfig {
  fn configured(&self) -> bool {
    self.enabled && !self.client_id.trim().is_empty() && !self.client_secret.trim().is_empty()
  }
}

fn load_provider_config(conn: &Connection, provider: &str) -> ProviderConfig {
  let secret_stored =
    get_setting(conn, &format!("oauth_{provider}_client_secret")).unwrap_or_default();
  let secret = decrypt_setting_value(&secret_stored);
  if !secret_stored.is_empty() && !secret_stored.starts_with(ENC_PREFIX) {
    let enc = encrypt_setting_value(&secret_stored);
    if enc != secret_stored {
      let _ = set_setting(conn, &format!("oauth_{provider}_client_secret"), &enc);
    }
  }
  ProviderConfig {
    enabled: matches!(
      get_setting(conn, &format!("oauth_{provider}_enabled"))
        .as_deref()
        .map(str::trim),
      Some("1") | Some("true")
    ),
    client_id: get_setting(conn, &format!("oauth_{provider}_client_id")).unwrap_or_default(),
    client_secret: secret,
  }
}

fn public_base_url(state: &AppState, headers: &HeaderMap) -> Option<String> {
  if let Some(base) = &state.config.public_base_url {
    let clean = base.trim().trim_end_matches('/').to_string();
    if !clean.is_empty() {
      return Some(clean);
    }
  }
  let host = headers
    .get(header::HOST)
    .and_then(|v| v.to_str().ok())
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
  let proto = headers
    .get("x-forwarded-proto")
    .and_then(|v| v.to_str().ok())
    .map(str::trim)
    .filter(|s| *s == "https" || *s == "http")
    .unwrap_or(if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
      "http"
    } else {
      "https"
    });
  Some(format!("{proto}://{host}"))
}

fn redirect_uri(state: &AppState, headers: &HeaderMap, provider: &str) -> Option<String> {
  public_base_url(state, headers)
    .map(|base| format!("{base}/v1/auth/oauth/{provider}/callback"))
}

fn authorize_endpoint(provider: &str) -> (&'static str, &'static str) {
  match provider {
    "github" => (
      "https://github.com/login/oauth/authorize",
      "read:user user:email",
    ),
    "google" => (
      "https://accounts.google.com/o/oauth2/v2/auth",
      "openid email profile",
    ),
    _ => (
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
      "openid email profile User.Read",
    ),
  }
}

fn token_endpoint(provider: &str) -> &'static str {
  match provider {
    "github" => "https://github.com/login/oauth/access_token",
    "google" => "https://oauth2.googleapis.com/token",
    _ => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
  }
}

// ----- public endpoints -----

pub async fn providers_handler(State(state): State<Arc<AppState>>) -> Response {
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let providers: Vec<Value> = OAUTH_PROVIDERS
    .iter()
    .filter(|(id, _)| load_provider_config(&conn, id).configured())
    .map(|(id, label)| json!({ "id": id, "label": label }))
    .collect();
  Json(json!({ "providers": providers })).into_response()
}

/// Per-provider binding state for the user center: always one entry per
/// known provider (github/google/microsoft), bound or not, so the client
/// can render the full list without merging /providers itself.
pub fn identities_json(conn: &Connection, user_id: &str) -> Value {
  let mut bound: HashMap<String, (Option<String>, Option<String>, Option<String>, i64, Option<i64>)> =
    HashMap::new();
  if let Ok(mut stmt) = conn.prepare(
    "SELECT provider, email, nickname, avatar_url, created_at_ms, last_login_at_ms \
     FROM oauth_identities WHERE user_id = ?1",
  ) {
    if let Ok(rows) = stmt.query_map(params![user_id], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, Option<String>>(1)?,
        r.get::<_, Option<String>>(2)?,
        r.get::<_, Option<String>>(3)?,
        r.get::<_, i64>(4)?,
        r.get::<_, Option<i64>>(5)?,
      ))
    }) {
      for row in rows.flatten() {
        bound.insert(row.0, (row.1, row.2, row.3, row.4, row.5));
      }
    }
  }
  Value::Array(
    OAUTH_PROVIDERS
      .iter()
      .map(|(id, label)| {
        let entry = bound.get(*id);
        json!({
          "provider": id,
          "label": label,
          "bound": entry.is_some(),
          "configured": load_provider_config(conn, id).configured(),
          "email": entry.and_then(|e| e.0.clone()),
          "nickname": entry.and_then(|e| e.1.clone()),
          "avatarUrl": entry.and_then(|e| e.2.clone()),
          "boundAtMs": entry.map(|e| e.3),
          "lastLoginAtMs": entry.and_then(|e| e.4),
        })
      })
      .collect(),
  )
}

pub fn password_set(conn: &Connection, user_id: &str) -> bool {
  conn
    .query_row(
      "SELECT password_set FROM users WHERE id = ?1",
      params![user_id],
      |r| r.get::<_, i64>(0),
    )
    .map(|v| v != 0)
    .unwrap_or(true)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartReq {
  provider: String,
  device_id: Option<String>,
  device_name: Option<String>,
  platform: Option<String>,
  privacy_consent_version: Option<String>,
}

pub async fn start_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<StartReq>,
) -> Response {
  start_oauth(state, headers, req, None).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindStartReq {
  provider: String,
}

/// User center: start an OAuth flow that binds the authorized identity
/// to the currently logged-in account (no new account, no new session).
/// The client opens authorizeUrl and polls /v1/auth/oauth/poll exactly
/// like login; a finished bind poll returns
/// { status: "done", auth: { ok: true, mode: "bind", provider, ... } }.
pub async fn bind_start_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<BindStartReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let provider = req.provider.trim().to_ascii_lowercase();
  let Some(label) = provider_label(&provider) else {
    return json_error(StatusCode::BAD_REQUEST, "invalid_provider", "不支持的授权登录方式");
  };
  {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let already: i64 = conn
      .query_row(
        "SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?1 AND provider = ?2",
        params![authed.user_id, provider],
        |r| r.get(0),
      )
      .unwrap_or(0);
    if already > 0 {
      return json_error(
        StatusCode::CONFLICT,
        "oauth_already_bound",
        format!("当前账号已绑定{label}，如需更换请先解绑"),
      );
    }
  }
  start_oauth(
    state,
    headers,
    StartReq {
      provider,
      device_id: None,
      device_name: None,
      platform: None,
      privacy_consent_version: None,
    },
    Some(authed.user_id),
  )
  .await
}

async fn start_oauth(
  state: Arc<AppState>,
  headers: HeaderMap,
  req: StartReq,
  bind_user_id: Option<String>,
) -> Response {
  let provider = req.provider.trim().to_ascii_lowercase();
  if provider_label(&provider).is_none() {
    return json_error(StatusCode::BAD_REQUEST, "invalid_provider", "不支持的授权登录方式");
  }
  let Some(redirect) = redirect_uri(&state, &headers, &provider) else {
    return json_error(
      StatusCode::INTERNAL_SERVER_ERROR,
      "oauth_no_base_url",
      "服务端未配置公开地址，无法发起授权登录",
    );
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let cfg = load_provider_config(&conn, &provider);
  if !cfg.configured() {
    return json_error(
      StatusCode::FORBIDDEN,
      "oauth_not_configured",
      "该授权登录方式尚未开通",
    );
  }
  let now = now_ms() as i64;
  // Opportunistic cleanup of expired sessions.
  let _ = conn.execute(
    "DELETE FROM oauth_sessions WHERE expires_at_ms < ?1",
    params![now],
  );
  let state_token = generate_access_token();
  let poll_token = generate_access_token();
  let code_verifier = generate_access_token();
  let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
  let session_id = Uuid::new_v4().to_string();
  let consent = req
    .privacy_consent_version
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(|v| v.chars().take(64).collect::<String>());
  if conn
    .execute(
      "INSERT INTO oauth_sessions (id, provider, state_hash, poll_token_hash, code_verifier, device_id, device_name, platform, privacy_consent_version, status, created_at_ms, expires_at_ms, bind_user_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'pending', ?10, ?11, ?12)",
      params![
        session_id,
        provider,
        sha256_hex(state_token.as_bytes()),
        sha256_hex(poll_token.as_bytes()),
        code_verifier,
        req.device_id,
        req.device_name,
        req.platform,
        consent,
        now,
        now + OAUTH_SESSION_TTL_MS,
        bind_user_id
      ],
    )
    .is_err()
  {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_insert", "发起授权登录失败");
  }
  let (endpoint, scope) = authorize_endpoint(&provider);
  let mut url = format!(
    "{endpoint}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
    url_encode(cfg.client_id.trim()),
    url_encode(&redirect),
    url_encode(scope),
    url_encode(&state_token),
    url_encode(&challenge),
  );
  if provider == "google" {
    url.push_str("&access_type=online&prompt=select_account");
  }
  if provider == "microsoft" {
    url.push_str("&response_mode=query&prompt=select_account");
  }
  Json(json!({
    "authorizeUrl": url,
    "pollToken": poll_token,
    "expiresInSeconds": OAUTH_SESSION_TTL_MS / 1000,
    "mode": if bind_user_id.is_some() { "bind" } else { "login" },
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollReq {
  poll_token: String,
}

pub async fn poll_handler(State(state): State<Arc<AppState>>, Json(req): Json<PollReq>) -> Response {
  let poll_hash = sha256_hex(req.poll_token.trim().as_bytes());
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(String, String, Option<String>, Option<String>, i64)> = conn
    .query_row(
      "SELECT id, status, result_json, error_message, expires_at_ms FROM oauth_sessions WHERE poll_token_hash = ?1",
      params![poll_hash],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )
    .optional()
    .ok()
    .flatten();
  let Some((id, status, result_json, error_message, expires_at_ms)) = row else {
    return json_error(StatusCode::NOT_FOUND, "oauth_session_not_found", "授权会话不存在或已过期");
  };
  if expires_at_ms <= now_ms() as i64 && status == "pending" {
    let _ = conn.execute("DELETE FROM oauth_sessions WHERE id = ?1", params![id]);
    return Json(json!({ "status": "expired" })).into_response();
  }
  match status.as_str() {
    "done" => {
      // Deliver exactly once: wipe the stored session token afterwards.
      let _ = conn.execute("DELETE FROM oauth_sessions WHERE id = ?1", params![id]);
      let auth: Value = result_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_else(|| json!({}));
      Json(json!({ "status": "done", "auth": auth })).into_response()
    }
    "error" => {
      let _ = conn.execute("DELETE FROM oauth_sessions WHERE id = ?1", params![id]);
      Json(json!({
        "status": "error",
        "message": error_message.unwrap_or_else(|| "授权登录失败".to_string()),
      }))
      .into_response()
    }
    _ => Json(json!({ "status": "pending" })).into_response(),
  }
}

// ----- callback -----

#[derive(Deserialize)]
pub struct CallbackQuery {
  code: Option<String>,
  state: Option<String>,
  error: Option<String>,
  error_description: Option<String>,
}

fn callback_page(ok: bool, title: &str, detail: &str) -> Response {
  let esc = |s: &str| {
    s.replace('&', "&amp;")
      .replace('<', "&lt;")
      .replace('>', "&gt;")
      .replace('"', "&quot;")
  };
  let color = if ok { "#2fbf71" } else { "#e5484d" };
  let html = format!(
    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
     <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
     <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\
     <title>{} · 智能组织引擎</title></head>\
     <body style=\"margin:0;font-family:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;background:#0b0e14;color:#e6e9f0;display:flex;min-height:100vh;align-items:center;justify-content:center\">\
     <div style=\"text-align:center;padding:32px 24px;max-width:420px\">\
     <div style=\"font-size:44px;color:{color}\">{}</div>\
     <h1 style=\"font-size:20px;margin:14px 0 8px\">{}</h1>\
     <p style=\"color:#9aa3b2;font-size:14px;line-height:1.7;margin:0\">{}</p>\
     </div></body></html>",
    esc(title),
    if ok { "✓" } else { "✕" },
    esc(title),
    esc(detail),
  );
  (
    [
      (header::CONTENT_TYPE, "text/html; charset=utf-8"),
      (header::CACHE_CONTROL, "no-store"),
    ],
    html,
  )
    .into_response()
}

struct OAuthProfile {
  provider_user_id: String,
  email: Option<String>,
  email_verified: bool,
  nickname: Option<String>,
  avatar_url: Option<String>,
  login_hint: Option<String>,
}

async fn exchange_and_fetch_profile(
  provider: &str,
  cfg: &ProviderConfig,
  code: &str,
  redirect: &str,
  code_verifier: &str,
) -> Result<OAuthProfile, String> {
  let client = reqwest::Client::builder()
    .timeout(Duration::from_secs(20))
    .user_agent("smart-organization-engine-sync-server")
    .build()
    .map_err(|_| "授权服务连接失败".to_string())?;
  let form_body = [
    ("grant_type", "authorization_code"),
    ("code", code),
    ("redirect_uri", redirect),
    ("client_id", cfg.client_id.trim()),
    ("client_secret", cfg.client_secret.trim()),
    ("code_verifier", code_verifier),
  ]
  .iter()
  .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
  .collect::<Vec<_>>()
  .join("&");
  let token_resp = client
    .post(token_endpoint(provider))
    .header(header::ACCEPT, "application/json")
    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
    .body(form_body)
    .send()
    .await
    .map_err(|_| "与授权服务通信失败，请稍后重试".to_string())?;
  let token_body: Value = token_resp
    .json()
    .await
    .map_err(|_| "授权服务返回异常".to_string())?;
  let access_token = token_body
    .get("access_token")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      token_body
        .get("error_description")
        .and_then(|v| v.as_str())
        .map(|s| format!("授权失败：{s}"))
        .unwrap_or_else(|| "授权失败，未取得访问令牌".to_string())
    })?
    .to_string();

  let get_json = |url: &'static str| {
    let client = client.clone();
    let access_token = access_token.clone();
    async move {
      client
        .get(url)
        .bearer_auth(&access_token)
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| "获取授权账号信息失败".to_string())?
        .json::<Value>()
        .await
        .map_err(|_| "授权账号信息解析失败".to_string())
    }
  };

  let clean_email = |raw: Option<&str>| {
    raw.map(str::trim)
      .map(|s| s.to_ascii_lowercase())
      .filter(|s| s.contains('@') && s.len() <= 254)
  };
  let clean_text = |raw: Option<&str>, max: usize| {
    raw.map(str::trim)
      .filter(|s| !s.is_empty())
      .map(|s| s.chars().take(max).collect::<String>())
  };
  let clean_avatar = |raw: Option<&str>| {
    raw.map(str::trim)
      .filter(|s| s.starts_with("https://") && s.len() <= 1024)
      .map(ToString::to_string)
  };

  match provider {
    "github" => {
      let user = get_json("https://api.github.com/user").await?;
      let id = user
        .get("id")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "未取得 GitHub 账号标识".to_string())?
        .to_string();
      let mut email = clean_email(user.get("email").and_then(|v| v.as_str()));
      let mut email_verified = false;
      if let Ok(emails) = get_json("https://api.github.com/user/emails").await {
        if let Some(list) = emails.as_array() {
          let pick = list
            .iter()
            .find(|e| {
              e.get("primary").and_then(|v| v.as_bool()) == Some(true)
                && e.get("verified").and_then(|v| v.as_bool()) == Some(true)
            })
            .or_else(|| {
              list.iter()
                .find(|e| e.get("verified").and_then(|v| v.as_bool()) == Some(true))
            });
          if let Some(entry) = pick {
            // Verified only if the verified entry itself carries the
            // address; never bless the public profile email by fallback.
            if let Some(verified_email) =
              clean_email(entry.get("email").and_then(|v| v.as_str()))
            {
              email = Some(verified_email);
              email_verified = true;
            }
          }
        }
      }
      Ok(OAuthProfile {
        provider_user_id: id,
        email,
        email_verified,
        nickname: clean_text(user.get("name").and_then(|v| v.as_str()), 64)
          .or_else(|| clean_text(user.get("login").and_then(|v| v.as_str()), 64)),
        avatar_url: clean_avatar(user.get("avatar_url").and_then(|v| v.as_str())),
        login_hint: clean_text(user.get("login").and_then(|v| v.as_str()), 64),
      })
    }
    "google" => {
      let user = get_json("https://openidconnect.googleapis.com/v1/userinfo").await?;
      let id = user
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "未取得谷歌账号标识".to_string())?
        .to_string();
      let verified = match user.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
      };
      let email = clean_email(user.get("email").and_then(|v| v.as_str()));
      Ok(OAuthProfile {
        provider_user_id: id,
        email_verified: verified && email.is_some(),
        login_hint: email
          .as_deref()
          .and_then(|e| e.split('@').next())
          .map(ToString::to_string),
        email,
        nickname: clean_text(user.get("name").and_then(|v| v.as_str()), 64),
        avatar_url: clean_avatar(user.get("picture").and_then(|v| v.as_str())),
      })
    }
    _ => {
      let user = get_json("https://graph.microsoft.com/v1.0/me").await?;
      let id = user
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "未取得微软账号标识".to_string())?
        .to_string();
      let email = clean_email(user.get("mail").and_then(|v| v.as_str()))
        .or_else(|| clean_email(user.get("userPrincipalName").and_then(|v| v.as_str())));
      Ok(OAuthProfile {
        provider_user_id: id,
        // Graph mail is tenant-asserted, not mailbox-verified: store it
        // for display but never auto-link an existing account by it.
        email_verified: false,
        login_hint: email
          .as_deref()
          .and_then(|e| e.split('@').next())
          .map(ToString::to_string),
        email,
        nickname: clean_text(user.get("displayName").and_then(|v| v.as_str()), 64),
        avatar_url: None,
      })
    }
  }
}

fn derive_username(conn: &Connection, provider: &str, profile: &OAuthProfile) -> String {
  let base_raw = profile
    .login_hint
    .clone()
    .or_else(|| {
      profile
        .email
        .as_deref()
        .and_then(|e| e.split('@').next())
        .map(ToString::to_string)
    })
    .unwrap_or_else(|| provider.to_string());
  let mut base: String = base_raw
    .trim()
    .to_ascii_lowercase()
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    .take(40)
    .collect();
  if base.len() < 3 {
    base = format!("{provider}user");
  }
  let taken = |conn: &Connection, name: &str| {
    conn
      .query_row(
        "SELECT COUNT(*) FROM users WHERE username = ?1",
        params![name],
        |r| r.get::<_, i64>(0),
      )
      .unwrap_or(1)
      > 0
  };
  if !taken(conn, &base) {
    return base;
  }
  for _ in 0..20 {
    let suffix: String = generate_access_token()
      .chars()
      .filter(|c| c.is_ascii_alphanumeric())
      .take(6)
      .collect::<String>()
      .to_ascii_lowercase();
    let candidate = format!("{base}-{suffix}");
    if !taken(conn, &candidate) {
      return candidate;
    }
  }
  format!("{provider}-{}", Uuid::new_v4().simple())
}

pub async fn callback_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(provider): Path<String>,
  Query(query): Query<CallbackQuery>,
) -> Response {
  let provider = provider.trim().to_ascii_lowercase();
  if provider_label(&provider).is_none() {
    return callback_page(false, "授权登录失败", "不支持的授权登录方式。");
  }
  let Some(state_token) = query.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
    return callback_page(false, "授权登录失败", "缺少授权状态参数，请返回客户端重试。");
  };
  // Claim the session row first so a replayed callback cannot reuse it.
  struct SessionRow {
    id: String,
    code_verifier: String,
    device_id: Option<String>,
    device_name: Option<String>,
    platform: Option<String>,
    consent: Option<String>,
    bind_user_id: Option<String>,
  }
  let session: Option<SessionRow> = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return callback_page(false, "授权登录失败", "服务繁忙，请稍后重试。"),
    };
    let row = conn
      .query_row(
        "SELECT id, code_verifier, device_id, device_name, platform, privacy_consent_version, status, expires_at_ms, bind_user_id FROM oauth_sessions WHERE state_hash = ?1 AND provider = ?2",
        params![sha256_hex(state_token.as_bytes()), provider],
        |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, Option<String>>(8)?,
          ))
        },
      )
      .optional()
      .ok()
      .flatten();
    match row {
      Some((id, verifier, device_id, device_name, platform, consent, status, expires, bind_user_id))
        if status == "pending" && expires > now_ms() as i64 =>
      {
        let _ = conn.execute(
          "UPDATE oauth_sessions SET status = 'processing' WHERE id = ?1",
          params![id],
        );
        Some(SessionRow {
          id,
          code_verifier: verifier,
          device_id,
          device_name,
          platform,
          consent,
          bind_user_id,
        })
      }
      _ => None,
    }
  };
  let Some(session) = session else {
    return callback_page(
      false,
      "授权登录失败",
      "授权会话不存在或已过期，请返回客户端重新发起。",
    );
  };
  let fail = |state: &AppState, session_id: &str, message: String| -> Response {
    if let Ok(conn) = state.db.lock() {
      let _ = conn.execute(
        "UPDATE oauth_sessions SET status = 'error', error_message = ?1 WHERE id = ?2",
        params![message, session_id],
      );
    }
    callback_page(false, "授权登录失败", &format!("{message} 请返回客户端重试。"))
  };
  if let Some(err) = query.error.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    let detail = query
      .error_description
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or(err)
      .to_string();
    return fail(&state, &session.id, format!("授权未完成：{detail}"));
  }
  let Some(code) = query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
    return fail(&state, &session.id, "未取得授权码".to_string());
  };
  let Some(redirect) = redirect_uri(&state, &headers, &provider) else {
    return fail(&state, &session.id, "服务端公开地址配置异常".to_string());
  };
  let cfg = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return fail(&state, &session.id, "服务繁忙".to_string()),
    };
    load_provider_config(&conn, &provider)
  };
  if !cfg.configured() {
    return fail(&state, &session.id, "该授权登录方式尚未开通".to_string());
  }
  let profile =
    match exchange_and_fetch_profile(&provider, &cfg, code, &redirect, &session.code_verifier)
      .await
    {
      Ok(p) => p,
      Err(message) => return fail(&state, &session.id, message),
    };

  // Bind mode attaches the identity to the logged-in account that
  // started the flow; login mode finds / links / creates the account,
  // then issues a device session.
  let outcome: Result<Value, String> = if let Some(bind_user_id) = &session.bind_user_id {
    bind_identity_outcome(&state, &provider, &profile, bind_user_id, &session.id)
  } else {
    (|| {
    let mut conn = state
      .db
      .lock()
      .map_err(|_| "服务繁忙，请稍后重试".to_string())?;
    let tx = conn
      .transaction()
      .map_err(|_| "服务繁忙，请稍后重试".to_string())?;
    let now = now_ms() as i64;

    let mut user_id: Option<String> = tx
      .query_row(
        "SELECT user_id FROM oauth_identities WHERE provider = ?1 AND provider_user_id = ?2",
        params![provider, profile.provider_user_id],
        |r| r.get::<_, String>(0),
      )
      .optional()
      .ok()
      .flatten();
    if user_id.is_none() && profile.email_verified {
      if let Some(email) = &profile.email {
        user_id = tx
          .query_row(
            "SELECT id FROM users WHERE email = ?1 AND email_verified != 0",
            params![email],
            |r| r.get::<_, String>(0),
          )
          .optional()
          .ok()
          .flatten();
      }
    }
    let is_new = user_id.is_none();
    let user_id = match user_id {
      Some(id) => id,
      None => {
        let user_count: i64 = tx
          .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
          .unwrap_or(0);
        match state.config.allow_register {
          RegisterMode::False => return Err("服务端已关闭注册".to_string()),
          RegisterMode::FirstOnly if user_count > 0 => {
            return Err("已存在管理员账号，服务端已自动关闭公开注册".to_string())
          }
          _ => {}
        }
        let username = derive_username(&tx, &provider, &profile);
        let new_id = Uuid::new_v4().to_string();
        let (plan, trial_expires_at_ms, paid_at_ms) =
          if state.config.allow_register == RegisterMode::FirstOnly {
            ("buyout", None, Some(now))
          } else {
            let trial_days = load_settings(&tx).trial_days;
            ("trial", Some(now + trial_days.max(0) * 86_400_000), None)
          };
        // Unusable random password: OAuth accounts sign in via provider
        // (or set a password later through email verification).
        let pwd_hash = hash_password(&generate_access_token());
        let consent_at = session.consent.as_ref().map(|_| now);
        tx.execute(
          "INSERT INTO users (id, username, password_hash, created_at_ms, avatar_url, plan, trial_expires_at_ms, paid_at_ms, disabled, privacy_consent_at, privacy_consent_version, email, nickname, email_verified, password_set) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10, ?11, ?12, ?13, 0)",
          params![
            new_id,
            username,
            pwd_hash,
            now,
            profile.avatar_url,
            plan,
            trial_expires_at_ms,
            paid_at_ms,
            consent_at,
            session.consent,
            // Provider email is NOT the bound account email: it stays in
            // oauth_identities for display until the user binds it with
            // a verification code.
            None::<String>,
            profile.nickname,
            0i64
          ],
        )
        .map_err(|_| "创建账号失败".to_string())?;
        new_id
      }
    };

    tx.execute(
      "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) ON CONFLICT(provider, provider_user_id) DO UPDATE SET user_id = excluded.user_id, email = excluded.email, nickname = excluded.nickname, avatar_url = excluded.avatar_url, last_login_at_ms = excluded.last_login_at_ms",
      params![
        provider,
        profile.provider_user_id,
        user_id,
        profile.email,
        profile.nickname,
        profile.avatar_url,
        now
      ],
    )
    .map_err(|_| "绑定授权账号失败".to_string())?;

    if !is_new {
      // Refresh profile fields from the provider; never overwrite an
      // email with an unverified one, never steal another user's email.
      if let Some(nickname) = &profile.nickname {
        let _ = tx.execute(
          "UPDATE users SET nickname = ?1 WHERE id = ?2 AND (nickname IS NULL OR nickname = '')",
          params![nickname, user_id],
        );
      }
      if let Some(avatar) = &profile.avatar_url {
        let _ = tx.execute(
          "UPDATE users SET avatar_url = ?1 WHERE id = ?2 AND (avatar_url IS NULL OR avatar_url = '')",
          params![avatar, user_id],
        );
      }
      // Provider email never becomes the bound account email here;
      // binding requires the user's own verification code.
    }

    let row: Option<(String, String, Option<i64>, Option<i64>, Option<i64>, i64, i64, Option<String>, Option<String>, Option<String>, i64)> = tx
      .query_row(
        "SELECT username, plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled, (id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1)), avatar_url, CASE WHEN email_verified != 0 THEN email END, nickname, password_set FROM users WHERE id = ?1",
        params![user_id],
        |r| {
          Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
            r.get(8)?,
            r.get(9)?,
            r.get(10)?,
          ))
        },
      )
      .optional()
      .ok()
      .flatten();
    let Some((username, plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled, is_first, avatar_url, email, nickname, password_set)) =
      row
    else {
      return Err("账号不存在".to_string());
    };
    let entitlement = Entitlement {
      plan,
      trial_expires_at_ms,
      paid_at_ms,
      paid_until_ms,
      disabled: disabled != 0,
      exempt: state.config.allow_register == RegisterMode::FirstOnly && is_first != 0,
    };
    if entitlement.disabled {
      return Err("账号已被禁用，请联系管理员".to_string());
    }
    let active_ids = active_device_ids_for_user(&state, &user_id);
    let (device_id, token) = upsert_device_session(
      &tx,
      &active_ids,
      &user_id,
      session.device_name.as_deref(),
      session.platform.as_deref(),
      session.device_id.as_deref(),
    )
    .map_err(|_| "签发设备令牌失败".to_string())?;
    let mut body = json!({
      "userId": user_id,
      "username": username,
      "nickname": nickname,
      "email": email,
      "emailBound": email.is_some(),
      "emailVerified": email.is_some(),
      "passwordSet": password_set != 0,
      "hasPassword": password_set != 0,
      "oauthIdentities": identities_json(&tx, &user_id),
      "deviceId": device_id,
      "accessToken": token,
      "avatarUrl": avatar_url,
    });
    add_entitlement_fields(&mut body, &entitlement);
    if entitlement.trial_expired() {
      if let Some(obj) = body.as_object_mut() {
        obj.insert("restricted".to_string(), json!(true));
        obj.insert("error".to_string(), json!("trial_expired"));
        obj.insert(
          "message".to_string(),
          json!("试用已到期，开通 3 年服务后可继续同步；当前仅可查看账号与完成支付"),
        );
      }
    }
    tx.execute(
      "UPDATE oauth_sessions SET status = 'done', result_json = ?1 WHERE id = ?2",
      params![body.to_string(), session.id],
    )
    .map_err(|_| "保存授权结果失败".to_string())?;
    tx.commit().map_err(|_| "提交失败，请重试".to_string())?;
    Ok(body)
    })()
  };

  match outcome {
    Ok(_) => {
      if session.bind_user_id.is_some() {
        callback_page(
          true,
          "绑定成功",
          "已绑定到当前账号，请返回智能组织引擎客户端查看。",
        )
      } else {
        callback_page(
          true,
          "授权成功",
          "已完成授权登录，请返回智能组织引擎客户端，正在自动登录…",
        )
      }
    }
    Err(message) => fail(&state, &session.id, message),
  }
}

/// Callback URLs for the admin 授权登录 tab, generated from this
/// instance's own domain exactly the way the OAuth flow builds its
/// redirect_uri (PUBLIC_BASE_URL when configured, otherwise the request
/// Host / X-Forwarded-Proto), so the personal (diehao) and commercial
/// instances each show their own domain with no hardcoded host. The
/// displayed URL therefore always matches the redirect_uri actually
/// sent to the provider.
pub fn admin_callback_urls(state: &AppState, headers: &HeaderMap) -> Value {
  let mut urls = json!({});
  for (id, _) in OAUTH_PROVIDERS {
    urls[id] = match redirect_uri(state, headers, id) {
      Some(url) => json!(url),
      None => Value::Null,
    };
  }
  json!({
    "publicBaseUrl": public_base_url(state, headers),
    "oauthCallbackUrls": urls,
  })
}

/// Bind-mode callback outcome: attach the authorized identity to the
/// account that started the flow. Never steals an identity bound to
/// another account, never replaces a different identity of the same
/// provider (unbind first), and issues no device session.
fn bind_identity_outcome(
  state: &AppState,
  provider: &str,
  profile: &OAuthProfile,
  bind_user_id: &str,
  session_id: &str,
) -> Result<Value, String> {
  let label = provider_label(provider).unwrap_or(provider);
  let mut conn = state
    .db
    .lock()
    .map_err(|_| "服务繁忙，请稍后重试".to_string())?;
  let tx = conn
    .transaction()
    .map_err(|_| "服务繁忙，请稍后重试".to_string())?;
  let now = now_ms() as i64;

  let disabled: Option<i64> = tx
    .query_row(
      "SELECT disabled FROM users WHERE id = ?1",
      params![bind_user_id],
      |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten();
  match disabled {
    None => return Err("当前账号不存在，请重新登录后再绑定".to_string()),
    Some(d) if d != 0 => return Err("账号已被禁用，请联系管理员".to_string()),
    _ => {}
  }

  let owner: Option<String> = tx
    .query_row(
      "SELECT user_id FROM oauth_identities WHERE provider = ?1 AND provider_user_id = ?2",
      params![provider, profile.provider_user_id],
      |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten();
  let already_bound = match &owner {
    Some(owner_id) if owner_id != bind_user_id => {
      return Err(format!("该{label}账号已绑定其他账号，无法重复绑定"));
    }
    Some(_) => true,
    None => false,
  };
  if !already_bound {
    let other: i64 = tx
      .query_row(
        "SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?1 AND provider = ?2",
        params![bind_user_id, provider],
        |r| r.get(0),
      )
      .unwrap_or(0);
    if other > 0 {
      return Err(format!("当前账号已绑定其他{label}账号，请先解绑后再绑定"));
    }
    tx.execute(
      "INSERT INTO oauth_identities (provider, provider_user_id, user_id, email, nickname, avatar_url, created_at_ms, last_login_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
      params![
        provider,
        profile.provider_user_id,
        bind_user_id,
        profile.email,
        profile.nickname,
        profile.avatar_url,
        now
      ],
    )
    .map_err(|_| "绑定授权账号失败".to_string())?;
  } else {
    let _ = tx.execute(
      "UPDATE oauth_identities SET email = ?1, nickname = ?2, avatar_url = ?3 \
       WHERE provider = ?4 AND provider_user_id = ?5",
      params![
        profile.email,
        profile.nickname,
        profile.avatar_url,
        provider,
        profile.provider_user_id
      ],
    );
  }

  // Fill empty profile fields from the provider, same rules as login:
  // never overwrite, never adopt an unverified email.
  if let Some(nickname) = &profile.nickname {
    let _ = tx.execute(
      "UPDATE users SET nickname = ?1 WHERE id = ?2 AND (nickname IS NULL OR nickname = '')",
      params![nickname, bind_user_id],
    );
  }
  if let Some(avatar) = &profile.avatar_url {
    let _ = tx.execute(
      "UPDATE users SET avatar_url = ?1 WHERE id = ?2 AND (avatar_url IS NULL OR avatar_url = '')",
      params![avatar, bind_user_id],
    );
  }
  // Provider email never becomes the bound account email here;
  // binding requires the user's own verification code.

  let body = json!({
    "ok": true,
    "mode": "bind",
    "provider": provider,
    "alreadyBound": already_bound,
    "identity": {
      "provider": provider,
      "label": label,
      "bound": true,
      "email": profile.email,
      "nickname": profile.nickname,
      "avatarUrl": profile.avatar_url,
    },
    "oauthIdentities": identities_json(&tx, bind_user_id),
  });
  tx.execute(
    "UPDATE oauth_sessions SET status = 'done', result_json = ?1 WHERE id = ?2",
    params![body.to_string(), session_id],
  )
  .map_err(|_| "保存绑定结果失败".to_string())?;
  tx.commit().map_err(|_| "提交失败，请重试".to_string())?;
  Ok(body)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnbindReq {
  provider: String,
}

pub async fn unbind_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<UnbindReq>,
) -> Response {
  unbind_oauth(&state, &headers, &req.provider)
}

pub async fn unbind_path_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(provider): Path<String>,
) -> Response {
  unbind_oauth(&state, &headers, &provider)
}

/// User center unbind. Refuses to remove the last usable login method:
/// password (only when actually set), bound email (only while email
/// codes can be delivered) and each bound OAuth identity count as one.
fn unbind_oauth(state: &AppState, headers: &HeaderMap, raw_provider: &str) -> Response {
  let authed = match authenticate_request(state, headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let provider = raw_provider.trim().to_ascii_lowercase();
  let Some(label) = provider_label(&provider) else {
    return json_error(StatusCode::BAD_REQUEST, "invalid_provider", "不支持的授权登录方式");
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let bound: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?1 AND provider = ?2",
      params![authed.user_id, provider],
      |r| r.get(0),
    )
    .unwrap_or(0);
  if bound == 0 {
    return json_error(
      StatusCode::NOT_FOUND,
      "oauth_not_bound",
      format!("当前账号尚未绑定{label}"),
    );
  }
  let (email, pwd_set): (Option<String>, i64) = conn
    .query_row(
      "SELECT CASE WHEN email_verified != 0 THEN email END, password_set FROM users WHERE id = ?1",
      params![authed.user_id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or((None, 1));
  let oauth_count: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?1",
      params![authed.user_id],
      |r| r.get(0),
    )
    .unwrap_or(0);
  let mut methods = oauth_count;
  if pwd_set != 0 {
    methods += 1;
  }
  if email.as_deref().map(str::trim).filter(|e| !e.is_empty()).is_some()
    && email_auth_ready(state, &conn)
  {
    methods += 1;
  }
  if methods <= 1 {
    return json_error(
      StatusCode::CONFLICT,
      "last_login_method",
      "解绑后将没有任何登录方式，请先设置密码、绑定邮箱或绑定其他授权账号",
    );
  }
  match conn.execute(
    "DELETE FROM oauth_identities WHERE user_id = ?1 AND provider = ?2",
    params![authed.user_id, provider],
  ) {
    Ok(_) => Json(json!({
      "ok": true,
      "provider": provider,
      "oauthIdentities": identities_json(&conn, &authed.user_id),
    }))
    .into_response(),
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "解绑失败，请稍后重试"),
  }
}

// ----- admin settings (授权登录 TAB) -----

pub fn admin_auth_settings_json(conn: &Connection) -> Value {
  let mut providers = json!({});
  for (id, label) in OAUTH_PROVIDERS {
    let cfg = load_provider_config(conn, id);
    providers[id] = json!({
      "label": label,
      "enabled": cfg.enabled,
      "clientId": cfg.client_id.trim(),
      "clientSecretSet": !cfg.client_secret.trim().is_empty(),
      "configured": cfg.configured(),
      "callbackPath": format!("/v1/auth/oauth/{id}/callback"),
    });
  }
  let smtp_password =
    decrypt_setting_value(&get_setting(conn, "smtp_password").unwrap_or_default());
  json!({
    "oauthProviders": providers,
    "smtp": {
      "enabled": matches!(get_setting(conn, "smtp_enabled").as_deref().map(str::trim), Some("1") | Some("true")),
      "host": get_setting(conn, "smtp_host").filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "smtp.qq.com".to_string()),
      "port": get_setting(conn, "smtp_port").and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(465),
      "username": get_setting(conn, "smtp_username").unwrap_or_default(),
      "passwordSet": !smtp_password.trim().is_empty(),
      "from": get_setting(conn, "smtp_from").unwrap_or_default(),
      "secure": get_setting(conn, "smtp_secure").unwrap_or_else(|| "ssl".to_string()),
    },
  })
}

/// Apply the oauthProviders / smtp sections of an admin settings PUT.
/// Secrets are write-only (empty keeps the stored value; *Clear wipes).
pub fn apply_admin_auth_settings(conn: &Connection, body: &Value) -> Result<(), Response> {
  if let Some(providers) = body.get("oauthProviders") {
    if !providers.is_object() {
      return Err(json_error(
        StatusCode::BAD_REQUEST,
        "invalid_oauth_providers",
        "授权登录配置无效",
      ));
    }
    for (id, label) in OAUTH_PROVIDERS {
      let Some(entry) = providers.get(id) else { continue };
      if let Some(enabled) = entry.get("enabled") {
        match enabled.as_bool() {
          Some(v) => {
            let _ = set_setting(conn, &format!("oauth_{id}_enabled"), if v { "1" } else { "0" });
          }
          None => {
            return Err(json_error(
              StatusCode::BAD_REQUEST,
              "invalid_oauth_enabled",
              format!("{label} 启用开关需为布尔值"),
            ))
          }
        }
      }
      if let Some(client_id) = entry.get("clientId") {
        let Some(raw) = client_id.as_str() else {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_oauth_client_id",
            format!("{label} Client ID 无效"),
          ));
        };
        let clean = raw.trim().to_string();
        if clean.len() > 256 {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_oauth_client_id",
            format!("{label} Client ID 过长"),
          ));
        }
        let _ = set_setting(conn, &format!("oauth_{id}_client_id"), &clean);
      }
      if entry.get("clientSecretClear").and_then(|v| v.as_bool()) == Some(true) {
        let _ = set_setting(conn, &format!("oauth_{id}_client_secret"), "");
      } else if let Some(secret) = entry.get("clientSecret") {
        let Some(raw) = secret.as_str() else {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_oauth_client_secret",
            format!("{label} Client Secret 无效"),
          ));
        };
        let clean = raw.trim().to_string();
        if clean.len() > 512 {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_oauth_client_secret",
            format!("{label} Client Secret 过长"),
          ));
        }
        if !clean.is_empty() {
          let _ = set_setting(
            conn,
            &format!("oauth_{id}_client_secret"),
            &encrypt_setting_value(&clean),
          );
        }
      }
    }
  }
  if let Some(smtp) = body.get("smtp") {
    if !smtp.is_object() {
      return Err(json_error(
        StatusCode::BAD_REQUEST,
        "invalid_smtp",
        "邮箱 SMTP 配置无效",
      ));
    }
    if let Some(enabled) = smtp.get("enabled") {
      match enabled.as_bool() {
        Some(v) => {
          let _ = set_setting(conn, "smtp_enabled", if v { "1" } else { "0" });
        }
        None => {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_smtp_enabled",
            "SMTP 启用开关需为布尔值",
          ))
        }
      }
    }
    for (field, key, max_len) in [
      ("host", "smtp_host", 255usize),
      ("username", "smtp_username", 255),
      ("from", "smtp_from", 255),
    ] {
      if let Some(raw) = smtp.get(field) {
        let Some(value) = raw.as_str() else {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_smtp_field",
            "SMTP 配置字段无效",
          ));
        };
        let clean = value.trim().to_string();
        if clean.len() > max_len {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_smtp_field",
            "SMTP 配置字段过长",
          ));
        }
        let _ = set_setting(conn, key, &clean);
      }
    }
    if let Some(port) = smtp.get("port") {
      match port.as_i64() {
        Some(p) if (1..=65535).contains(&p) => {
          let _ = set_setting(conn, "smtp_port", &p.to_string());
        }
        _ => {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_smtp_port",
            "SMTP 端口需在 1~65535 之间",
          ))
        }
      }
    }
    if let Some(secure) = smtp.get("secure") {
      match secure.as_str().map(str::trim) {
        Some(v @ ("ssl" | "starttls" | "none")) => {
          let _ = set_setting(conn, "smtp_secure", v);
        }
        _ => {
          return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_smtp_secure",
            "SMTP 加密方式需为 ssl / starttls / none",
          ))
        }
      }
    }
    if smtp.get("passwordClear").and_then(|v| v.as_bool()) == Some(true) {
      let _ = set_setting(conn, "smtp_password", "");
    } else if let Some(password) = smtp.get("password") {
      let Some(raw) = password.as_str() else {
        return Err(json_error(
          StatusCode::BAD_REQUEST,
          "invalid_smtp_password",
          "SMTP 密码无效",
        ));
      };
      let clean = raw.trim().to_string();
      if clean.len() > 512 {
        return Err(json_error(
          StatusCode::BAD_REQUEST,
          "invalid_smtp_password",
          "SMTP 密码过长",
        ));
      }
      if !clean.is_empty() {
        let _ = set_setting(conn, "smtp_password", &encrypt_setting_value(&clean));
      }
    }
  }
  Ok(())
}
