use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::rngs::OsRng;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path as StdPath, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

const PASSWORD_PBKDF2_ITERS: u32 = 200_000;
/// Well-formed but never-matching password hash for timing equalization.
const DUMMY_PASSWORD_HASH: &str =
  "v1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MAX_EVENTS_BATCH: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisterMode {
  FirstOnly,
  True,
  False,
}

impl RegisterMode {
  pub fn parse(raw: &str) -> Self {
    match raw.trim().to_ascii_lowercase().as_str() {
      "true" | "1" | "yes" | "open" => Self::True,
      "false" | "0" | "no" | "closed" => Self::False,
      _ => Self::FirstOnly,
    }
  }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
  pub data_dir: PathBuf,
  pub allow_register: RegisterMode,
  pub invite_code: Option<String>,
  pub max_snapshot_bytes: usize,
  pub max_blob_bytes: usize,
  /// Admin panel token (ADMIN_TOKEN). None disables /admin and /v1/admin/*.
  pub admin_token: Option<String>,
  /// Public base URL (PUBLIC_BASE_URL) used for epay notify/return URLs.
  /// Falls back to Host / X-Forwarded-Proto of the order request.
  pub public_base_url: Option<String>,
  /// Key material for encrypting secrets at rest in settings
  /// (SETTINGS_ENCRYPTION_KEY); currently the SMTP password. None means
  /// the admin API refuses to save an SMTP password (no plaintext).
  pub settings_encryption_key: Option<String>,
  /// Dev only (EMAIL_DEV_ECHO_CODE=1): send-code returns the code in the
  /// response instead of mailing it. Default off; never enable in prod.
  pub email_dev_echo_code: bool,
}

impl ServerConfig {
  pub fn from_env() -> Self {
    let data_dir = std::env::var("DATA_DIR")
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty())
      .map(PathBuf::from)
      .unwrap_or_else(|| PathBuf::from("./data"));
    let allow_register = std::env::var("ALLOW_REGISTER")
      .ok()
      .as_deref()
      .map(RegisterMode::parse)
      .unwrap_or(RegisterMode::FirstOnly);
    let invite_code = std::env::var("INVITE_CODE")
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());
    let max_snapshot_bytes = std::env::var("MAX_SNAPSHOT_BYTES")
      .ok()
      .and_then(|s| s.trim().parse::<usize>().ok())
      .filter(|&n| n >= 64 * 1024)
      .unwrap_or(16 * 1024 * 1024);
    let max_blob_bytes = std::env::var("MAX_BLOB_BYTES")
      .ok()
      .and_then(|s| s.trim().parse::<usize>().ok())
      .filter(|&n| n >= 64 * 1024)
      .unwrap_or(20 * 1024 * 1024);
    let admin_token = std::env::var("ADMIN_TOKEN")
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());
    let public_base_url = std::env::var("PUBLIC_BASE_URL")
      .ok()
      .map(|s| s.trim().trim_end_matches('/').to_string())
      .filter(|s| !s.is_empty());
    let settings_encryption_key = std::env::var("SETTINGS_ENCRYPTION_KEY")
      .ok()
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty());
    let email_dev_echo_code = matches!(
      std::env::var("EMAIL_DEV_ECHO_CODE")
        .ok()
        .as_deref()
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref(),
      Some("1") | Some("true") | Some("yes")
    );
    Self {
      data_dir,
      allow_register,
      invite_code,
      max_snapshot_bytes,
      max_blob_bytes,
      admin_token,
      public_base_url,
      settings_encryption_key,
      email_dev_echo_code,
    }
  }
}

#[derive(Clone)]
enum WsOutbound {
  Text(String),
  Close,
}

#[derive(Clone)]
struct WsClientHandle {
  conn_id: u64,
  device_id: String,
  tx: mpsc::UnboundedSender<WsOutbound>,
}

pub struct AppState {
  db: Mutex<Connection>,
  blobs_dir: PathBuf,
  config: ServerConfig,
  ws_clients: Mutex<HashMap<String, Vec<WsClientHandle>>>,
  next_conn_id: AtomicU64,
  /// Cache of (sha256(provided), stored_hash) for the last successful
  /// DB-password admin auth, so PBKDF2 runs once per password change
  /// instead of on every admin API call.
  admin_auth_cache: Mutex<Option<(String, String)>>,
}

impl AppState {
  pub fn new(config: ServerConfig) -> Result<Arc<Self>, String> {
    std::fs::create_dir_all(&config.data_dir)
      .map_err(|e| format!("failed to create data dir: {e}"))?;
    let blobs_dir = config.data_dir.join("blobs");
    std::fs::create_dir_all(&blobs_dir)
      .map_err(|e| format!("failed to create blobs dir: {e}"))?;
    // The DB holds password/token hashes and the plaintext epay key in
    // settings; keep the data tree owner-only on unix (best-effort).
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&config.data_dir, std::fs::Permissions::from_mode(0o700));
      let _ = std::fs::set_permissions(&blobs_dir, std::fs::Permissions::from_mode(0o700));
    }
    let db_path = config.data_dir.join("sync.db");
    let conn =
      Connection::open(&db_path).map_err(|e| format!("failed to open sqlite db: {e}"))?;
    conn
      .busy_timeout(Duration::from_millis(5000))
      .map_err(|e| format!("failed to set busy_timeout: {e}"))?;
    conn
      .execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          created_at_ms INTEGER NOT NULL,
          avatar_url TEXT,
          plan TEXT NOT NULL DEFAULT 'trial',
          trial_expires_at_ms INTEGER,
          paid_at_ms INTEGER,
          disabled INTEGER NOT NULL DEFAULT 0,
          privacy_consent_at INTEGER,
          privacy_consent_version TEXT,
          email TEXT,
          nickname TEXT
        );

        CREATE TABLE IF NOT EXISTS devices (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          name TEXT NOT NULL,
          platform TEXT NOT NULL,
          token_hash TEXT UNIQUE NOT NULL,
          created_at_ms INTEGER NOT NULL,
          last_seen_ms INTEGER NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);

        CREATE TABLE IF NOT EXISTS snapshots (
          user_id TEXT PRIMARY KEY,
          revision INTEGER NOT NULL,
          payload TEXT NOT NULL,
          updated_at_ms INTEGER NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS events (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id TEXT NOT NULL,
          event_id TEXT NOT NULL,
          device_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          entity_id TEXT NOT NULL,
          ciphertext TEXT NOT NULL,
          created_at_ms INTEGER NOT NULL,
          UNIQUE(user_id, event_id),
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_events_user_seq ON events(user_id, seq);

        CREATE TABLE IF NOT EXISTS blobs (
          user_id TEXT NOT NULL,
          sha256 TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          created_at_ms INTEGER NOT NULL,
          PRIMARY KEY(user_id, sha256),
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL,
          updated_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS orders (
          id TEXT PRIMARY KEY,
          out_trade_no TEXT UNIQUE NOT NULL,
          user_id TEXT,
          amount_cents INTEGER NOT NULL,
          method TEXT NOT NULL,
          epay_type TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending',
          trade_no TEXT,
          notify_raw TEXT,
          created_at_ms INTEGER NOT NULL,
          paid_at_ms INTEGER,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at_ms);
        CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, created_at_ms);

        CREATE TABLE IF NOT EXISTS feedback (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          username TEXT NOT NULL,
          contact TEXT,
          content TEXT NOT NULL,
          client_version TEXT,
          created_at_ms INTEGER NOT NULL,
          read_at_ms INTEGER
        );

        CREATE TABLE IF NOT EXISTS email_codes (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL,
          purpose TEXT NOT NULL,
          code_hash TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          created_at_ms INTEGER NOT NULL,
          expires_at_ms INTEGER NOT NULL,
          consumed_at_ms INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_email_codes_lookup
          ON email_codes(email, purpose, created_at_ms);
        CREATE INDEX IF NOT EXISTS idx_email_codes_email_created
          ON email_codes(email, created_at_ms);

        CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback(created_at_ms);
        CREATE INDEX IF NOT EXISTS idx_feedback_user_created ON feedback(user_id, created_at_ms);
        "#,
      )
      .map_err(|e| format!("failed to initialize sqlite schema: {e}"))?;
    // Migrations for databases created before later columns existed.
    let existing_cols: HashSet<String> = conn
      .prepare("PRAGMA table_info(users)")
      .and_then(|mut stmt| {
        let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
        Ok(cols.flatten().collect::<HashSet<String>>())
      })
      .unwrap_or_default();
    let mut plan_col_newly_added = false;
    for (col, ddl) in [
      ("avatar_url", "ALTER TABLE users ADD COLUMN avatar_url TEXT"),
      (
        "plan",
        "ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'trial'",
      ),
      (
        "trial_expires_at_ms",
        "ALTER TABLE users ADD COLUMN trial_expires_at_ms INTEGER",
      ),
      ("paid_at_ms", "ALTER TABLE users ADD COLUMN paid_at_ms INTEGER"),
      (
        "disabled",
        "ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0",
      ),
      (
        "privacy_consent_at",
        "ALTER TABLE users ADD COLUMN privacy_consent_at INTEGER",
      ),
      (
        "privacy_consent_version",
        "ALTER TABLE users ADD COLUMN privacy_consent_version TEXT",
      ),
      ("email", "ALTER TABLE users ADD COLUMN email TEXT"),
      ("nickname", "ALTER TABLE users ADD COLUMN nickname TEXT"),
    ] {
      if !existing_cols.contains(col) {
        conn
          .execute(ddl, [])
          .map_err(|e| format!("failed to migrate users.{col}: {e}"))?;
        if col == "plan" {
          plan_col_newly_added = true;
        }
      }
    }
    if plan_col_newly_added {
      // Grandfather every pre-commerce account (e.g. the personal
      // first_only instance) as buyout so the upgrade can never lock
      // an existing user out. New registrations get trial/buyout by mode.
      conn
        .execute(
          "UPDATE users SET plan = 'buyout', paid_at_ms = COALESCE(paid_at_ms, created_at_ms)",
          [],
        )
        .map_err(|e| format!("failed to grandfather existing users: {e}"))?;
    }
    // One account per email; legacy rows keep email NULL and never clash.
    conn
      .execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique          ON users(email) WHERE email IS NOT NULL AND email <> '';",
      )
      .map_err(|e| format!("failed to create users email unique index: {e}"))?;
    // Migration: orders.user_id must be nullable so account deletion can
    // anonymize orders (keep amount/time for accounting, drop the user
    // link) instead of cascade-deleting financial records. SQLite cannot
    // alter a column, so rebuild the table once when NOT NULL is present.
    let orders_user_notnull: i64 = conn
      .query_row(
        "SELECT [notnull] FROM pragma_table_info('orders') WHERE name = 'user_id'",
        [],
        |r| r.get(0),
      )
      .unwrap_or(0);
    if orders_user_notnull != 0 {
      conn
        .execute_batch(
          r#"
          PRAGMA foreign_keys = OFF;
          BEGIN;
          CREATE TABLE orders_new (
            id TEXT PRIMARY KEY,
            out_trade_no TEXT UNIQUE NOT NULL,
            user_id TEXT,
            amount_cents INTEGER NOT NULL,
            method TEXT NOT NULL,
            epay_type TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            trade_no TEXT,
            notify_raw TEXT,
            created_at_ms INTEGER NOT NULL,
            paid_at_ms INTEGER,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
          );
          INSERT INTO orders_new (id, out_trade_no, user_id, amount_cents, method,
            epay_type, status, trade_no, notify_raw, created_at_ms, paid_at_ms)
            SELECT id, out_trade_no, user_id, amount_cents, method,
              epay_type, status, trade_no, notify_raw, created_at_ms, paid_at_ms
            FROM orders;
          DROP TABLE orders;
          ALTER TABLE orders_new RENAME TO orders;
          CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, created_at_ms);
          CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, created_at_ms);
          COMMIT;
          PRAGMA foreign_keys = ON;
          "#,
        )
        .map_err(|e| format!("failed to migrate orders.user_id nullable: {e}"))?;
    }
    seed_default_settings(&conn)
      .map_err(|e| format!("failed to seed default settings: {e}"))?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      for suffix in ["", "-wal", "-shm"] {
        let f = config.data_dir.join(format!("sync.db{suffix}"));
        let _ = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600));
      }
    }

    Ok(Arc::new(Self {
      db: Mutex::new(conn),
      blobs_dir,
      config,
      ws_clients: Mutex::new(HashMap::new()),
      next_conn_id: AtomicU64::new(1),
      admin_auth_cache: Mutex::new(None),
    }))
  }

  fn broadcast_user(&self, user_id: &str, exclude_device_id: Option<&str>, text: &str) {
    // Never push sync payloads to sockets whose entitlement has lapsed
    // (trial expiry / admin revoke / disable) since they connected; the
    // socket read loop also re-checks, but only on its 60s cadence.
    let entitled = self
      .db
      .lock()
      .ok()
      .and_then(|conn| load_entitlement(&conn, self, user_id))
      .map(|ent| !ent.disabled && !ent.trial_expired())
      .unwrap_or(false);
    if !entitled {
      return;
    }
    let targets: Vec<mpsc::UnboundedSender<WsOutbound>> = {
      let guard = match self.ws_clients.lock() {
        Ok(g) => g,
        Err(_) => return,
      };
      guard
        .get(user_id)
        .map(|list| {
          list
            .iter()
            .filter(|c| exclude_device_id != Some(c.device_id.as_str()))
            .map(|c| c.tx.clone())
            .collect()
        })
        .unwrap_or_default()
    };
    for tx in targets {
      let _ = tx.send(WsOutbound::Text(text.to_string()));
    }
  }

  fn disconnect_device(&self, user_id: &str, device_id: &str) {
    let targets: Vec<mpsc::UnboundedSender<WsOutbound>> = {
      let guard = match self.ws_clients.lock() {
        Ok(g) => g,
        Err(_) => return,
      };
      guard
        .get(user_id)
        .map(|list| {
          list
            .iter()
            .filter(|c| c.device_id == device_id)
            .map(|c| c.tx.clone())
            .collect()
        })
        .unwrap_or_default()
    };
    for tx in targets {
      let _ = tx.send(WsOutbound::Close);
    }
  }
}

pub fn build_router(state: Arc<AppState>) -> Router {
  let max_body = state.config.max_blob_bytes.max(state.config.max_snapshot_bytes) + 1024 * 1024;
  let cors = CorsLayer::new()
    .allow_origin(Any)
    .allow_methods(Any)
    .allow_headers(Any);

  Router::new()
    .route("/health", get(health_handler))
    .route("/favicon.svg", get(favicon_handler))
    .route("/v1/auth/register", post(register_handler))
    .route("/v1/auth/login", post(login_handler))
    .route("/v1/auth/email/code", post(send_email_code_handler))
    .route("/v1/auth/email/login", post(email_login_handler))
    .route("/v1/auth/email/bind", post(bind_email_handler))
    .route("/v1/auth/devices", get(list_devices_handler))
    .route("/v1/auth/devices/:device_id", delete(revoke_device_handler))
    .route("/v1/auth/logout", post(logout_handler))
    .route("/v1/auth/delete-account", post(delete_account_handler))
    .route(
      "/v1/auth/profile",
      get(profile_handler).put(put_profile_handler),
    )
    .route(
      "/v1/auth/avatar",
      axum::routing::put(put_avatar_handler).delete(delete_avatar_handler),
    )
    .route("/v1/snapshot", get(get_snapshot_handler).put(put_snapshot_handler))
    .route("/v1/events", get(get_events_handler).post(post_events_handler))
    .route("/v1/ws", get(ws_handler))
    .route(
      "/v1/blobs/:sha256",
      get(get_blob_handler).put(put_blob_handler).head(head_blob_handler),
    )
    .route("/v1/pay/config", get(pay_config_handler))
    .route("/v1/app/version", get(app_version_handler))
    .route("/v1/pay/orders", post(create_order_handler))
    .route("/v1/pay/orders/:id", get(get_order_handler))
    .route("/v1/pay/notify", get(pay_notify_handler).post(pay_notify_handler))
    .route("/v1/pay/return", get(pay_return_handler))
    .route("/v1/feedback", post(submit_feedback_handler))
    .route("/admin", get(admin_page_handler))
    .route(
      "/v1/admin/settings",
      get(admin_get_settings_handler).put(admin_put_settings_handler),
    )
    .route("/v1/admin/password", post(admin_change_password_handler))
    .route("/v1/admin/smtp/test", post(admin_smtp_test_handler))
    .route("/v1/admin/users", get(admin_list_users_handler))
    .route("/v1/admin/users/:id/disable", post(admin_disable_user_handler))
    .route("/v1/admin/users/:id/enable", post(admin_enable_user_handler))
    .route(
      "/v1/admin/users/:id/grant-buyout",
      post(admin_grant_buyout_handler),
    )
    .route(
      "/v1/admin/users/:id/extend-trial",
      post(admin_extend_trial_handler),
    )
    .route("/v1/admin/users/:id/revoke", post(admin_revoke_user_handler))
    .route("/v1/admin/orders", get(admin_list_orders_handler))
    .route(
      "/v1/admin/orders/:id/mark-paid",
      post(admin_mark_paid_handler),
    )
    .route("/v1/admin/feedback", get(admin_list_feedback_handler))
    .route(
      "/v1/admin/feedback/:id/read",
      post(admin_mark_feedback_read_handler),
    )
    .route("/v1/admin/feedback/:id", delete(admin_delete_feedback_handler))
    .layer(DefaultBodyLimit::max(max_body))
    .layer(cors)
    .with_state(state)
}

const FAVICON_SVG: &str = include_str!("../landing/favicon.svg");

async fn favicon_handler() -> Response {
  (
    [
      (header::CONTENT_TYPE, "image/svg+xml"),
      (header::CACHE_CONTROL, "public, max-age=86400"),
    ],
    FAVICON_SVG,
  )
    .into_response()
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn json_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
  (
    status,
    Json(json!({
      "error": code,
      "message": message.into(),
    })),
  )
    .into_response()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (x, y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  diff == 0
}

fn sha256_hex(bytes: &[u8]) -> String {
  let digest = Sha256::digest(bytes);
  let mut hex = String::with_capacity(64);
  for b in digest {
    use std::fmt::Write as _;
    let _ = write!(&mut hex, "{b:02x}");
  }
  hex
}

fn hash_password(password: &str) -> String {
  let mut salt = [0u8; 16];
  OsRng.fill_bytes(&mut salt);
  let mut out = [0u8; 32];
  let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, PASSWORD_PBKDF2_ITERS, &mut out);
  format!("v1${}${}", URL_SAFE_NO_PAD.encode(salt), URL_SAFE_NO_PAD.encode(out))
}

fn verify_password(password: &str, encoded: &str) -> bool {
  let parts: Vec<&str> = encoded.split('$').collect();
  if parts.len() != 3 || parts[0] != "v1" {
    return false;
  }
  let Ok(salt) = URL_SAFE_NO_PAD.decode(parts[1]) else {
    return false;
  };
  let Ok(expected) = URL_SAFE_NO_PAD.decode(parts[2]) else {
    return false;
  };
  if expected.len() != 32 {
    return false;
  }
  let mut actual = [0u8; 32];
  let _ = pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, PASSWORD_PBKDF2_ITERS, &mut actual);
  constant_time_eq(&actual, &expected)
}

fn generate_access_token() -> String {
  let mut raw = [0u8; 32];
  OsRng.fill_bytes(&mut raw);
  URL_SAFE_NO_PAD.encode(raw)
}

fn normalize_username(raw: &str) -> Result<String, Response> {
  let clean = raw.trim().to_ascii_lowercase();
  if clean.len() < 3 || clean.len() > 64 {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_username",
      "用户名需为 3~64 个字符",
    ));
  }
  if !clean
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
  {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_username",
      "用户名仅支持字母、数字及 . _ - @",
    ));
  }
  Ok(clean)
}

fn validate_password(raw: &str) -> Result<&str, Response> {
  if raw.chars().count() < 6 || raw.len() > 256 {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_password",
      "密码长度需在 6~256 个字符之间",
    ));
  }
  Ok(raw)
}

fn extract_bearer_token(headers: &HeaderMap, query_token: Option<&str>) -> Option<String> {
  if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
    let trimmed = auth.trim();
    if let Some(rest) = trimmed.strip_prefix("Bearer ").or_else(|| trimmed.strip_prefix("bearer ")) {
      let tok = rest.trim();
      if !tok.is_empty() {
        return Some(tok.to_string());
      }
    }
  }
  query_token
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

struct AuthedDevice {
  user_id: String,
  username: String,
  device_id: String,
  entitlement: Entitlement,
}

fn authenticate_request(state: &AppState, headers: &HeaderMap, query_token: Option<&str>) -> Result<AuthedDevice, Response> {
  let Some(token) = extract_bearer_token(headers, query_token) else {
    return Err(json_error(
      StatusCode::UNAUTHORIZED,
      "missing_token",
      "缺少访问令牌",
    ));
  };
  let token_hash = sha256_hex(token.as_bytes());
  let conn = state.db.lock().map_err(|_| {
    json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务内部繁忙")
  })?;
  let row: Option<(String, String, String, String, Option<i64>, Option<i64>, i64, i64)> = conn
    .query_row(
      r#"
      SELECT d.id, d.user_id, u.username, u.plan, u.trial_expires_at_ms,
             u.paid_at_ms, u.disabled,
             (u.id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1))
      FROM devices d
      JOIN users u ON u.id = d.user_id
      WHERE d.token_hash = ?1
      "#,
      params![token_hash],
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
        ))
      },
    )
    .optional()
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_error", "数据库读取失败"))?;
  let Some((device_id, user_id, username, plan, trial_expires_at_ms, paid_at_ms, disabled, is_first)) =
    row
  else {
    return Err(json_error(
      StatusCode::UNAUTHORIZED,
      "invalid_token",
      "登录令牌已失效或设备已被下线",
    ));
  };
  let entitlement = Entitlement {
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    disabled: disabled != 0,
    exempt: state.config.allow_register == RegisterMode::FirstOnly && is_first != 0,
  };
  if entitlement.disabled {
    return Err(account_disabled_error(&entitlement));
  }
  let _ = conn.execute(
    "UPDATE devices SET last_seen_ms = ?1 WHERE id = ?2",
    params![now_ms() as i64, device_id],
  );
  Ok(AuthedDevice {
    user_id,
    username,
    device_id,
    entitlement,
  })
}

fn normalize_requested_device_id(raw: Option<&str>) -> Option<String> {
  let clean = raw.map(str::trim).unwrap_or("");
  if (8..=64).contains(&clean.len())
    && clean
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  {
    Some(clean.to_string())
  } else {
    None
  }
}

fn active_device_ids_for_user(state: &AppState, user_id: &str) -> HashSet<String> {
  state
    .ws_clients
    .lock()
    .ok()
    .and_then(|clients| {
      clients
        .get(user_id)
        .map(|list| list.iter().map(|c| c.device_id.clone()).collect())
    })
    .unwrap_or_default()
}

fn upsert_device_session(
  conn: &Connection,
  active_device_ids: &HashSet<String>,
  user_id: &str,
  device_name: Option<&str>,
  platform: Option<&str>,
  requested_device_id: Option<&str>,
) -> Result<(String, String), rusqlite::Error> {
  let token = generate_access_token();
  let token_hash = sha256_hex(token.as_bytes());
  let clean_name = device_name
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("Diehao Client")
    .chars()
    .take(80)
    .collect::<String>();
  let clean_platform = platform
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("unknown")
    .chars()
    .take(32)
    .collect::<String>();
  let ts = now_ms() as i64;
  let req_id = normalize_requested_device_id(requested_device_id);

  if let Some(ref existing_id) = req_id {
    let updated = conn.execute(
      "UPDATE devices SET name = ?1, platform = ?2, token_hash = ?3, last_seen_ms = ?4 WHERE id = ?5 AND user_id = ?6",
      params![clean_name, clean_platform, token_hash, ts, existing_id, user_id],
    )?;
    if updated > 0 {
      return Ok((existing_id.clone(), token));
    }
  }

  let stale_cutoff = ts - 7 * 86_400_000;
  let same_kind_ids: Vec<String> = {
    let mut stmt = conn.prepare(
      "SELECT id FROM devices WHERE user_id = ?1 AND name = ?2 AND platform = ?3 AND last_seen_ms < ?4",
    )?;
    let rows = stmt.query_map(
      params![user_id, clean_name, clean_platform, stale_cutoff],
      |r| r.get(0),
    )?;
    rows.flatten().collect()
  };
  for stale_id in same_kind_ids {
    if !active_device_ids.contains(&stale_id) {
      let _ = conn.execute(
        "DELETE FROM devices WHERE id = ?1 AND user_id = ?2",
        params![stale_id, user_id],
      );
    }
  }

  let device_id = match req_id {
    Some(id) => {
      let occupied: Option<String> = conn
        .query_row("SELECT id FROM devices WHERE id = ?1", params![id], |r| r.get(0))
        .optional()?;
      if occupied.is_none() {
        id
      } else {
        Uuid::new_v4().to_string()
      }
    }
    None => Uuid::new_v4().to_string(),
  };

  conn.execute(
    "INSERT INTO devices (id, user_id, name, platform, token_hash, created_at_ms, last_seen_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    params![device_id, user_id, clean_name, clean_platform, token_hash, ts, ts],
  )?;
  Ok((device_id, token))
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
  let (has_users, commerce, email_auth) = match state.db.lock() {
    Ok(conn) => {
      let has_users = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM users LIMIT 1)", [], |r| {
          r.get::<_, i64>(0)
        })
        .map(|v| v != 0)
        .unwrap_or(false);
      let settings = load_settings(&conn);
      let email_auth = json!({
        "smtpConfigured": smtp_configured(&conn, &state.config),
        "devEchoCode": state.config.email_dev_echo_code,
        "emailRequiredForRegister": state.config.allow_register == RegisterMode::True
          && email_auth_ready(&state, &conn),
      });
      let commerce = json!({
        "trialDays": settings.trial_days,
        "priceCents": settings.price_cents,
        "payReady": settings.epay_configured(),
        "adminEnabled": state.config.admin_token.is_some() || admin_password_hash(&conn).is_some(),
      });
      (has_users, commerce, email_auth)
    }
    Err(_) => (false, json!({}), json!({})),
  };
  let registration_open = match state.config.allow_register {
    RegisterMode::True => true,
    RegisterMode::False => false,
    RegisterMode::FirstOnly => !has_users,
  };
  Json(json!({
    "ok": true,
    "version": env!("CARGO_PKG_VERSION"),
    "allowRegister": state.config.allow_register,
    "registrationOpen": registration_open,
    "hasUsers": has_users,
    "requiresInviteCode": state.config.invite_code.is_some(),
    "emailAuth": email_auth,
    "commerce": commerce,
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterReq {
  username: String,
  password: String,
  device_id: Option<String>,
  device_name: Option<String>,
  platform: Option<String>,
  invite_code: Option<String>,
  /// Privacy-policy version the user consented to at registration.
  /// Optional so old clients that do not send it still register.
  privacy_consent_version: Option<String>,
  /// Email + verification code (purpose=register). Required once email
  /// auth is usable and registration is open; verified whenever sent.
  email: Option<String>,
  nickname: Option<String>,
  #[serde(alias = "code")]
  email_code: Option<String>,
}

async fn register_handler(
  State(state): State<Arc<AppState>>,
  Json(req): Json<RegisterReq>,
) -> Response {
  let username = match normalize_username(&req.username) {
    Ok(u) => u,
    Err(resp) => return resp,
  };
  let password = match validate_password(&req.password) {
    Ok(p) => p.to_string(),
    Err(resp) => return resp,
  };
  let reg_email = match req.email.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
    Some(raw) => match normalize_email(raw) {
      Ok(v) => Some(v),
      Err(resp) => return resp,
    },
    None => None,
  };
  let reg_nickname = match normalize_nickname(req.nickname.as_deref()) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  if let Some(expected_invite) = &state.config.invite_code {
    let provided = req.invite_code.as_deref().unwrap_or("").trim();
    if !constant_time_eq(provided.as_bytes(), expected_invite.as_bytes()) {
      return json_error(StatusCode::FORBIDDEN, "invalid_invite_code", "注册邀请码无效");
    }
  }

  let pwd_hash = hash_password(&password);
  let mut conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let tx = match conn.transaction() {
    Ok(t) => t,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_tx", "事务开启失败"),
  };
  let user_count: i64 = tx
    .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
    .unwrap_or(0);
  match state.config.allow_register {
    RegisterMode::False => {
      return json_error(StatusCode::FORBIDDEN, "register_disabled", "服务端已关闭注册");
    }
    RegisterMode::FirstOnly if user_count > 0 => {
      return json_error(
        StatusCode::FORBIDDEN,
        "register_locked",
        "已存在管理员账号，服务端已自动关闭公开注册",
      );
    }
    _ => {}
  }

  let exists: i64 = tx
    .query_row(
      "SELECT COUNT(*) FROM users WHERE username = ?1",
      params![username],
      |r| r.get(0),
    )
    .unwrap_or(0);
  if exists > 0 {
    return json_error(StatusCode::CONFLICT, "username_taken", "用户名已存在");
  }

  let email_required = state.config.allow_register == RegisterMode::True
    && email_auth_ready(&state, &tx);
  if email_required && reg_email.is_none() {
    return json_error(
      StatusCode::BAD_REQUEST,
      "email_required",
      "注册需要填写邮箱并通过验证码验证",
    );
  }
  if let Some(email) = &reg_email {
    let email_taken: i64 = tx
      .query_row(
        "SELECT COUNT(*) FROM users WHERE email = ?1",
        params![email],
        |r| r.get(0),
      )
      .unwrap_or(0);
    if email_taken > 0 {
      return json_error(StatusCode::CONFLICT, "email_taken", "该邮箱已注册，请直接登录");
    }
    let Some(code) = req.email_code.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "email_code_required",
        "请填写邮箱验证码",
      );
    };
    if let Err(resp) = verify_email_code(&tx, email, "register", code) {
      // Commit so the failed-attempt increment is not rolled back.
      let _ = tx.commit();
      return resp;
    }
  }

  let user_id = Uuid::new_v4().to_string();
  let ts = now_ms() as i64;
  // first_only: the sole first user is buyout/exempt (personal instance).
  // Open registration: new accounts start a trial (admin-configured days).
  let (plan, trial_expires_at_ms, paid_at_ms, exempt) =
    if state.config.allow_register == RegisterMode::FirstOnly {
      ("buyout", None, Some(ts), true)
    } else {
      let trial_days = load_settings(&tx).trial_days;
      (
        "trial",
        Some(ts + trial_days.max(0) * 86_400_000),
        None,
        false,
      )
    };
  let consent_version = req
    .privacy_consent_version
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(|v| v.chars().take(64).collect::<String>());
  let consent_at = consent_version.as_ref().map(|_| ts);
  if tx
    .execute(
      "INSERT INTO users (id, username, password_hash, created_at_ms, plan, trial_expires_at_ms, paid_at_ms, disabled, privacy_consent_at, privacy_consent_version, email, nickname) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11)",
      params![user_id, username, pwd_hash, ts, plan, trial_expires_at_ms, paid_at_ms, consent_at, consent_version, reg_email, reg_nickname],
    )
    .is_err()
  {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_insert", "创建用户失败");
  }
  let empty_active = HashSet::new();
  let Ok((device_id, token)) = upsert_device_session(
    &tx,
    &empty_active,
    &user_id,
    req.device_name.as_deref(),
    req.platform.as_deref(),
    req.device_id.as_deref(),
  ) else {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_device", "签发设备令牌失败");
  };
  if tx.commit().is_err() {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_commit", "提交失败");
  }

  let entitlement = Entitlement {
    plan: plan.to_string(),
    trial_expires_at_ms,
    paid_at_ms,
    disabled: false,
    exempt,
  };
  let mut body = json!({
    "userId": user_id,
    "username": username,
    "deviceId": device_id,
    "accessToken": token,
    "avatarUrl": Value::Null,
  });
  add_email_fields(&mut body, &reg_email, &reg_nickname);
  add_entitlement_fields(&mut body, &entitlement);
  Json(body).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginReq {
  username: String,
  password: String,
  device_id: Option<String>,
  device_name: Option<String>,
  platform: Option<String>,
}

async fn login_handler(
  State(state): State<Arc<AppState>>,
  Json(req): Json<LoginReq>,
) -> Response {
  let username = match normalize_username(&req.username) {
    Ok(u) => u,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(String, String, String, Option<i64>, Option<i64>, i64, i64)> = conn
    .query_row(
      r#"
      SELECT id, password_hash, plan, trial_expires_at_ms, paid_at_ms, disabled,
             (id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1))
      FROM users WHERE username = ?1
      "#,
      params![username],
      |r| {
        Ok((
          r.get(0)?,
          r.get(1)?,
          r.get(2)?,
          r.get(3)?,
          r.get(4)?,
          r.get(5)?,
          r.get(6)?,
        ))
      },
    )
    .optional()
    .ok()
    .flatten();
  let Some((user_id, pwd_hash, plan, trial_expires_at_ms, paid_at_ms, disabled, is_first)) = row
  else {
    // Burn the same PBKDF2 work as a real verify so response timing does
    // not reveal whether the username exists.
    let _ = verify_password(&req.password, DUMMY_PASSWORD_HASH);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误");
  };
  if !verify_password(&req.password, &pwd_hash) {
    return json_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误");
  }
  let entitlement = Entitlement {
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    disabled: disabled != 0,
    exempt: state.config.allow_register == RegisterMode::FirstOnly && is_first != 0,
  };
  if entitlement.disabled {
    return account_disabled_error(&entitlement);
  }
  let avatar_url = user_avatar_url(&conn, &user_id);
  let (login_email, login_nickname) = user_email_nickname(&conn, &user_id);
  let active_ids = active_device_ids_for_user(&state, &user_id);
  let Ok((device_id, token)) = upsert_device_session(
    &conn,
    &active_ids,
    &user_id,
    req.device_name.as_deref(),
    req.platform.as_deref(),
    req.device_id.as_deref(),
  ) else {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_device", "签发设备令牌失败");
  };
  let mut body = json!({
    "userId": user_id,
    "username": username,
    "deviceId": device_id,
    "accessToken": token,
    "avatarUrl": avatar_url,
  });
  add_email_fields(&mut body, &login_email, &login_nickname);
  add_entitlement_fields(&mut body, &entitlement);
  if entitlement.trial_expired() {
    // Restricted state: token is still issued (in this body) so the client
    // can call profile / pay endpoints, but sync endpoints reject with the
    // same trial_expired error until buyout is activated.
    if let Some(obj) = body.as_object_mut() {
      obj.insert("error".to_string(), json!("trial_expired"));
      obj.insert(
        "message".to_string(),
        json!("试用已到期，买断后可继续同步；当前仅可查看账号与完成支付"),
      );
    }
    return (StatusCode::FORBIDDEN, Json(body)).into_response();
  }
  Json(body).into_response()
}

async fn list_devices_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let mut stmt = match conn.prepare(
    "SELECT id, name, platform, created_at_ms, last_seen_ms FROM devices WHERE user_id = ?1 ORDER BY last_seen_ms DESC",
  ) {
    Ok(s) => s,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  let rows = stmt.query_map(params![authed.user_id], |r| {
    let id: String = r.get(0)?;
    let name: String = r.get(1)?;
    let platform: String = r.get(2)?;
    let created_at_ms: i64 = r.get(3)?;
    let last_seen_ms: i64 = r.get(4)?;
    Ok(json!({
      "deviceId": id,
      "deviceName": name,
      "platform": platform,
      "createdAtMs": created_at_ms,
      "lastSeenMs": last_seen_ms,
      "current": id == authed.device_id,
    }))
  });
  let Ok(mapped) = rows else {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询设备失败");
  };
  let devices: Vec<Value> = mapped.flatten().collect();
  let avatar_url = user_avatar_url(&conn, &authed.user_id);
  Json(json!({
    "username": authed.username,
    "avatarUrl": avatar_url,
    "devices": devices,
  }))
  .into_response()
}

async fn revoke_device_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(device_id): Path<String>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let clean_target = device_id.trim().to_string();
  let changed = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    conn
      .execute(
        "DELETE FROM devices WHERE id = ?1 AND user_id = ?2",
        params![clean_target, authed.user_id],
      )
      .unwrap_or(0)
  };
  if changed == 0 {
    return json_error(StatusCode::NOT_FOUND, "device_not_found", "未找到目标设备");
  }
  state.disconnect_device(&authed.user_id, &clean_target);
  Json(json!({ "ok": true, "revokedDeviceId": clean_target })).into_response()
}

async fn logout_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Ok(conn) = state.db.lock() {
    let _ = conn.execute(
      "DELETE FROM devices WHERE id = ?1 AND user_id = ?2",
      params![authed.device_id, authed.user_id],
    );
  }
  state.disconnect_device(&authed.user_id, &authed.device_id);
  Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteAccountReq {
  password: String,
}

/// Irreversible account deletion (注销). Bearer auth + password re-check.
/// No entitlement gate: trial-expired users must still be able to delete.
/// Cascade-deletes devices/snapshot/events/blobs rows + blob files and
/// feedback; orders are anonymized (amount/time/status kept for
/// accounting, user link and raw gateway callback dropped).
async fn delete_account_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<DeleteAccountReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if req.password.is_empty() {
    return json_error(StatusCode::BAD_REQUEST, "invalid_password", "请输入密码确认注销");
  }
  let pwd_hash: Option<String> = match state.db.lock() {
    Ok(conn) => conn
      .query_row(
        "SELECT password_hash FROM users WHERE id = ?1",
        params![authed.user_id],
        |r| r.get(0),
      )
      .optional()
      .ok()
      .flatten(),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let Some(pwd_hash) = pwd_hash else {
    return json_error(StatusCode::UNAUTHORIZED, "invalid_token", "账号不存在或已注销");
  };
  if !verify_password(&req.password, &pwd_hash) {
    // 403 (not 401) so clients do not treat a typo as session expiry.
    return json_error(StatusCode::FORBIDDEN, "password_incorrect", "密码不正确，注销未执行");
  }
  {
    let mut conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let tx = match conn.transaction() {
      Ok(t) => t,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_tx", "事务开启失败"),
    };
    let steps: Result<(), rusqlite::Error> = (|| {
      tx.execute(
        "UPDATE orders SET user_id = NULL, notify_raw = NULL WHERE user_id = ?1",
        params![authed.user_id],
      )?;
      tx.execute("DELETE FROM feedback WHERE user_id = ?1", params![authed.user_id])?;
      tx.execute(
        "DELETE FROM email_codes WHERE email = (SELECT email FROM users WHERE id = ?1)",
        params![authed.user_id],
      )?;
      tx.execute("DELETE FROM blobs WHERE user_id = ?1", params![authed.user_id])?;
      tx.execute("DELETE FROM events WHERE user_id = ?1", params![authed.user_id])?;
      tx.execute("DELETE FROM snapshots WHERE user_id = ?1", params![authed.user_id])?;
      tx.execute("DELETE FROM devices WHERE user_id = ?1", params![authed.user_id])?;
      tx.execute("DELETE FROM users WHERE id = ?1", params![authed.user_id])?;
      Ok(())
    })();
    if steps.is_err() || tx.commit().is_err() {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_delete", "注销失败，请稍后重试");
    }
  }
  // Cut live sockets, then remove the user's blob files (best-effort;
  // DB rows are already gone so leftovers are unreachable).
  state.disconnect_user(&authed.user_id);
  let safe_user = authed
    .user_id
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    .collect::<String>();
  if !safe_user.is_empty() {
    let _ = tokio::fs::remove_dir_all(state.blobs_dir.join(safe_user)).await;
  }
  Json(json!({ "ok": true, "deleted": true })).into_response()
}


const MAX_AVATAR_DATA_URL_BYTES: usize = 256 * 1024;

fn validate_avatar_data_url(raw: &str) -> Result<String, Response> {
  let clean = raw.trim();
  if clean.is_empty() {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_avatar",
      "头像数据为空",
    ));
  }
  if clean.len() > MAX_AVATAR_DATA_URL_BYTES {
    return Err(json_error(
      StatusCode::PAYLOAD_TOO_LARGE,
      "avatar_too_large",
      "头像图片过大（上限 256KB）",
    ));
  }
  let kind = [
    ("data:image/png;base64,", "png"),
    ("data:image/jpeg;base64,", "jpeg"),
    ("data:image/webp;base64,", "webp"),
  ]
  .iter()
  .find_map(|(p, k)| clean.strip_prefix(p).map(|b64| (*k, b64)));
  let Some((kind, b64)) = kind else {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_avatar",
      "头像仅支持 PNG / JPG / WebP 图片",
    ));
  };
  // Strictly decode and check magic bytes so arbitrary payloads (quotes,
  // markup, other file types) can never be stored and echoed to clients
  // that render avatarUrl into an <img src>.
  let Ok(bytes) = BASE64_STANDARD.decode(b64) else {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_avatar",
      "头像数据不是有效的 Base64 图片",
    ));
  };
  let magic_ok = match kind {
    "png" => bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
    "jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
    _ => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
  };
  if !magic_ok {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_avatar",
      "头像图片内容与声明的格式不一致",
    ));
  }
  Ok(clean.to_string())
}

fn user_avatar_url(conn: &Connection, user_id: &str) -> Option<String> {
  conn
    .query_row(
      "SELECT avatar_url FROM users WHERE id = ?1",
      params![user_id],
      |r| r.get::<_, Option<String>>(0),
    )
    .optional()
    .ok()
    .flatten()
    .flatten()
    .filter(|v| !v.trim().is_empty())
}

async fn profile_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let (avatar, email, nickname) = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let (email, nickname) = user_email_nickname(&conn, &authed.user_id);
    (user_avatar_url(&conn, &authed.user_id), email, nickname)
  };
  let mut body = json!({
    "userId": authed.user_id,
    "username": authed.username,
    "avatarUrl": avatar,
  });
  add_email_fields(&mut body, &email, &nickname);
  add_entitlement_fields(&mut body, &authed.entitlement);
  Json(body).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutAvatarReq {
  avatar_url: String,
}

async fn put_avatar_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<PutAvatarReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let avatar = match validate_avatar_data_url(&req.avatar_url) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let changed = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    conn
      .execute(
        "UPDATE users SET avatar_url = ?1 WHERE id = ?2",
        params![avatar, authed.user_id],
      )
      .unwrap_or(0)
  };
  if changed == 0 {
    return json_error(StatusCode::NOT_FOUND, "user_not_found", "账号不存在");
  }
  Json(json!({ "ok": true, "avatarUrl": avatar })).into_response()
}

async fn delete_avatar_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Ok(conn) = state.db.lock() {
    let _ = conn.execute(
      "UPDATE users SET avatar_url = NULL WHERE id = ?1",
      params![authed.user_id],
    );
  }
  Json(json!({ "ok": true, "avatarUrl": Value::Null })).into_response()
}

async fn get_snapshot_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(i64, String, i64)> = conn
    .query_row(
      "SELECT revision, payload, updated_at_ms FROM snapshots WHERE user_id = ?1",
      params![authed.user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .ok()
    .flatten();
  match row {
    Some((revision, payload, updated_at_ms)) => Json(json!({
      "exists": true,
      "revision": revision,
      "updatedAtMs": updated_at_ms,
      "sizeBytes": payload.len(),
      "payload": payload,
    }))
    .into_response(),
    None => Json(json!({
      "exists": false,
      "revision": 0,
      "updatedAtMs": 0,
      "sizeBytes": 0,
      "payload": "",
    }))
    .into_response(),
  }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutSnapshotReq {
  payload: String,
  expected_revision: Option<i64>,
}

async fn put_snapshot_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<PutSnapshotReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let clean_payload = req.payload.trim().to_string();
  if clean_payload.is_empty() {
    return json_error(StatusCode::BAD_REQUEST, "empty_payload", "快照密文不能为空");
  }
  if clean_payload.len() > state.config.max_snapshot_bytes {
    return json_error(
      StatusCode::PAYLOAD_TOO_LARGE,
      "payload_too_large",
      "快照体积超出服务端限制",
    );
  }

  let (new_revision, updated_at_ms) = {
    let mut conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let tx = match conn.transaction() {
      Ok(t) => t,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_tx", "事务开启失败"),
    };
    let current_rev: i64 = tx
      .query_row(
        "SELECT revision FROM snapshots WHERE user_id = ?1",
        params![authed.user_id],
        |r| r.get(0),
      )
      .optional()
      .ok()
      .flatten()
      .unwrap_or(0);
    if let Some(exp) = req.expected_revision {
      if exp != current_rev {
        return (
          StatusCode::CONFLICT,
          Json(json!({
            "error": "revision_conflict",
            "message": "云端快照已被其他设备更新，请先拉取合并后重试",
            "currentRevision": current_rev,
          })),
        )
          .into_response();
      }
    }
    let next_rev = current_rev + 1;
    let ts = now_ms() as i64;
    if tx
      .execute(
        r#"
        INSERT INTO snapshots (user_id, revision, payload, updated_at_ms)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(user_id) DO UPDATE SET
          revision = excluded.revision,
          payload = excluded.payload,
          updated_at_ms = excluded.updated_at_ms
        "#,
        params![authed.user_id, next_rev, clean_payload, ts],
      )
      .is_err()
    {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "写入快照失败");
    }
    if tx.commit().is_err() {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_commit", "提交失败");
    }
    (next_rev, ts)
  };

  let notify = json!({
    "type": "snapshot_updated",
    "revision": new_revision,
    "updatedAtMs": updated_at_ms,
    "sourceDeviceId": authed.device_id,
  })
  .to_string();
  state.broadcast_user(&authed.user_id, Some(&authed.device_id), &notify);

  Json(json!({
    "ok": true,
    "revision": new_revision,
    "updatedAtMs": updated_at_ms,
    "sizeBytes": clean_payload.len(),
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PostEventsReq {
  events: Vec<IncomingEventItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncomingEventItem {
  event_id: String,
  kind: String,
  entity_id: String,
  ciphertext: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredEventDto {
  seq: i64,
  event_id: String,
  device_id: String,
  kind: String,
  entity_id: String,
  ciphertext: String,
  created_at_ms: i64,
}

async fn post_events_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<PostEventsReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  if req.events.is_empty() {
    return json_error(StatusCode::BAD_REQUEST, "empty_events", "事件列表不能为空");
  }
  if req.events.len() > MAX_EVENTS_BATCH {
    return json_error(
      StatusCode::BAD_REQUEST,
      "too_many_events",
      "单次最多提交 200 条增量事件",
    );
  }
  for ev in &req.events {
    if ev.kind.trim().to_ascii_lowercase().starts_with("remote_") {
      return json_error(
        StatusCode::FORBIDDEN,
        "remote_control_unsupported",
        "自建同步服务仅支持同步账号、Cookie、代理池与聊天记录，不支持远程指令控制电脑",
      );
    }
    if ev.event_id.trim().is_empty()
      || ev.event_id.len() > 128
      || ev.kind.trim().is_empty()
      || ev.kind.len() > 64
      || ev.entity_id.trim().is_empty()
      || ev.entity_id.len() > 192
      || ev.ciphertext.trim().is_empty()
      || ev.ciphertext.len() > 2 * 1024 * 1024
    {
      return json_error(StatusCode::BAD_REQUEST, "invalid_event", "事件字段无效或超出大小限制");
    }
  }

  let (inserted_events, latest_seq) = {
    let mut conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let tx = match conn.transaction() {
      Ok(t) => t,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_tx", "事务开启失败"),
    };
    let ts = now_ms() as i64;
    let mut inserted = Vec::new();
    for ev in &req.events {
      let clean_id = ev.event_id.trim();
      let clean_kind = ev.kind.trim();
      let clean_entity = ev.entity_id.trim();
      let clean_ct = ev.ciphertext.trim();
      let changes = tx
        .execute(
          "INSERT OR IGNORE INTO events (user_id, event_id, device_id, kind, entity_id, ciphertext, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
          params![authed.user_id, clean_id, authed.device_id, clean_kind, clean_entity, clean_ct, ts],
        )
        .unwrap_or(0);
      if changes > 0 {
        let seq = tx.last_insert_rowid();
        inserted.push(StoredEventDto {
          seq,
          event_id: clean_id.to_string(),
          device_id: authed.device_id.clone(),
          kind: clean_kind.to_string(),
          entity_id: clean_entity.to_string(),
          ciphertext: clean_ct.to_string(),
          created_at_ms: ts,
        });
      }
    }
    let latest_seq: i64 = tx
      .query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM events WHERE user_id = ?1",
        params![authed.user_id],
        |r| r.get(0),
      )
      .unwrap_or(0);
    if tx.commit().is_err() {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_commit", "提交事件失败");
    }
    (inserted, latest_seq)
  };

  let accepted = inserted_events.len();
  if !inserted_events.is_empty() {
    let push_msg = json!({
      "type": "events",
      "latestSeq": latest_seq,
      "sourceDeviceId": authed.device_id,
      "events": inserted_events,
    })
    .to_string();
    state.broadcast_user(&authed.user_id, Some(&authed.device_id), &push_msg);
  }

  Json(json!({
    "accepted": accepted,
    "latestSeq": latest_seq,
  }))
  .into_response()
}

#[derive(Deserialize)]
struct EventsQuery {
  since: Option<i64>,
  limit: Option<usize>,
}

async fn get_events_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Query(query): Query<EventsQuery>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let since = query.since.unwrap_or(0).max(0);
  let limit = query.limit.unwrap_or(100).clamp(1, 200);
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let latest_seq: i64 = conn
    .query_row(
      "SELECT COALESCE(MAX(seq), 0) FROM events WHERE user_id = ?1",
      params![authed.user_id],
      |r| r.get(0),
    )
    .unwrap_or(0);
  let mut stmt = match conn.prepare(
    "SELECT seq, event_id, device_id, kind, entity_id, ciphertext, created_at_ms FROM events WHERE user_id = ?1 AND seq > ?2 AND LOWER(TRIM(kind)) NOT LIKE 'remote_%' ORDER BY seq ASC LIMIT ?3",
  ) {
    Ok(s) => s,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  let rows = stmt.query_map(
    params![authed.user_id, since, (limit + 1) as i64],
    |r| {
      Ok(StoredEventDto {
        seq: r.get(0)?,
        event_id: r.get(1)?,
        device_id: r.get(2)?,
        kind: r.get(3)?,
        entity_id: r.get(4)?,
        ciphertext: r.get(5)?,
        created_at_ms: r.get(6)?,
      })
    },
  );
  let Ok(mapped) = rows else {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "读取事件失败");
  };
  let mut events: Vec<StoredEventDto> = mapped.flatten().collect();
  let has_more = events.len() > limit;
  if has_more {
    events.truncate(limit);
  }
  Json(json!({
    "latestSeq": latest_seq,
    "hasMore": has_more,
    "events": events,
  }))
  .into_response()
}

#[derive(Deserialize)]
struct WsQuery {
  token: Option<String>,
}

async fn ws_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Query(query): Query<WsQuery>,
  ws: WebSocketUpgrade,
) -> Response {
  let authed = match authenticate_request(&state, &headers, query.token.as_deref()) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  ws.on_upgrade(move |socket| handle_ws_socket(state, authed, socket))
}

async fn handle_ws_socket(state: Arc<AppState>, authed: AuthedDevice, socket: WebSocket) {
  let conn_id = state.next_conn_id.fetch_add(1, Ordering::SeqCst);
  let (tx, mut rx) = mpsc::unbounded_channel::<WsOutbound>();

  if let Ok(mut clients) = state.ws_clients.lock() {
    clients.entry(authed.user_id.clone()).or_default().push(WsClientHandle {
      conn_id,
      device_id: authed.device_id.clone(),
      tx: tx.clone(),
    });
  }

  let (latest_seq, snapshot_revision) = state
    .db
    .lock()
    .ok()
    .map(|conn| {
      let seq: i64 = conn
        .query_row(
          "SELECT COALESCE(MAX(seq), 0) FROM events WHERE user_id = ?1",
          params![authed.user_id],
          |r| r.get(0),
        )
        .unwrap_or(0);
      let rev: i64 = conn
        .query_row(
          "SELECT revision FROM snapshots WHERE user_id = ?1",
          params![authed.user_id],
          |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or(0);
      (seq, rev)
    })
    .unwrap_or((0, 0));

  let welcome = json!({
    "type": "welcome",
    "deviceId": authed.device_id,
    "latestSeq": latest_seq,
    "snapshotRevision": snapshot_revision,
  })
  .to_string();
  let _ = tx.send(WsOutbound::Text(welcome));

  let (mut ws_tx, mut ws_rx) = socket.split();
  let write_task = tokio::spawn(async move {
    while let Some(item) = rx.recv().await {
      match item {
        WsOutbound::Text(txt) => {
          if ws_tx.send(Message::Text(txt)).await.is_err() {
            break;
          }
        }
        WsOutbound::Close => {
          let _ = ws_tx.send(Message::Close(None)).await;
          break;
        }
      }
    }
  });

  loop {
    // Re-check entitlement at least once a minute so trial expiry or an
    // admin disable also cuts already-connected sockets.
    let next = tokio::time::timeout(Duration::from_secs(60), ws_rx.next()).await;
    let still_entitled = state
      .db
      .lock()
      .ok()
      .and_then(|conn| load_entitlement(&conn, &state, &authed.user_id))
      .map(|ent| !ent.disabled && !ent.trial_expired())
      .unwrap_or(false);
    if !still_entitled {
      break;
    }
    let msg = match next {
      Ok(Some(Ok(msg))) => msg,
      Ok(_) => break,
      Err(_) => continue,
    };
    match msg {
      Message::Text(txt) => {
        if let Ok(val) = serde_json::from_str::<Value>(&txt) {
          if val.get("type").and_then(|v| v.as_str()) == Some("ping") {
            let pong = json!({ "type": "pong", "ts": now_ms() }).to_string();
            let _ = tx.send(WsOutbound::Text(pong));
          }
        }
      }
      Message::Ping(data) => {
        let _ = data;
      }
      Message::Close(_) => break,
      _ => {}
    }
  }

  write_task.abort();
  if let Ok(mut clients) = state.ws_clients.lock() {
    if let Some(list) = clients.get_mut(&authed.user_id) {
      list.retain(|c| c.conn_id != conn_id);
      if list.is_empty() {
        clients.remove(&authed.user_id);
      }
    }
  }
}

fn validate_blob_sha256(raw: &str) -> Result<String, Response> {
  let clean = raw.trim().to_ascii_lowercase();
  if clean.len() != 64 || !clean.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_sha256",
      "Blob 标识必须为 64 位小写十六进制 SHA-256",
    ));
  }
  Ok(clean)
}

fn blob_path_for(blobs_dir: &StdPath, user_id: &str, sha256: &str) -> PathBuf {
  let safe_user = user_id
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    .collect::<String>();
  blobs_dir.join(safe_user).join(sha256)
}

async fn head_blob_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(sha256): Path<String>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let hash = match validate_blob_sha256(&sha256) {
    Ok(h) => h,
    Err(resp) => return resp,
  };
  let path = blob_path_for(&state.blobs_dir, &authed.user_id, &hash);
  if path.exists() {
    StatusCode::OK.into_response()
  } else {
    StatusCode::NOT_FOUND.into_response()
  }
}

async fn put_blob_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(sha256): Path<String>,
  body: Bytes,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let hash = match validate_blob_sha256(&sha256) {
    Ok(h) => h,
    Err(resp) => return resp,
  };
  if body.is_empty() {
    return json_error(StatusCode::BAD_REQUEST, "empty_blob", "Blob 内容不能为空");
  }
  if body.len() > state.config.max_blob_bytes {
    return json_error(StatusCode::PAYLOAD_TOO_LARGE, "blob_too_large", "Blob 超出体积限制");
  }
  let actual = sha256_hex(&body);
  if actual != hash {
    return json_error(StatusCode::BAD_REQUEST, "sha256_mismatch", "内容 SHA-256 与路径不一致");
  }
  let path = blob_path_for(&state.blobs_dir, &authed.user_id, &hash);
  if let Some(parent) = path.parent() {
    if tokio::fs::create_dir_all(parent).await.is_err() {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "fs_mkdir", "创建 Blob 目录失败");
    }
  }
  if !path.exists() {
    let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    if tokio::fs::write(&tmp, &body).await.is_err() {
      let _ = tokio::fs::remove_file(&tmp).await;
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "fs_write", "写入 Blob 失败");
    }
    if tokio::fs::rename(&tmp, &path).await.is_err() {
      let _ = tokio::fs::remove_file(&tmp).await;
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "fs_rename", "保存 Blob 失败");
    }
  }
  if let Ok(conn) = state.db.lock() {
    let _ = conn.execute(
      "INSERT OR IGNORE INTO blobs (user_id, sha256, size_bytes, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
      params![authed.user_id, hash, body.len() as i64, now_ms() as i64],
    );
  }
  Json(json!({ "ok": true, "sha256": hash, "sizeBytes": body.len() })).into_response()
}

async fn get_blob_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(sha256): Path<String>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let hash = match validate_blob_sha256(&sha256) {
    Ok(h) => h,
    Err(resp) => return resp,
  };
  let path = blob_path_for(&state.blobs_dir, &authed.user_id, &hash);
  let Ok(bytes) = tokio::fs::read(&path).await else {
    return json_error(StatusCode::NOT_FOUND, "blob_not_found", "未找到目标 Blob");
  };
  ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response()
}

// ---------------------------------------------------------------------------
// Commerce: trial / buyout entitlement, settings, epay, admin panel.
// Personal first_only instances are protected two ways: pre-commerce users
// are grandfathered to buyout at migration time, and the first user of a
// first_only server is dynamically exempt from entitlement checks.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Entitlement {
  plan: String,
  trial_expires_at_ms: Option<i64>,
  paid_at_ms: Option<i64>,
  disabled: bool,
  exempt: bool,
}

impl Entitlement {
  fn effective_plan(&self) -> &str {
    if self.exempt || self.plan == "buyout" {
      "buyout"
    } else {
      "trial"
    }
  }

  fn trial_expired(&self) -> bool {
    if self.exempt || self.plan == "buyout" {
      return false;
    }
    match self.trial_expires_at_ms {
      Some(exp) => exp <= now_ms() as i64,
      None => true,
    }
  }

  fn status(&self) -> &'static str {
    if self.disabled {
      "disabled"
    } else if self.effective_plan() == "buyout" {
      "buyout"
    } else if self.trial_expired() {
      "trial_expired"
    } else {
      "trial"
    }
  }
}

fn add_entitlement_fields(body: &mut Value, ent: &Entitlement) {
  if let Some(obj) = body.as_object_mut() {
    obj.insert("plan".to_string(), json!(ent.plan));
    obj.insert("effectivePlan".to_string(), json!(ent.effective_plan()));
    // Only the Ms-suffixed names: shipping both trialExpiresAt and
    // trialExpiresAtMs makes the client's serde alias reject the body
    // as a duplicate field (register/login parse failure).
    obj.insert(
      "trialExpiresAtMs".to_string(),
      json!(ent.trial_expires_at_ms),
    );
    obj.insert("paidAtMs".to_string(), json!(ent.paid_at_ms));
    obj.insert("disabled".to_string(), json!(ent.disabled));
    obj.insert("exempt".to_string(), json!(ent.exempt));
    obj.insert("restricted".to_string(), json!(ent.trial_expired()));
    obj.insert("entitlementStatus".to_string(), json!(ent.status()));
  }
}

fn entitlement_error(status: StatusCode, code: &str, message: &str, ent: &Entitlement) -> Response {
  let mut body = json!({ "error": code, "message": message });
  add_entitlement_fields(&mut body, ent);
  (status, Json(body)).into_response()
}

fn account_disabled_error(ent: &Entitlement) -> Response {
  entitlement_error(
    StatusCode::FORBIDDEN,
    "account_disabled",
    "账号已被禁用，请联系管理员",
    ent,
  )
}

/// Gate for sync-class endpoints (snapshot/events/ws/blobs/devices).
/// Profile, avatar, logout and pay endpoints stay usable while restricted.
fn require_entitlement(authed: &AuthedDevice) -> Result<(), Response> {
  if authed.entitlement.trial_expired() {
    return Err(entitlement_error(
      StatusCode::FORBIDDEN,
      "trial_expired",
      "试用已到期，买断后可继续同步；当前仅可查看账号与完成支付",
      &authed.entitlement,
    ));
  }
  Ok(())
}

fn load_entitlement(conn: &Connection, state: &AppState, user_id: &str) -> Option<Entitlement> {
  conn
    .query_row(
      r#"
      SELECT plan, trial_expires_at_ms, paid_at_ms, disabled,
             (id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1))
      FROM users WHERE id = ?1
      "#,
      params![user_id],
      |r| {
        Ok((
          r.get::<_, String>(0)?,
          r.get::<_, Option<i64>>(1)?,
          r.get::<_, Option<i64>>(2)?,
          r.get::<_, i64>(3)?,
          r.get::<_, i64>(4)?,
        ))
      },
    )
    .optional()
    .ok()
    .flatten()
    .map(|(plan, trial_expires_at_ms, paid_at_ms, disabled, is_first)| Entitlement {
      plan,
      trial_expires_at_ms,
      paid_at_ms,
      disabled: disabled != 0,
      exempt: state.config.allow_register == RegisterMode::FirstOnly && is_first != 0,
    })
}

// ----- settings (key-value) -----

const PAY_METHODS: [(&str, &str); 4] = [
  ("wxpay", "微信支付"),
  ("alipay", "支付宝"),
  ("ecny", "数字人民币"),
  ("usdt", "USDT"),
];

fn pay_method_label(method: &str) -> &'static str {
  PAY_METHODS
    .iter()
    .find(|(m, _)| *m == method)
    .map(|(_, label)| *label)
    .unwrap_or("在线支付")
}

fn default_pay_methods() -> Value {
  json!({
    "wxpay": { "enabled": true, "type": "wxpay" },
    "alipay": { "enabled": true, "type": "alipay" },
    "ecny": { "enabled": true, "type": "" },
    "usdt": { "enabled": true, "type": "" },
  })
}

fn seed_default_settings(conn: &Connection) -> Result<(), rusqlite::Error> {
  let ts = now_ms() as i64;
  for (key, value) in [
    ("trial_days", "1".to_string()),
    ("price_cents", "9900".to_string()),
    ("epay_api_url", String::new()),
    ("epay_pid", String::new()),
    ("epay_key", String::new()),
    ("pay_methods", default_pay_methods().to_string()),
    ("download_url", String::new()),
    ("download_url_android", String::new()),
    ("download_url_windows", String::new()),
    ("download_url_macos", String::new()),
    ("admin_password_hash", String::new()),
    ("latest_version", String::new()),
    ("update_changelog", String::new()),
    ("force_update", "0".to_string()),
    ("smtp_host", String::new()),
    ("smtp_port", "465".to_string()),
    ("smtp_username", String::new()),
    ("smtp_password_enc", String::new()),
    ("smtp_from", String::new()),
    ("smtp_security", "ssl".to_string()),
  ] {
    conn.execute(
      "INSERT OR IGNORE INTO settings (key, value, updated_at_ms) VALUES (?1, ?2, ?3)",
      params![key, value, ts],
    )?;
  }
  Ok(())
}

fn get_setting(conn: &Connection, key: &str) -> Option<String> {
  conn
    .query_row(
      "SELECT value FROM settings WHERE key = ?1",
      params![key],
      |r| r.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<(), rusqlite::Error> {
  conn.execute(
    r#"
    INSERT INTO settings (key, value, updated_at_ms) VALUES (?1, ?2, ?3)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_ms = excluded.updated_at_ms
    "#,
    params![key, value, now_ms() as i64],
  )?;
  Ok(())
}

struct CommerceSettings {
  trial_days: i64,
  price_cents: i64,
  epay_api_url: String,
  epay_pid: String,
  epay_key: String,
  pay_methods: Value,
  download_url: String,
  download_url_android: String,
  download_url_windows: String,
  download_url_macos: String,
  latest_version: String,
  update_changelog: String,
  force_update: bool,
}

impl CommerceSettings {
  /// Per-platform download link; falls back to the legacy single
  /// download_url so old admin configs keep working.
  fn download_url_android(&self) -> &str {
    let v = self.download_url_android.trim();
    if v.is_empty() { self.download_url.trim() } else { v }
  }

  fn download_url_windows(&self) -> &str {
    let v = self.download_url_windows.trim();
    if v.is_empty() { self.download_url.trim() } else { v }
  }

  /// No legacy fallback: until a Mac build is published the link stays
  /// empty so the landing page shows "下载即将开放" for Mac.
  fn download_url_macos(&self) -> &str {
    self.download_url_macos.trim()
  }

  fn epay_configured(&self) -> bool {
    !self.epay_api_url.trim().is_empty()
      && !self.epay_pid.trim().is_empty()
      && !self.epay_key.trim().is_empty()
  }

  /// (enabled, epay type) for a method key.
  fn method_config(&self, method: &str) -> (bool, String) {
    let entry = self.pay_methods.get(method);
    let enabled = entry
      .and_then(|e| e.get("enabled"))
      .and_then(|v| v.as_bool())
      .unwrap_or(false);
    let epay_type = entry
      .and_then(|e| e.get("type"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    (enabled, epay_type)
  }

  /// Methods checked in admin (for display, regardless of Epay type filled).
  fn display_methods(&self) -> Vec<&'static str> {
    PAY_METHODS
      .iter()
      .map(|(m, _)| *m)
      .filter(|m| self.method_config(m).0)
      .collect()
  }

  fn available_methods(&self) -> Vec<&'static str> {
    PAY_METHODS
      .iter()
      .map(|(m, _)| *m)
      .filter(|m| {
        let (enabled, epay_type) = self.method_config(m);
        enabled && !epay_type.is_empty()
      })
      .collect()
  }
}

fn load_settings(conn: &Connection) -> CommerceSettings {
  let trial_days = get_setting(conn, "trial_days")
    .and_then(|v| v.trim().parse::<i64>().ok())
    .filter(|d| (0..=3650).contains(d))
    .unwrap_or(1);
  let price_cents = get_setting(conn, "price_cents")
    .and_then(|v| v.trim().parse::<i64>().ok())
    .filter(|c| *c > 0)
    .unwrap_or(9900);
  let pay_methods = get_setting(conn, "pay_methods")
    .and_then(|v| serde_json::from_str::<Value>(&v).ok())
    .filter(|v| v.is_object())
    .unwrap_or_else(default_pay_methods);
  CommerceSettings {
    trial_days,
    price_cents,
    epay_api_url: get_setting(conn, "epay_api_url").unwrap_or_default(),
    epay_pid: get_setting(conn, "epay_pid").unwrap_or_default(),
    epay_key: get_setting(conn, "epay_key").unwrap_or_default(),
    pay_methods,
    download_url: get_setting(conn, "download_url").unwrap_or_default(),
    download_url_android: get_setting(conn, "download_url_android").unwrap_or_default(),
    download_url_windows: get_setting(conn, "download_url_windows").unwrap_or_default(),
    download_url_macos: get_setting(conn, "download_url_macos").unwrap_or_default(),
    latest_version: get_setting(conn, "latest_version").unwrap_or_default(),
    update_changelog: get_setting(conn, "update_changelog").unwrap_or_default(),
    force_update: matches!(
      get_setting(conn, "force_update").as_deref().map(str::trim),
      Some("1") | Some("true")
    ),
  }
}

// ----- MD5 (epay signing; implemented locally to avoid a new dependency) -----

pub fn md5_hex(input: &[u8]) -> String {
  const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
  ];
  let mut a0: u32 = 0x67452301;
  let mut b0: u32 = 0xefcdab89;
  let mut c0: u32 = 0x98badcfe;
  let mut d0: u32 = 0x10325476;
  let bit_len = (input.len() as u64).wrapping_mul(8);
  let mut msg = input.to_vec();
  msg.push(0x80);
  while msg.len() % 64 != 56 {
    msg.push(0);
  }
  msg.extend_from_slice(&bit_len.to_le_bytes());
  for chunk in msg.chunks_exact(64) {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
      *word = u32::from_le_bytes([
        chunk[i * 4],
        chunk[i * 4 + 1],
        chunk[i * 4 + 2],
        chunk[i * 4 + 3],
      ]);
    }
    let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
    for i in 0..64 {
      let (f, g) = match i / 16 {
        0 => ((b & c) | (!b & d), i),
        1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
        2 => (b ^ c ^ d, (3 * i + 5) % 16),
        _ => (c ^ (b | !d), (7 * i) % 16),
      };
      let tmp = f
        .wrapping_add(a)
        .wrapping_add(K[i])
        .wrapping_add(m[g]);
      a = d;
      d = c;
      c = b;
      b = b.wrapping_add(tmp.rotate_left(S[i]));
    }
    a0 = a0.wrapping_add(a);
    b0 = b0.wrapping_add(b);
    c0 = c0.wrapping_add(c);
    d0 = d0.wrapping_add(d);
  }
  let mut hex = String::with_capacity(32);
  for word in [a0, b0, c0, d0] {
    for byte in word.to_le_bytes() {
      use std::fmt::Write as _;
      let _ = write!(&mut hex, "{byte:02x}");
    }
  }
  hex
}

/// Epay (易支付) generic MD5 signing: sort params by key (excluding
/// sign/sign_type and empty values), join `k=v` with `&`, append the
/// merchant key directly, MD5 hex lowercase.
pub fn epay_sign(params: &[(String, String)], key: &str) -> String {
  let mut pairs: Vec<(&str, &str)> = params
    .iter()
    .map(|(k, v)| (k.as_str(), v.as_str()))
    .filter(|(k, v)| *k != "sign" && *k != "sign_type" && !v.is_empty())
    .collect();
  pairs.sort_by(|a, b| a.0.cmp(b.0));
  let mut joined = pairs
    .iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect::<Vec<_>>()
    .join("&");
  joined.push_str(key);
  md5_hex(joined.as_bytes())
}

fn epay_verify(params: &[(String, String)], key: &str) -> bool {
  let Some(sign) = params
    .iter()
    .find(|(k, _)| k == "sign")
    .map(|(_, v)| v.trim().to_ascii_lowercase())
  else {
    return false;
  };
  if sign.is_empty() || key.is_empty() {
    return false;
  }
  constant_time_eq(epay_sign(params, key).as_bytes(), sign.as_bytes())
}

fn url_encode(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for b in raw.bytes() {
    match b {
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
        out.push(b as char)
      }
      _ => {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "%{b:02X}");
      }
    }
  }
  out
}

fn url_decode(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'+' => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < bytes.len() => {
        let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
        match u8::from_str_radix(hex, 16) {
          Ok(v) => {
            out.push(v);
            i += 3;
          }
          Err(_) => {
            out.push(bytes[i]);
            i += 1;
          }
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  String::from_utf8_lossy(&out).into_owned()
}

fn parse_form_params(raw: &str) -> Vec<(String, String)> {
  raw
    .split('&')
    .filter(|part| !part.is_empty())
    .map(|part| match part.split_once('=') {
      Some((k, v)) => (url_decode(k), url_decode(v)),
      None => (url_decode(part), String::new()),
    })
    .collect()
}

fn param_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
  params
    .iter()
    .find(|(k, _)| k == key)
    .map(|(_, v)| v.as_str())
}

fn format_money(cents: i64) -> String {
  format!("{}.{:02}", cents / 100, (cents % 100).abs())
}

fn parse_money_to_cents(raw: &str) -> Option<i64> {
  let clean = raw.trim();
  if clean.is_empty() || clean.starts_with('-') || clean.starts_with('+') {
    return None;
  }
  let (yuan, frac) = match clean.split_once('.') {
    Some((y, f)) => (y, f),
    None => (clean, ""),
  };
  if yuan.is_empty()
    || !yuan.bytes().all(|b| b.is_ascii_digit())
    || frac.len() > 2
    || !frac.bytes().all(|b| b.is_ascii_digit())
  {
    return None;
  }
  let yuan: i64 = yuan.parse().ok()?;
  let frac_cents: i64 = match frac.len() {
    0 => 0,
    1 => frac.parse::<i64>().ok()? * 10,
    _ => frac.parse().ok()?,
  };
  yuan.checked_mul(100)?.checked_add(frac_cents)
}

/// A Host value we are willing to embed into signed epay notify/return
/// URLs: hostname/IPv4 with optional port, or bracketed IPv6 with
/// optional port. Anything else (path/query/userinfo injection) is
/// rejected so an authenticated caller cannot steer the gateway's
/// callback to an arbitrary URL path.
fn valid_host_header(host: &str) -> bool {
  if host.is_empty() || host.len() > 255 {
    return false;
  }
  let (name, port) = if let Some(rest) = host.strip_prefix('[') {
    match rest.split_once(']') {
      Some((ip, "")) => (ip, None),
      Some((ip, p)) => match p.strip_prefix(':') {
        Some(port) => (ip, Some(port)),
        None => return false,
      },
      None => return false,
    }
  } else {
    match host.rsplit_once(':') {
      Some((name, port)) if !name.contains(':') => (name, Some(port)),
      _ => (host, None),
    }
  };
  if let Some(port) = port {
    if port.is_empty()
      || port.len() > 5
      || !port.bytes().all(|b| b.is_ascii_digit())
      || port.parse::<u32>().map(|p| p > 65535).unwrap_or(true)
    {
      return false;
    }
  }
  if name.is_empty()
    || name.starts_with(['.', '-'])
    || name.ends_with(['.', '-'])
    || name.contains("..")
  {
    return false;
  }
  name
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn public_base_url(state: &AppState, headers: &HeaderMap) -> String {
  if let Some(base) = &state.config.public_base_url {
    return base.clone();
  }
  let proto = headers
    .get("x-forwarded-proto")
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.split(',').next())
    .map(str::trim)
    .filter(|p| *p == "http" || *p == "https")
    .unwrap_or("http");
  let host = headers
    .get(header::HOST)
    .and_then(|v| v.to_str().ok())
    .map(str::trim)
    .filter(|h| valid_host_header(h))
    .unwrap_or("localhost");
  format!("{proto}://{host}")
}

// ----- orders / epay handlers -----

struct OrderRow {
  id: String,
  out_trade_no: String,
  /// None after the account was deleted (order anonymized).
  user_id: Option<String>,
  username: Option<String>,
  amount_cents: i64,
  method: String,
  epay_type: String,
  status: String,
  trade_no: Option<String>,
  created_at_ms: i64,
  paid_at_ms: Option<i64>,
}

fn order_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrderRow> {
  Ok(OrderRow {
    id: r.get(0)?,
    out_trade_no: r.get(1)?,
    user_id: r.get(2)?,
    username: r.get(3)?,
    amount_cents: r.get(4)?,
    method: r.get(5)?,
    epay_type: r.get(6)?,
    status: r.get(7)?,
    trade_no: r.get(8)?,
    created_at_ms: r.get(9)?,
    paid_at_ms: r.get(10)?,
  })
}

const ORDER_SELECT: &str = r#"
  SELECT o.id, o.out_trade_no, o.user_id, u.username, o.amount_cents, o.method,
         o.epay_type, o.status, o.trade_no, o.created_at_ms, o.paid_at_ms
  FROM orders o LEFT JOIN users u ON u.id = o.user_id
"#;

fn order_json(order: &OrderRow) -> Value {
  json!({
    "orderId": order.id,
    "id": order.id,
    "outTradeNo": order.out_trade_no,
    "userId": order.user_id,
    "username": order.username,
    "amountCents": order.amount_cents,
    "money": format_money(order.amount_cents),
    "method": order.method,
    "methodLabel": pay_method_label(&order.method),
    "status": order.status,
    "tradeNo": order.trade_no,
    "createdAtMs": order.created_at_ms,
    "paidAt": order.paid_at_ms,
    "paidAtMs": order.paid_at_ms,
  })
}

/// Mark an order paid and activate buyout. Idempotent: returns Ok(true)
/// only for the first activation; repeat calls keep the original paid_at.
fn activate_order(
  conn: &mut Connection,
  order_id: &str,
  trade_no: Option<&str>,
  notify_raw: Option<&str>,
) -> Result<bool, String> {
  let tx = conn.transaction().map_err(|e| e.to_string())?;
  let row: Option<(Option<String>, String)> = tx
    .query_row(
      "SELECT user_id, status FROM orders WHERE id = ?1",
      params![order_id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(|e| e.to_string())?;
  let Some((user_id, status)) = row else {
    return Err("order_not_found".to_string());
  };
  if status == "paid" {
    return Ok(false);
  }
  let ts = now_ms() as i64;
  tx.execute(
    "UPDATE orders SET status = 'paid', paid_at_ms = ?1, trade_no = COALESCE(?2, trade_no), notify_raw = COALESCE(?3, notify_raw) WHERE id = ?4",
    params![ts, trade_no, notify_raw, order_id],
  )
  .map_err(|e| e.to_string())?;
  // user_id is None for anonymized orders (account deleted): record the
  // payment on the order only, there is no account left to activate.
  if let Some(user_id) = &user_id {
    tx.execute(
      "UPDATE users SET plan = 'buyout', paid_at_ms = COALESCE(paid_at_ms, ?1) WHERE id = ?2",
      params![ts, user_id],
    )
    .map_err(|e| e.to_string())?;
    // Other still-pending orders are superseded by this activation. A late
    // gateway notify for one of them can still flip it to paid (the user did
    // pay); refunds for double payment stay a manual admin matter.
    let _ = tx.execute(
      "UPDATE orders SET status = 'closed' WHERE user_id = ?1 AND status = 'pending' AND id <> ?2",
      params![user_id, order_id],
    );
  }
  tx.commit().map_err(|e| e.to_string())?;
  Ok(true)
}

async fn pay_config_handler(State(state): State<Arc<AppState>>) -> Response {
  let settings = match state.db.lock() {
    Ok(conn) => load_settings(&conn),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let methods: Vec<Value> = settings
    .available_methods()
    .iter()
    .map(|m| json!({ "method": m, "label": pay_method_label(m) }))
    .collect();
  let enabled_methods: Vec<&str> = settings.available_methods();
  Json(json!({
    "priceCents": settings.price_cents,
    "money": format_money(settings.price_cents),
    "priceYuan": format_money(settings.price_cents),
    "currency": "CNY",
    "trialDays": settings.trial_days,
    "payReady": settings.epay_configured() && !methods.is_empty(),
    "downloadUrl": if settings.download_url.trim().is_empty() {
      if settings.download_url_android().is_empty() { settings.download_url_windows() } else { settings.download_url_android() }
    } else { settings.download_url.trim() },
    "downloadUrlAndroid": settings.download_url_android(),
    "downloadUrlWindows": settings.download_url_windows(),
    "downloadUrlMacos": settings.download_url_macos(),
    "methods": methods,
    "enabledMethods": enabled_methods,
    "displayMethods": settings.display_methods(),
  }))
  .into_response()
}

/// Public app-update info for the client update check and the landing
/// page. Empty latestVersion/download links mean "no update published".
/// Field names are camelCase only: returning snake_case twins breaks
/// clients whose serde struct aliases both names to one field
/// (duplicate-field parse error).
async fn app_version_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  let settings = match state.db.lock() {
    Ok(conn) => load_settings(&conn),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  // Old clients only read downloadUrl: pick their platform by UA.
  let ua = headers
    .get(axum::http::header::USER_AGENT)
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_ascii_lowercase();
  let download_url = if ua.contains("android") {
    settings.download_url_android()
  } else if ua.contains("windows") {
    settings.download_url_windows()
  } else if ua.contains("macintosh") && !settings.download_url_macos().is_empty() {
    settings.download_url_macos()
  } else if !settings.download_url.trim().is_empty() {
    settings.download_url.trim()
  } else if !settings.download_url_android().is_empty() {
    settings.download_url_android()
  } else {
    settings.download_url_windows()
  };
  Json(json!({
    "latestVersion": settings.latest_version.trim(),
    "downloadUrl": download_url,
    "downloadUrlAndroid": settings.download_url_android(),
    "downloadUrlWindows": settings.download_url_windows(),
    "downloadUrlMacos": settings.download_url_macos(),
    "changelog": settings.update_changelog.trim(),
    "forceUpdate": settings.force_update,
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOrderReq {
  method: Option<String>,
  pay_method: Option<String>,
}

async fn create_order_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<CreateOrderReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  // Restricted (trial-expired) users may pay; buyout users may not re-pay.
  if authed.entitlement.effective_plan() == "buyout" {
    return entitlement_error(
      StatusCode::CONFLICT,
      "already_buyout",
      "账号已是买断版，无需重复支付",
      &authed.entitlement,
    );
  }
  let method = req
    .method
    .or(req.pay_method)
    .unwrap_or_default()
    .trim()
    .to_ascii_lowercase();
  if !PAY_METHODS.iter().any(|(m, _)| *m == method) {
    return json_error(
      StatusCode::BAD_REQUEST,
      "invalid_pay_method",
      "支付方式无效（wxpay/alipay/ecny/usdt）",
    );
  }
  let settings = match state.db.lock() {
    Ok(conn) => load_settings(&conn),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let (enabled, epay_type) = settings.method_config(&method);
  if !enabled || epay_type.is_empty() {
    return json_error(
      StatusCode::BAD_REQUEST,
      "pay_method_unavailable",
      "该支付方式未启用",
    );
  }
  if !settings.epay_configured() {
    return json_error(
      StatusCode::SERVICE_UNAVAILABLE,
      "epay_not_configured",
      "支付通道尚未配置，请联系管理员",
    );
  }

  let order_id = Uuid::new_v4().to_string();
  let ts = now_ms() as i64;
  let out_trade_no = format!(
    "SO{}{}",
    ts,
    &Uuid::new_v4().simple().to_string()[..12]
  );
  {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    if conn
      .execute(
        "INSERT INTO orders (id, out_trade_no, user_id, amount_cents, method, epay_type, status, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
        params![order_id, out_trade_no, authed.user_id, settings.price_cents, method, epay_type, ts],
      )
      .is_err()
    {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_insert", "创建订单失败");
    }
  }

  let base = public_base_url(&state, &headers);
  let money = format_money(settings.price_cents);
  let params: Vec<(String, String)> = vec![
    ("pid".to_string(), settings.epay_pid.trim().to_string()),
    ("type".to_string(), epay_type.clone()),
    ("out_trade_no".to_string(), out_trade_no.clone()),
    ("notify_url".to_string(), format!("{base}/v1/pay/notify")),
    ("return_url".to_string(), format!("{base}/v1/pay/return")),
    ("name".to_string(), "智能组织引擎买断版".to_string()),
    ("money".to_string(), money.clone()),
  ];
  let sign = epay_sign(&params, settings.epay_key.trim());
  let api_url = settings.epay_api_url.trim().trim_end_matches('/');
  let submit_url = if api_url.ends_with("submit.php") {
    api_url.to_string()
  } else {
    format!("{api_url}/submit.php")
  };
  let mut query_parts: Vec<String> = params
    .iter()
    .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
    .collect();
  query_parts.push(format!("sign={sign}"));
  query_parts.push("sign_type=MD5".to_string());
  let pay_url = format!("{submit_url}?{}", query_parts.join("&"));

  let mut body = json!({
    "orderId": order_id,
    "id": order_id,
    "outTradeNo": out_trade_no,
    "method": method,
    "methodLabel": pay_method_label(&method),
    "amountCents": settings.price_cents,
    "money": money,
    "status": "pending",
    "payUrl": pay_url,
    "createdAtMs": ts,
  });
  add_entitlement_fields(&mut body, &authed.entitlement);
  Json(body).into_response()
}

async fn get_order_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let order: Option<OrderRow> = conn
    .query_row(
      &format!("{ORDER_SELECT} WHERE (o.id = ?1 OR o.out_trade_no = ?1) AND o.user_id = ?2"),
      params![id.trim(), authed.user_id],
      order_from_row,
    )
    .optional()
    .ok()
    .flatten();
  let Some(order) = order else {
    return json_error(StatusCode::NOT_FOUND, "order_not_found", "订单不存在");
  };
  let mut body = order_json(&order);
  if let Some(ent) = load_entitlement(&conn, &state, &authed.user_id) {
    add_entitlement_fields(&mut body, &ent);
    // Entitlement fields carry the user's paidAt; restore the order's own.
    body["userPaidAt"] = json!(ent.paid_at_ms);
    body["paidAt"] = json!(order.paid_at_ms);
    body["paidAtMs"] = json!(order.paid_at_ms);
  }
  Json(body).into_response()
}

/// Verify an epay callback and activate on success. Returns true when the
/// order is (now or already) paid. Amount, pid, type and signature are all
/// checked; repeat notifications are idempotent.
fn process_epay_notify(state: &AppState, params: &[(String, String)]) -> bool {
  // Reject duplicate keys outright: signing covers every entry while
  // param_get reads the first, and empty values are excluded from the
  // signature, so duplicates are only ever an ambiguity attack.
  let mut seen: HashSet<&str> = HashSet::new();
  if params.iter().any(|(k, _)| !seen.insert(k.as_str())) {
    return false;
  }
  if let Some(sign_type) = param_get(params, "sign_type") {
    if !sign_type.trim().eq_ignore_ascii_case("MD5") {
      return false;
    }
  }
  let Some(out_trade_no) = param_get(params, "out_trade_no").map(str::trim) else {
    return false;
  };
  if param_get(params, "trade_status").map(str::trim) != Some("TRADE_SUCCESS") {
    return false;
  }
  let mut conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return false,
  };
  let settings = load_settings(&conn);
  if !settings.epay_configured() || !epay_verify(params, settings.epay_key.trim()) {
    return false;
  }
  if param_get(params, "pid").map(str::trim) != Some(settings.epay_pid.trim()) {
    return false;
  }
  let order: Option<OrderRow> = conn
    .query_row(
      &format!("{ORDER_SELECT} WHERE o.out_trade_no = ?1"),
      params![out_trade_no],
      order_from_row,
    )
    .optional()
    .ok()
    .flatten();
  let Some(order) = order else {
    return false;
  };
  let raw = params
    .iter()
    .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
    .collect::<Vec<_>>()
    .join("&");
  let money_ok = param_get(params, "money")
    .and_then(parse_money_to_cents)
    .map(|cents| cents == order.amount_cents)
    .unwrap_or(false);
  let type_ok = param_get(params, "type")
    .map(|t| t.trim() == order.epay_type)
    .unwrap_or(false);
  if !money_ok || !type_ok {
    let _ = conn.execute(
      "UPDATE orders SET notify_raw = ?1 WHERE id = ?2",
      params![raw, order.id],
    );
    return false;
  }
  // Idempotent ack only after amount/type match, so a mismatched payment
  // is never acknowledged as success just because the order is paid.
  if order.status == "paid" {
    return true;
  }
  let trade_no = param_get(params, "trade_no").map(str::trim);
  activate_order(&mut conn, &order.id, trade_no, Some(&raw)).is_ok()
}

fn collect_callback_params(query: &HashMap<String, String>, body: &Bytes) -> Vec<(String, String)> {
  let mut params: Vec<(String, String)> = query
    .iter()
    .map(|(k, v)| (k.clone(), v.clone()))
    .collect();
  if !body.is_empty() {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    // Merge body params into query params. An identical key+value pair
    // (gateway mirroring params in both) is deduplicated, but a repeated
    // key with a *different* value is kept so process_epay_notify can
    // reject the ambiguous callback instead of silently picking one.
    let mut push_param = |k: String, v: String| {
      if !params.iter().any(|(pk, pv)| *pk == k && *pv == v) {
        params.push((k, v));
      }
    };
    if trimmed.starts_with('{') {
      if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        for (k, v) in map {
          let value = match v {
            Value::String(s) => s,
            other => other.to_string(),
          };
          push_param(k, value);
        }
      }
    } else {
      for (k, v) in parse_form_params(trimmed) {
        push_param(k, v);
      }
    }
  }
  params
}

async fn pay_notify_handler(
  State(state): State<Arc<AppState>>,
  Query(query): Query<HashMap<String, String>>,
  body: Bytes,
) -> Response {
  let params = collect_callback_params(&query, &body);
  let ok = process_epay_notify(&state, &params);
  (
    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
    if ok { "success" } else { "fail" },
  )
    .into_response()
}

async fn pay_return_handler(
  State(state): State<Arc<AppState>>,
  Query(query): Query<HashMap<String, String>>,
) -> Response {
  // Some gateways only hit return_url; run the same verified activation
  // when signed params are present, then show a static completion page.
  let params: Vec<(String, String)> = query.into_iter().collect();
  if param_get(&params, "sign").is_some() {
    let _ = process_epay_notify(&state, &params);
  }
  (
    HTML_SECURITY_HEADERS,
    "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
     <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
     <title>支付完成</title></head>\
     <body style=\"font-family:system-ui;background:#0b0e14;color:#e6e9f0;display:grid;place-items:center;min-height:100vh;margin:0\">\
     <div style=\"text-align:center;padding:24px\"><h1 style=\"font-size:20px\">支付流程已完成</h1>\
     <p style=\"color:#9aa3b2\">请返回智能组织引擎查看买断状态，如未生效请稍等片刻后刷新。</p>\
     <p style=\"color:#9aa3b2\">Payment complete. Return to Smart Organization Engine to check your lifetime status; if it has not taken effect yet, wait a moment and refresh.</p></div>\
     </body></html>",
  )
    .into_response()
}

const HTML_SECURITY_HEADERS: [(header::HeaderName, &str); 6] = [
  (header::CONTENT_TYPE, "text/html; charset=utf-8"),
  (header::X_FRAME_OPTIONS, "DENY"),
  (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
  (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
  (header::REFERRER_POLICY, "no-referrer"),
  (header::CACHE_CONTROL, "no-store"),
];

// ----- admin panel -----

impl AppState {
  fn disconnect_user(&self, user_id: &str) {
    let targets: Vec<mpsc::UnboundedSender<WsOutbound>> = {
      let guard = match self.ws_clients.lock() {
        Ok(g) => g,
        Err(_) => return,
      };
      guard
        .get(user_id)
        .map(|list| list.iter().map(|c| c.tx.clone()).collect())
        .unwrap_or_default()
    };
    for tx in targets {
      let _ = tx.send(WsOutbound::Close);
    }
  }

  /// Cut live sockets when an admin action left the user restricted
  /// (revoke / trial shortened past expiry), instead of waiting for the
  /// socket loop's periodic re-check. Exempt users stay connected.
  fn disconnect_user_if_restricted(&self, user_id: &str) {
    let restricted = self
      .db
      .lock()
      .ok()
      .and_then(|conn| load_entitlement(&conn, self, user_id))
      .map(|ent| ent.disabled || ent.trial_expired())
      .unwrap_or(false);
    if restricted {
      self.disconnect_user(user_id);
    }
  }
}

fn admin_password_hash(conn: &Connection) -> Option<String> {
  get_setting(conn, "admin_password_hash")
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty())
}

fn admin_enabled(state: &AppState) -> bool {
  if state.config.admin_token.is_some() {
    return true;
  }
  state
    .db
    .lock()
    .map(|conn| admin_password_hash(&conn).is_some())
    .unwrap_or(false)
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
  // A password set in the panel (stored as a PBKDF2 hash in settings)
  // takes precedence: once set, the ADMIN_TOKEN env value no longer
  // authenticates. Before that, ADMIN_TOKEN is the initial credential.
  let stored_hash = state
    .db
    .lock()
    .ok()
    .and_then(|conn| admin_password_hash(&conn));
  if stored_hash.is_none() && state.config.admin_token.is_none() {
    return Err(json_error(
      StatusCode::SERVICE_UNAVAILABLE,
      "admin_disabled",
      "管理后台未启用：服务端未设置 ADMIN_TOKEN",
    ));
  }
  let provided = extract_bearer_token(headers, None).or_else(|| {
    headers
      .get("x-admin-token")
      .and_then(|v| v.to_str().ok())
      .map(|s| s.trim().to_string())
      .filter(|s| !s.is_empty())
  });
  let authorized = match (&provided, &stored_hash) {
    (Some(token), Some(hash)) => {
      let token_digest = sha256_hex(token.as_bytes());
      let cached = state
        .admin_auth_cache
        .lock()
        .map(|cache| {
          cache
            .as_ref()
            .map(|(digest, cached_hash)| digest == &token_digest && cached_hash == hash)
            .unwrap_or(false)
        })
        .unwrap_or(false);
      if cached {
        true
      } else if verify_password(token, hash) {
        if let Ok(mut cache) = state.admin_auth_cache.lock() {
          *cache = Some((token_digest, hash.clone()));
        }
        true
      } else {
        false
      }
    }
    (Some(token), None) => state
      .config
      .admin_token
      .as_ref()
      .map(|expected| constant_time_eq(token.as_bytes(), expected.as_bytes()))
      .unwrap_or(false),
    _ => false,
  };
  if authorized {
    Ok(())
  } else {
    Err(json_error(
      StatusCode::UNAUTHORIZED,
      "admin_unauthorized",
      "管理员密码无效",
    ))
  }
}

async fn admin_change_password_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(body): Json<Value>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let new_password = body_string(&body, &["newPassword", "new_password"]).unwrap_or_default();
  let confirm = body_string(&body, &["confirmPassword", "confirm_password"]).unwrap_or_default();
  if new_password.chars().count() < 8 || new_password.len() > 256 {
    return json_error(
      StatusCode::BAD_REQUEST,
      "invalid_password",
      "管理员密码长度需在 8~256 个字符之间",
    );
  }
  if new_password != confirm {
    return json_error(
      StatusCode::BAD_REQUEST,
      "password_mismatch",
      "两次输入的新密码不一致",
    );
  }
  let hash = hash_password(&new_password);
  let stored = match state.db.lock() {
    Ok(conn) => set_setting(&conn, "admin_password_hash", &hash).is_ok(),
    Err(_) => false,
  };
  if !stored {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙");
  }
  if let Ok(mut cache) = state.admin_auth_cache.lock() {
    *cache = None;
  }
  Json(json!({ "ok": true, "adminPasswordSet": true })).into_response()
}

async fn admin_page_handler(State(state): State<Arc<AppState>>) -> Response {
  if !admin_enabled(&state) {
    return (
      StatusCode::SERVICE_UNAVAILABLE,
      HTML_SECURITY_HEADERS,
      "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>管理后台未启用</title></head>\
       <body style=\"font-family:system-ui;background:#0b0e14;color:#e6e9f0;display:grid;place-items:center;min-height:100vh;margin:0\">\
       <div style=\"text-align:center;padding:24px\"><h1 style=\"font-size:20px\">管理后台未启用</h1>\
       <p style=\"color:#9aa3b2\">服务端未设置环境变量 ADMIN_TOKEN，设置并重启后可访问后台。</p></div></body></html>",
    )
      .into_response();
  }
  (HTML_SECURITY_HEADERS, ADMIN_HTML).into_response()
}

fn admin_settings_json(settings: &CommerceSettings) -> Value {
  // SMTP fields are merged in by callers via smtp_settings_json (they need
  // the DB connection + server config, which this pure formatter lacks).
  let mut methods = json!({});
  for (method, label) in PAY_METHODS {
    let (enabled, epay_type) = settings.method_config(method);
    methods[method] = json!({ "enabled": enabled, "type": epay_type, "label": label });
  }
  json!({
    "trialDays": settings.trial_days,
    "priceCents": settings.price_cents,
    "money": format_money(settings.price_cents),
    "epayApiUrl": settings.epay_api_url,
    "epayPid": settings.epay_pid,
    "epayKeySet": !settings.epay_key.trim().is_empty(),
    "epayKeyMasked": if settings.epay_key.trim().is_empty() { "" } else { "********" },
    "epayConfigured": settings.epay_configured(),
    "downloadUrl": if settings.download_url.trim().is_empty() {
      if settings.download_url_android().is_empty() { settings.download_url_windows() } else { settings.download_url_android() }
    } else { settings.download_url.trim() },
    "downloadUrlAndroid": settings.download_url_android(),
    "downloadUrlWindows": settings.download_url_windows(),
    "downloadUrlMacos": settings.download_url_macos(),
    "latestVersion": settings.latest_version,
    "changelog": settings.update_changelog,
    "forceUpdate": settings.force_update,
    "payMethods": methods,
  })
}

async fn admin_get_settings_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  match state.db.lock() {
    Ok(conn) => {
      let mut value = admin_settings_json(&load_settings(&conn));
      value["adminPasswordSet"] = json!(admin_password_hash(&conn).is_some());
      if let (Some(obj), Some(smtp)) = (
        value.as_object_mut(),
        smtp_settings_json(&conn, &state.config).as_object().cloned(),
      ) {
        obj.extend(smtp);
      }
      Json(value).into_response()
    }
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  }
}

fn body_i64(body: &Value, keys: &[&str]) -> Option<i64> {
  keys.iter().find_map(|k| body.get(*k).and_then(|v| v.as_i64()))
}

fn body_string(body: &Value, keys: &[&str]) -> Option<String> {
  keys
    .iter()
    .find_map(|k| body.get(*k).and_then(|v| v.as_str()).map(ToString::to_string))
}

fn valid_download_url(raw: &str) -> bool {
  let url = raw.trim();
  if url.is_empty() {
    return true;
  }
  if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
    return false;
  }
  let rest = match url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) {
    Some(r) => r,
    None => return false,
  };
  let host = rest.split(['/', '?', '#']).next().unwrap_or("");
  !host.is_empty() && host.contains('.')
}

fn valid_latest_version(raw: &str) -> bool {
  let v = raw.trim();
  if v.is_empty() {
    return true;
  }
  if v.len() > 32 || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
    return false;
  }
  let core = v.split(['-', '+']).next().unwrap_or("");
  let parts: Vec<&str> = core.split('.').collect();
  (1..=4).contains(&parts.len())
    && parts
      .iter()
      .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

async fn admin_put_settings_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(body): Json<Value>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  // Validate everything before applying anything: a rejected field must
  // not leave earlier fields of the same request already saved.
  let mut trial_days: Option<i64> = None;
  if body.get("trialDays").is_some() || body.get("trial_days").is_some() {
    match body_i64(&body, &["trialDays", "trial_days"]) {
      Some(days) if (0..=3650).contains(&days) => trial_days = Some(days),
      _ => {
        return json_error(
          StatusCode::BAD_REQUEST,
          "invalid_trial_days",
          "试用天数需在 0~3650 之间",
        )
      }
    }
  }
  let mut price_cents: Option<i64> = None;
  if body.get("priceCents").is_some() || body.get("price_cents").is_some() {
    match body_i64(&body, &["priceCents", "price_cents"]) {
      Some(cents) if (1..=100_000_000).contains(&cents) => price_cents = Some(cents),
      _ => return json_error(StatusCode::BAD_REQUEST, "invalid_price", "买断价格无效"),
    }
  }
  let mut epay_api_url: Option<String> = None;
  if body.get("epayApiUrl").is_some() || body.get("epay_api_url").is_some() {
    let Some(url) = body_string(&body, &["epayApiUrl", "epay_api_url"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_epay_api_url",
        "易支付接口地址需以 http(s):// 开头",
      );
    };
    let clean = url.trim().trim_end_matches('/').to_string();
    if clean.len() > 512
      || (!clean.is_empty() && !clean.starts_with("http://") && !clean.starts_with("https://"))
    {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_epay_api_url",
        "易支付接口地址需以 http(s):// 开头",
      );
    }
    epay_api_url = Some(clean);
  }
  let mut epay_pid: Option<String> = None;
  if body.get("epayPid").is_some() || body.get("epay_pid").is_some() {
    let Some(pid) = body_string(&body, &["epayPid", "epay_pid"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_epay_pid", "商户 ID 过长");
    };
    let clean = pid.trim().to_string();
    if clean.len() > 64 {
      return json_error(StatusCode::BAD_REQUEST, "invalid_epay_pid", "商户 ID 过长");
    }
    epay_pid = Some(clean);
  }
  // Key is write-only: empty/missing keeps the stored key; explicit clear wipes it.
  let mut epay_key: Option<String> = None;
  if let Some(clear) = body.get("epayKeyClear") {
    match clear.as_bool() {
      Some(true) => epay_key = Some(String::new()),
      Some(false) => {}
      None => {
        return json_error(StatusCode::BAD_REQUEST, "invalid_epay_key", "商户密钥过长");
      }
    }
  }
  if epay_key.is_none() && (body.get("epayKey").is_some() || body.get("epay_key").is_some()) {
    let Some(key) = body_string(&body, &["epayKey", "epay_key"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_epay_key", "商户密钥过长");
    };
    let clean = key.trim().to_string();
    if clean.len() > 256 {
      return json_error(StatusCode::BAD_REQUEST, "invalid_epay_key", "商户密钥过长");
    }
    if !clean.is_empty() {
      epay_key = Some(clean);
    }
  }
  let mut download_url: Option<String> = None;
  if body.get("downloadUrl").is_some() || body.get("download_url").is_some() {
    let Some(url) = body_string(&body, &["downloadUrl", "download_url"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url",
        "下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    };
    let clean = url.trim().to_string();
    if !valid_download_url(&clean) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url",
        "下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    }
    download_url = Some(clean);
  }
  let mut download_url_android: Option<String> = None;
  if body.get("downloadUrlAndroid").is_some() || body.get("download_url_android").is_some() {
    let Some(url) = body_string(&body, &["downloadUrlAndroid", "download_url_android"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url_android",
        "安卓下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    };
    let clean = url.trim().to_string();
    if !valid_download_url(&clean) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url_android",
        "安卓下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    }
    download_url_android = Some(clean);
  }
  let mut download_url_windows: Option<String> = None;
  if body.get("downloadUrlWindows").is_some() || body.get("download_url_windows").is_some() {
    let Some(url) = body_string(&body, &["downloadUrlWindows", "download_url_windows"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url_windows",
        "Windows 下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    };
    let clean = url.trim().to_string();
    if !valid_download_url(&clean) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url_windows",
        "Windows 下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    }
    download_url_windows = Some(clean);
  }
  let mut download_url_macos: Option<String> = None;
  if body.get("downloadUrlMacos").is_some() || body.get("download_url_macos").is_some() {
    let Some(url) = body_string(&body, &["downloadUrlMacos", "download_url_macos"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url_macos",
        "Mac 下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    };
    let clean = url.trim().to_string();
    if !valid_download_url(&clean) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_download_url_macos",
        "Mac 下载链接需为 http(s):// 开头的完整网址，留空表示暂未开放",
      );
    }
    download_url_macos = Some(clean);
  }
  let mut latest_version: Option<String> = None;
  if body.get("latestVersion").is_some() || body.get("latest_version").is_some() {
    let Some(raw) = body_string(&body, &["latestVersion", "latest_version"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_latest_version",
        "最新版本号需形如 0.9.15，留空表示不推送更新",
      );
    };
    let clean = raw.trim().trim_start_matches(['v', 'V']).to_string();
    if !valid_latest_version(&clean) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_latest_version",
        "最新版本号需形如 0.9.15，留空表示不推送更新",
      );
    }
    latest_version = Some(clean);
  }
  let mut update_changelog: Option<String> = None;
  if body.get("changelog").is_some() || body.get("updateChangelog").is_some() {
    let Some(raw) = body_string(&body, &["changelog", "updateChangelog"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_changelog",
        "更新日志不能超过 4000 字",
      );
    };
    let clean = raw.trim().to_string();
    if clean.chars().count() > 4000 {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_changelog",
        "更新日志不能超过 4000 字",
      );
    }
    update_changelog = Some(clean);
  }
  let mut force_update: Option<bool> = None;
  if body.get("forceUpdate").is_some() || body.get("force_update").is_some() {
    let raw = body.get("forceUpdate").or_else(|| body.get("force_update"));
    match raw.and_then(|v| v.as_bool()) {
      Some(v) => force_update = Some(v),
      None => {
        return json_error(
          StatusCode::BAD_REQUEST,
          "invalid_force_update",
          "强制更新需为布尔值",
        )
      }
    }
  }
  // --- SMTP (email verification codes) ---
  let mut smtp_host: Option<String> = None;
  if body.get("smtpHost").is_some() || body.get("smtp_host").is_some() {
    let Some(host) = body_string(&body, &["smtpHost", "smtp_host"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_host", "SMTP 服务器地址无效");
    };
    let clean = host.trim().to_string();
    if clean.len() > 255 || clean.chars().any(|c| c.is_whitespace() || c.is_control()) {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_host", "SMTP 服务器地址无效");
    }
    smtp_host = Some(clean);
  }
  let mut smtp_port: Option<i64> = None;
  if body.get("smtpPort").is_some() || body.get("smtp_port").is_some() {
    let parsed = body_i64(&body, &["smtpPort", "smtp_port"]).or_else(|| {
      body_string(&body, &["smtpPort", "smtp_port"])
        .and_then(|v| v.trim().parse::<i64>().ok())
    });
    match parsed {
      Some(port) if (1..=65535).contains(&port) => smtp_port = Some(port),
      _ => {
        return json_error(
          StatusCode::BAD_REQUEST,
          "invalid_smtp_port",
          "SMTP 端口需在 1~65535 之间",
        )
      }
    }
  }
  let mut smtp_username: Option<String> = None;
  if body.get("smtpUsername").is_some() || body.get("smtp_username").is_some() {
    let Some(username) = body_string(&body, &["smtpUsername", "smtp_username"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_username", "SMTP 用户名无效");
    };
    let clean = username.trim().to_string();
    if clean.len() > 255 || clean.chars().any(|c| c.is_control()) {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_username", "SMTP 用户名无效");
    }
    smtp_username = Some(clean);
  }
  let mut smtp_from: Option<String> = None;
  if body.get("smtpFrom").is_some() || body.get("smtp_from").is_some() {
    let Some(from) = body_string(&body, &["smtpFrom", "smtp_from"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_from", "发件人邮箱格式不正确");
    };
    let clean = from.trim().to_string();
    if clean.is_empty() {
      smtp_from = Some(String::new());
    } else {
      match normalize_email(&clean) {
        Ok(v) => smtp_from = Some(v),
        Err(_) => {
          return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_smtp_from",
            "发件人邮箱格式不正确",
          )
        }
      }
    }
  }
  let mut smtp_security: Option<String> = None;
  if body.get("smtpSecurity").is_some() || body.get("smtp_security").is_some() {
    let Some(raw) = body_string(&body, &["smtpSecurity", "smtp_security"]) else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_smtp_security",
        "SMTP 加密方式需为 ssl / starttls / none",
      );
    };
    match SmtpSecurity::parse(&raw) {
      Some(security) => smtp_security = Some(security.as_str().to_string()),
      None => {
        return json_error(
          StatusCode::BAD_REQUEST,
          "invalid_smtp_security",
          "SMTP 加密方式需为 ssl / starttls / none",
        )
      }
    }
  }
  // Password is write-only like epayKey; stored AES-256-GCM encrypted.
  // Encrypt during validation so a missing SETTINGS_ENCRYPTION_KEY rejects
  // the whole request instead of half-applying it.
  let mut smtp_password_enc: Option<String> = None;
  if let Some(clear) = body.get("smtpPasswordClear") {
    match clear.as_bool() {
      Some(true) => smtp_password_enc = Some(String::new()),
      Some(false) => {}
      None => {
        return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_password", "SMTP 密码无效");
      }
    }
  }
  if smtp_password_enc.is_none()
    && (body.get("smtpPassword").is_some() || body.get("smtp_password").is_some())
  {
    let Some(password) = body_string(&body, &["smtpPassword", "smtp_password"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_password", "SMTP 密码无效");
    };
    if password.len() > 512 {
      return json_error(StatusCode::BAD_REQUEST, "invalid_smtp_password", "SMTP 密码过长");
    }
    if !password.is_empty() {
      match encrypt_setting(&state.config, &password) {
        Ok(enc) => smtp_password_enc = Some(enc),
        Err(reason) => {
          return json_error(
            StatusCode::BAD_REQUEST,
            "settings_encryption_key_missing",
            reason,
          )
        }
      }
    }
  }
  let pay_methods = body.get("payMethods").or_else(|| body.get("pay_methods"));
  if let Some(methods) = pay_methods {
    if !methods.is_object() {
      return json_error(
        StatusCode::BAD_REQUEST,
        "invalid_pay_methods",
        "支付方式配置无效",
      );
    }
  }

  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  if let Some(days) = trial_days {
    let _ = set_setting(&conn, "trial_days", &days.to_string());
  }
  if let Some(cents) = price_cents {
    let _ = set_setting(&conn, "price_cents", &cents.to_string());
  }
  if let Some(url) = epay_api_url {
    let _ = set_setting(&conn, "epay_api_url", &url);
  }
  if let Some(pid) = epay_pid {
    let _ = set_setting(&conn, "epay_pid", &pid);
  }
  if let Some(key) = epay_key {
    let _ = set_setting(&conn, "epay_key", &key);
  }
  if let Some(url) = download_url {
    let _ = set_setting(&conn, "download_url", &url);
  }
  if let Some(url) = download_url_android {
    let _ = set_setting(&conn, "download_url_android", &url);
  }
  if let Some(url) = download_url_windows {
    let _ = set_setting(&conn, "download_url_windows", &url);
  }
  if let Some(url) = download_url_macos {
    let _ = set_setting(&conn, "download_url_macos", &url);
  }
  if let Some(version) = latest_version {
    let _ = set_setting(&conn, "latest_version", &version);
  }
  if let Some(changelog) = update_changelog {
    let _ = set_setting(&conn, "update_changelog", &changelog);
  }
  if let Some(force) = force_update {
    let _ = set_setting(&conn, "force_update", if force { "1" } else { "0" });
  }
  if let Some(methods) = pay_methods {
    let current = load_settings(&conn).pay_methods;
    let mut merged = default_pay_methods();
    for (method, _) in PAY_METHODS {
      let cur_enabled = current
        .get(method)
        .and_then(|e| e.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let cur_type = current
        .get(method)
        .and_then(|e| e.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let entry = methods.get(method);
      let enabled = entry
        .and_then(|e| e.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(cur_enabled);
      let epay_type = entry
        .and_then(|e| e.get("type"))
        .and_then(|v| v.as_str())
        .map(|t| t.trim().chars().take(64).collect::<String>())
        .unwrap_or(cur_type);
      merged[method] = json!({ "enabled": enabled, "type": epay_type });
    }
    let _ = set_setting(&conn, "pay_methods", &merged.to_string());
  }
  if let Some(host) = smtp_host {
    let _ = set_setting(&conn, "smtp_host", &host);
  }
  if let Some(port) = smtp_port {
    let _ = set_setting(&conn, "smtp_port", &port.to_string());
  }
  if let Some(username) = smtp_username {
    let _ = set_setting(&conn, "smtp_username", &username);
  }
  if let Some(from) = smtp_from {
    let _ = set_setting(&conn, "smtp_from", &from);
  }
  if let Some(security) = smtp_security {
    let _ = set_setting(&conn, "smtp_security", &security);
  }
  if let Some(enc) = smtp_password_enc {
    let _ = set_setting(&conn, "smtp_password_enc", &enc);
  }
  let mut value = admin_settings_json(&load_settings(&conn));
  if let (Some(obj), Some(smtp)) = (
    value.as_object_mut(),
    smtp_settings_json(&conn, &state.config).as_object().cloned(),
  ) {
    obj.extend(smtp);
  }
  Json(value).into_response()
}

fn admin_user_json(
  state: &AppState,
  user_id: &str,
  username: &str,
  created_at_ms: i64,
  device_count: i64,
  ent: &Entitlement,
  email: &Option<String>,
  nickname: &Option<String>,
) -> Value {
  let mut body = json!({
    "userId": user_id,
    "id": user_id,
    "username": username,
    "createdAtMs": created_at_ms,
    "deviceCount": device_count,
    "allowRegisterMode": state.config.allow_register,
  });
  add_email_fields(&mut body, email, nickname);
  add_entitlement_fields(&mut body, ent);
  body
}

fn load_admin_user(state: &AppState, conn: &Connection, user_id: &str) -> Option<Value> {
  let row: Option<(String, i64, i64, Option<String>, Option<String>)> = conn
    .query_row(
      "SELECT username, created_at_ms, (SELECT COUNT(*) FROM devices WHERE user_id = users.id), email, nickname FROM users WHERE id = ?1",
      params![user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )
    .optional()
    .ok()
    .flatten();
  let (username, created_at_ms, device_count, email, nickname) = row?;
  let ent = load_entitlement(conn, state, user_id)?;
  Some(admin_user_json(
    state,
    user_id,
    &username,
    created_at_ms,
    device_count,
    &ent,
    &email.filter(|v| !v.trim().is_empty()),
    &nickname.filter(|v| !v.trim().is_empty()),
  ))
}

#[derive(Deserialize)]
struct AdminListQuery {
  limit: Option<i64>,
  q: Option<String>,
  status: Option<String>,
}

async fn admin_list_users_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Query(query): Query<AdminListQuery>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let limit = query.limit.unwrap_or(500).clamp(1, 2000);
  let q_escaped = query
    .q
    .unwrap_or_default()
    .trim()
    .to_ascii_lowercase()
    .replace('\\', "\\\\")
    .replace('%', "\\%")
    .replace('_', "\\_");
  let pattern = format!("%{q_escaped}%");
  let ids: Vec<String> = {
    let mut stmt = match conn.prepare(
      "SELECT id FROM users WHERE username LIKE ?1 ESCAPE '\\' ORDER BY created_at_ms ASC, id ASC LIMIT ?2",
    ) {
      Ok(s) => s,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
    };
    let rows = stmt.query_map(params![pattern, limit], |r| r.get::<_, String>(0));
    match rows {
      Ok(mapped) => mapped.flatten().collect(),
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
    }
  };
  let users: Vec<Value> = ids
    .iter()
    .filter_map(|id| load_admin_user(&state, &conn, id))
    .collect();
  Json(json!({ "users": users, "total": users.len() })).into_response()
}

fn admin_update_user(
  state: &AppState,
  headers: &HeaderMap,
  user_id: &str,
  update: impl FnOnce(&Connection, &Entitlement) -> Result<(), Response>,
) -> Response {
  if let Err(resp) = require_admin(state, headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let Some(ent) = load_entitlement(&conn, state, user_id) else {
    return json_error(StatusCode::NOT_FOUND, "user_not_found", "用户不存在");
  };
  if let Err(resp) = update(&conn, &ent) {
    return resp;
  }
  match load_admin_user(state, &conn, user_id) {
    Some(user) => Json(json!({ "ok": true, "user": user })).into_response(),
    None => json_error(StatusCode::NOT_FOUND, "user_not_found", "用户不存在"),
  }
}

async fn admin_disable_user_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  let resp = admin_update_user(&state, &headers, id.trim(), |conn, _| {
    let _ = conn.execute("UPDATE users SET disabled = 1 WHERE id = ?1", params![id.trim()]);
    Ok(())
  });
  if resp.status() == StatusCode::OK {
    state.disconnect_user(id.trim());
  }
  resp
}

async fn admin_enable_user_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  admin_update_user(&state, &headers, id.trim(), |conn, _| {
    let _ = conn.execute("UPDATE users SET disabled = 0 WHERE id = ?1", params![id.trim()]);
    Ok(())
  })
}

async fn admin_grant_buyout_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  admin_update_user(&state, &headers, id.trim(), |conn, _| {
    let _ = conn.execute(
      "UPDATE users SET plan = 'buyout', paid_at_ms = COALESCE(paid_at_ms, ?1) WHERE id = ?2",
      params![now_ms() as i64, id.trim()],
    );
    Ok(())
  })
}

#[derive(Deserialize)]
struct ExtendTrialReq {
  days: i64,
}

async fn admin_extend_trial_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
  Json(req): Json<ExtendTrialReq>,
) -> Response {
  if req.days == 0 || !(-3650..=3650).contains(&req.days) {
    // Still enforce admin auth first so unauthenticated callers learn nothing.
    if let Err(resp) = require_admin(&state, &headers) {
      return resp;
    }
    return json_error(StatusCode::BAD_REQUEST, "invalid_days", "延长天数需在 -3650~3650 之间且不为 0");
  }
  let resp = admin_update_user(&state, &headers, id.trim(), |conn, ent| {
    if ent.effective_plan() == "buyout" && !ent.exempt {
      return Err(json_error(
        StatusCode::CONFLICT,
        "already_buyout",
        "该用户已是买断版，无需延长试用",
      ));
    }
    let now = now_ms() as i64;
    let base = ent.trial_expires_at_ms.unwrap_or(now).max(now);
    let next = base + req.days * 86_400_000;
    let _ = conn.execute(
      "UPDATE users SET plan = 'trial', trial_expires_at_ms = ?1 WHERE id = ?2",
      params![next, id.trim()],
    );
    Ok(())
  });
  if resp.status() == StatusCode::OK {
    state.disconnect_user_if_restricted(id.trim());
  }
  resp
}

async fn admin_revoke_user_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  // Note: the first user of a first_only server stays exempt regardless;
  // the returned user object carries exempt=true so the admin can see it.
  let resp = admin_update_user(&state, &headers, id.trim(), |conn, _| {
    let _ = conn.execute(
      "UPDATE users SET plan = 'trial', trial_expires_at_ms = ?1, paid_at_ms = NULL WHERE id = ?2",
      params![now_ms() as i64, id.trim()],
    );
    Ok(())
  });
  if resp.status() == StatusCode::OK {
    state.disconnect_user_if_restricted(id.trim());
  }
  resp
}

async fn admin_list_orders_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Query(query): Query<AdminListQuery>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let limit = query.limit.unwrap_or(200).clamp(1, 2000);
  let status = query.status.unwrap_or_default().trim().to_ascii_lowercase();
  let sql = if status.is_empty() {
    format!("{ORDER_SELECT} ORDER BY o.created_at_ms DESC LIMIT ?1")
  } else {
    format!("{ORDER_SELECT} WHERE o.status = ?2 ORDER BY o.created_at_ms DESC LIMIT ?1")
  };
  let mut stmt = match conn.prepare(&sql) {
    Ok(s) => s,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  let rows = if status.is_empty() {
    stmt.query_map(params![limit], order_from_row)
  } else {
    stmt.query_map(params![limit, status], order_from_row)
  };
  let orders: Vec<Value> = match rows {
    Ok(mapped) => mapped.flatten().map(|o| order_json(&o)).collect(),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  Json(json!({ "orders": orders, "total": orders.len() })).into_response()
}

async fn admin_mark_paid_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let mut conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let order: Option<OrderRow> = conn
    .query_row(
      &format!("{ORDER_SELECT} WHERE o.id = ?1 OR o.out_trade_no = ?1"),
      params![id.trim()],
      order_from_row,
    )
    .optional()
    .ok()
    .flatten();
  let Some(order) = order else {
    return json_error(StatusCode::NOT_FOUND, "order_not_found", "订单不存在");
  };
  let already_paid = order.status == "paid";
  match activate_order(&mut conn, &order.id, None, Some("manual_admin_mark_paid")) {
    Ok(_) => {
      let refreshed: Option<OrderRow> = conn
        .query_row(
          &format!("{ORDER_SELECT} WHERE o.id = ?1"),
          params![order.id],
          order_from_row,
        )
        .optional()
        .ok()
        .flatten();
      let mut body = json!({ "ok": true, "alreadyPaid": already_paid });
      if let Some(refreshed) = refreshed {
        body["order"] = order_json(&refreshed);
      }
      if let Some(user) = order
        .user_id
        .as_deref()
        .and_then(|uid| load_admin_user(&state, &conn, uid))
      {
        body["user"] = user;
      }
      Json(body).into_response()
    }
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "补单激活失败"),
  }
}

// ----- feedback (意见反馈) -----

fn optional_trimmed_field(
  body: &Value,
  key: &str,
  max_chars: usize,
  label: &str,
) -> Result<String, Response> {
  match body.get(key) {
    None | Some(Value::Null) => Ok(String::new()),
    Some(v) => match v.as_str() {
      Some(raw) => {
        let clean = raw.trim().to_string();
        if clean.chars().count() > max_chars {
          Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_feedback",
            format!("{label}不能超过 {max_chars} 个字符"),
          ))
        } else {
          Ok(clean)
        }
      }
      None => Err(json_error(
        StatusCode::BAD_REQUEST,
        "invalid_feedback",
        format!("{label}格式无效"),
      )),
    },
  }
}

async fn submit_feedback_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(body): Json<Value>,
) -> Response {
  // Login required; no require_entitlement, so trial-expired users can
  // still send feedback (disabled accounts are rejected in
  // authenticate_request).
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let Some(content_raw) = body.get("content").and_then(|v| v.as_str()) else {
    return json_error(
      StatusCode::BAD_REQUEST,
      "invalid_feedback",
      "反馈内容不能为空",
    );
  };
  let content = content_raw.trim();
  if content.is_empty() || content.chars().count() > 2000 {
    return json_error(
      StatusCode::BAD_REQUEST,
      "invalid_feedback",
      "反馈内容需为 1~2000 个字符",
    );
  }
  let contact = match optional_trimmed_field(&body, "contact", 200, "联系方式") {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let client_version = match optional_trimmed_field(&body, "clientVersion", 64, "客户端版本") {
    Ok(v) => v,
    Err(resp) => return resp,
  };

  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  // Rate limit, counted and inserted under the same lock so concurrent
  // submissions cannot slip past the limit together.
  let now = now_ms() as i64;
  let count_since = |since_ms: i64| -> Option<i64> {
    conn
      .query_row(
        "SELECT COUNT(*) FROM feedback WHERE user_id = ?1 AND created_at_ms > ?2",
        params![authed.user_id, since_ms],
        |r| r.get(0),
      )
      .ok()
  };
  let last_minute = count_since(now - 60_000);
  let last_hour = count_since(now - 3_600_000);
  if last_minute.map(|n| n >= 2).unwrap_or(false)
    || last_hour.map(|n| n >= 5).unwrap_or(false)
  {
    return json_error(
      StatusCode::TOO_MANY_REQUESTS,
      "feedback_rate_limited",
      "反馈提交太频繁，请稍后再试",
    );
  }
  let id = Uuid::new_v4().to_string();
  let inserted = conn.execute(
    "INSERT INTO feedback (id, user_id, username, contact, content, client_version, created_at_ms, read_at_ms)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
    params![
      id,
      authed.user_id,
      authed.username,
      if contact.is_empty() { None } else { Some(contact) },
      content,
      if client_version.is_empty() {
        None
      } else {
        Some(client_version)
      },
      now
    ],
  );
  match inserted {
    Ok(_) => Json(json!({ "ok": true, "id": id })).into_response(),
    Err(_) => json_error(
      StatusCode::INTERNAL_SERVER_ERROR,
      "db_write",
      "反馈保存失败，请稍后再试",
    ),
  }
}

#[derive(Deserialize)]
struct FeedbackListQuery {
  limit: Option<i64>,
  unread: Option<String>,
}

async fn admin_list_feedback_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Query(query): Query<FeedbackListQuery>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let limit = query.limit.unwrap_or(200).clamp(1, 2000);
  let unread_only = matches!(
    query.unread.as_deref().map(str::trim),
    Some("1") | Some("true") | Some("yes")
  );
  let unread_count: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM feedback WHERE read_at_ms IS NULL",
      [],
      |r| r.get(0),
    )
    .unwrap_or(0);
  let sql = if unread_only {
    "SELECT id, user_id, username, contact, content, client_version, created_at_ms, read_at_ms
     FROM feedback WHERE read_at_ms IS NULL
     ORDER BY created_at_ms DESC, rowid DESC LIMIT ?1"
  } else {
    "SELECT id, user_id, username, contact, content, client_version, created_at_ms, read_at_ms
     FROM feedback ORDER BY created_at_ms DESC, rowid DESC LIMIT ?1"
  };
  let mut stmt = match conn.prepare(sql) {
    Ok(s) => s,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  let rows = stmt.query_map(params![limit], |r| {
    Ok((
      r.get::<_, String>(0)?,
      r.get::<_, String>(1)?,
      r.get::<_, String>(2)?,
      r.get::<_, Option<String>>(3)?,
      r.get::<_, String>(4)?,
      r.get::<_, Option<String>>(5)?,
      r.get::<_, i64>(6)?,
      r.get::<_, Option<i64>>(7)?,
    ))
  });
  let items: Vec<Value> = match rows {
    Ok(mapped) => mapped
      .flatten()
      .map(
        |(id, user_id, username, contact, content, client_version, created_at_ms, read_at_ms)| {
          json!({
            "id": id,
            "userId": user_id,
            "username": username,
            "contact": contact.unwrap_or_default(),
            "content": content,
            "clientVersion": client_version.unwrap_or_default(),
            "createdAtMs": created_at_ms,
            "readAtMs": read_at_ms,
            "read": read_at_ms.is_some(),
          })
        },
      )
      .collect(),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  Json(json!({
    "items": items,
    "total": items.len(),
    "unreadCount": unread_count,
  }))
  .into_response()
}

async fn admin_mark_feedback_read_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  // COALESCE keeps the first read time: marking read is idempotent.
  match conn.execute(
    "UPDATE feedback SET read_at_ms = COALESCE(read_at_ms, ?1) WHERE id = ?2",
    params![now_ms() as i64, id.trim()],
  ) {
    Ok(0) => json_error(StatusCode::NOT_FOUND, "feedback_not_found", "反馈不存在"),
    Ok(_) => {
      let read_at_ms: Option<i64> = conn
        .query_row(
          "SELECT read_at_ms FROM feedback WHERE id = ?1",
          params![id.trim()],
          |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .flatten();
      Json(json!({ "ok": true, "id": id.trim(), "readAtMs": read_at_ms })).into_response()
    }
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "操作失败"),
  }
}

async fn admin_delete_feedback_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  match conn.execute("DELETE FROM feedback WHERE id = ?1", params![id.trim()]) {
    Ok(0) => json_error(StatusCode::NOT_FOUND, "feedback_not_found", "反馈不存在"),
    Ok(_) => Json(json!({ "ok": true, "id": id.trim() })).into_response(),
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "操作失败"),
  }
}

const ADMIN_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="apple-touch-icon" href="/favicon.svg">
<title>智能组织引擎 · 管理后台</title>
<style>
  :root{color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#0b0e14;color:#e6e9f0}
  header{display:flex;align-items:center;gap:12px;padding:16px 20px;border-bottom:1px solid #1e2533}
  header h1{font-size:17px;margin:0;font-weight:600}
  header .sp{flex:1}
  main{max-width:1080px;margin:0 auto;padding:20px}
  .card{background:#121722;border:1px solid #1e2533;border-radius:12px;padding:18px;margin-bottom:18px}
  .card h2{font-size:15px;margin:0 0 14px}
  label{display:block;font-size:13px;color:#9aa3b2;margin:10px 0 5px}
  input[type=text],input[type=password],input[type=number],input[type=url],textarea,select{width:100%;background:#0b0e14;border:1px solid #2a3347;border-radius:8px;color:#e6e9f0;padding:9px 11px;font-size:14px;box-sizing:border-box;font-family:inherit}
  .row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  @media(max-width:640px){.row{grid-template-columns:1fr}}
  button{background:#2f6fed;border:0;color:#fff;border-radius:8px;padding:8px 14px;font-size:13px;cursor:pointer}
  button.ghost{background:#1c2434;color:#c7cedb}
  button.danger{background:#5a2430;color:#ffb3bc}
  button:hover{filter:brightness(1.12)}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:8px 6px;border-bottom:1px solid #1e2533;vertical-align:top}
  th{color:#9aa3b2;font-weight:500}
  .tag{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;background:#1c2434;color:#c7cedb}
  .tag.buyout{background:#14351f;color:#7ee2a0}.tag.trial{background:#17304f;color:#8ec1ff}
  .tag.trial_expired,.tag.disabled{background:#4a1f28;color:#ffb3bc}.tag.paid{background:#14351f;color:#7ee2a0}
  .actions{display:flex;gap:6px;flex-wrap:wrap}
  .actions button{padding:5px 9px;font-size:12px}
  .hint{color:#7c8698;font-size:12px;margin-top:6px;line-height:1.6}
  .method{display:grid;grid-template-columns:130px 1fr;gap:12px;align-items:center;margin:8px 0}
  .method label{margin:0;color:#e6e9f0;font-size:14px;display:flex;gap:8px;align-items:center}
  #msg{min-height:20px;font-size:13px;color:#8ec1ff;margin:4px 0 12px}
  .hidden{display:none}
  tr.unread td{background:#1a2233}
  .tag.unread{background:#4a1f28;color:#ffb3bc}
  .fb-content{white-space:pre-wrap;word-break:break-word;min-width:220px}
  .tabs{display:flex;gap:8px;overflow-x:auto;padding-bottom:10px;margin-bottom:8px;-webkit-overflow-scrolling:touch;scrollbar-width:none}
  .tabs::-webkit-scrollbar{display:none}
  .tab{flex:0 0 auto;background:#121722;border:1px solid #2a3347;color:#c7cedb;border-radius:99px;padding:8px 16px;font-size:14px;white-space:nowrap}
  .tab.active{background:#2f6fed;border-color:#2f6fed;color:#fff}
  .badge{display:inline-block;min-width:18px;text-align:center;background:#e5484d;color:#fff;border-radius:99px;font-size:11px;padding:1px 5px;margin-left:5px;vertical-align:1px}
</style>
</head>
<body>
<header><h1>智能组织引擎 · 管理后台</h1><div class="sp"></div>
<button class="ghost hidden" id="logoutBtn" onclick="logout()">退出</button></header>
<main>
  <div id="loginCard" class="card">
    <h2>管理员登录</h2>
    <label>管理员密码（首次登录用初始令牌 ADMIN_TOKEN）</label>
    <input type="password" id="tokenInput" autocomplete="current-password" placeholder="输入管理员密码">
    <div style="margin-top:14px"><button onclick="login()">登录</button></div>
    <p class="hint">密码仅保存在本页 sessionStorage，请求以 Bearer 方式发送。登录后可在「修改管理员密码」Tab 改为自己的密码，修改后初始令牌失效。</p>
  </div>
  <div id="panel" class="hidden">
    <div id="msg"></div>
    <nav class="tabs">
      <button class="tab active" data-tab="settings" onclick="switchTab('settings')">商用设置</button>
      <button class="tab" data-tab="payment" onclick="switchTab('payment')">支付配置</button>
      <button class="tab" data-tab="smtp" onclick="switchTab('smtp')">邮箱 SMTP</button>
      <button class="tab" data-tab="users" onclick="switchTab('users')">用户管理</button>
      <button class="tab" data-tab="orders" onclick="switchTab('orders')">订单</button>
      <button class="tab" data-tab="feedback" onclick="switchTab('feedback')">意见反馈<span class="badge hidden" id="feedbackTabBadge"></span></button>
      <button class="tab" data-tab="password" onclick="switchTab('password')">修改管理员密码</button>
    </nav>
    <section class="card tab-panel" data-panel="settings">
      <h2>商用设置</h2>
      <div class="row">
        <div><label>试用天数（新注册）</label><input type="number" id="trialDays" min="0" max="3650" step="1"></div>
        <div><label>买断价格（元）</label><input type="number" id="priceYuan" min="0.01" step="0.01"></div>
      </div>
      <label>安卓版下载链接（download_url_android，APK 公开下载地址；留空时落地页安卓按钮显示「下载即将开放」）</label>
      <input type="url" id="downloadUrlAndroid" placeholder="https://.../smart-organization-engine-android.apk">
      <label>Windows 版下载链接（download_url_windows，安装包公开下载地址；留空时落地页 Windows 按钮显示「下载即将开放」）</label>
      <input type="url" id="downloadUrlWindows" placeholder="https://.../smart-organization-engine-windows.exe">
      <label>Mac 版下载链接（download_url_macos，dmg 公开下载地址；留空时落地页 Mac 按钮显示「下载即将开放」）</label>
      <input type="url" id="downloadUrlMacos" placeholder="https://.../smart-organization-engine-macos.dmg">
      <div class="row">
        <div><label>最新版本号（latest_version，如 0.9.15；留空不提示更新，客户端仅轻提示一次、不弹窗不强制）</label><input type="text" id="latestVersion" placeholder="0.9.15"></div>
      </div>
      <label>更新日志（changelog，客户端设置页显示）</label>
      <textarea id="changelog" rows="4" maxlength="4000" placeholder="本次更新内容，每行一条"></textarea>
      <div style="margin-top:14px;display:flex;gap:10px">
        <button onclick="saveSettings()">保存设置</button>
        <button class="ghost" onclick="loadAll()">刷新</button>
      </div>
    </section>
    <section class="card tab-panel hidden" data-panel="payment">
      <h2>支付配置</h2>
      <label>易支付接口地址（epay_api_url，如 https://pay.example.com）</label>
      <input type="text" id="epayApiUrl" placeholder="https://...">
      <div class="row">
        <div><label>商户 ID（epay_pid）</label><input type="text" id="epayPid"></div>
        <div><label>商户密钥（epay_key，留空不修改）</label><input type="password" id="epayKey" placeholder=""></div>
      </div>
      <label>支付方式（勾选启用；type 为易支付通道类型，数字人民币/USDT 按商户后台实际值填写）</label>
      <div id="methods"></div>
      <div style="margin-top:14px;display:flex;gap:10px">
        <button onclick="saveSettings()">保存设置</button>
        <button class="ghost" onclick="loadAll()">刷新</button>
      </div>
      <p class="hint" id="payState"></p>
    </section>
    <section class="card tab-panel hidden" data-panel="smtp">
      <h2>邮箱 SMTP（注册 / 登录 / 绑定邮箱验证码）</h2>
      <div class="row">
        <div><label>SMTP 服务器地址（smtp_host，如 smtp.qq.com）</label><input type="text" id="smtpHost" placeholder="smtp.example.com"></div>
        <div><label>端口（smtp_port，SSL 常用 465，STARTTLS 常用 587）</label><input type="number" id="smtpPort" min="1" max="65535" step="1"></div>
      </div>
      <div class="row">
        <div><label>用户名（smtp_username，通常为发件邮箱）</label><input type="text" id="smtpUsername" autocomplete="off"></div>
        <div><label>密码 / 授权码（smtp_password，加密存储，留空不修改）</label><input type="password" id="smtpPassword" autocomplete="new-password" placeholder=""></div>
      </div>
      <div class="row">
        <div><label>发件人邮箱（smtp_from）</label><input type="text" id="smtpFrom" placeholder="noreply@example.com"></div>
        <div><label>加密方式（smtp_security）</label>
          <select id="smtpSecurity">
            <option value="ssl">SSL/TLS 直连（465）</option>
            <option value="starttls">STARTTLS（587）</option>
            <option value="none">无加密（仅本地中继）</option>
          </select></div>
      </div>
      <div style="margin-top:14px;display:flex;gap:10px;flex-wrap:wrap">
        <button onclick="saveSettings()">保存设置</button>
        <button class="ghost" onclick="testSmtp()">发送测试邮件</button>
        <button class="ghost" onclick="loadAll()">刷新</button>
      </div>
      <p class="hint" id="smtpState"></p>
      <p class="hint">测试邮件默认发到发件人邮箱（smtp_from）。密码以 AES-256-GCM 加密存入数据库，密钥来自服务端环境变量 SETTINGS_ENCRYPTION_KEY；未设置该变量时后台拒绝保存密码（不落明文），且更换该变量后需重新填写密码。SMTP 配置完整后，开放注册将强制邮箱验证码；未配置前注册仍走用户名+密码，不锁死存量用户。</p>
    </section>
    <section class="card tab-panel hidden" data-panel="password">
      <h2>修改管理员密码</h2>
      <div class="row">
        <div><label>新密码（至少 8 个字符）</label><input type="password" id="newAdminPassword" autocomplete="new-password" placeholder="输入新密码"></div>
        <div><label>确认新密码</label><input type="password" id="confirmAdminPassword" autocomplete="new-password" placeholder="再次输入新密码"></div>
      </div>
      <div style="margin-top:14px"><button onclick="changeAdminPassword()">修改密码</button></div>
      <p class="hint" id="adminPasswordState"></p>
    </section>
    <section class="card tab-panel hidden" data-panel="users">
      <h2>用户管理</h2>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>用户名</th><th>权益</th><th>试用到期</th><th>买断时间</th><th>设备</th><th>注册</th><th>操作</th></tr></thead>
        <tbody id="usersBody"></tbody>
      </table></div>
    </section>
    <section class="card tab-panel hidden" data-panel="orders">
      <h2>订单</h2>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>订单号</th><th>用户</th><th>金额</th><th>方式</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead>
        <tbody id="ordersBody"></tbody>
      </table></div>
    </section>
    <section class="card tab-panel hidden" data-panel="feedback">
      <h2>意见反馈 <span id="feedbackUnread" style="color:#ffb3bc;font-size:13px"></span></h2>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>时间</th><th>账号</th><th>联系方式</th><th>内容</th><th>版本</th><th>状态</th><th>操作</th></tr></thead>
        <tbody id="feedbackBody"></tbody>
      </table></div>
    </section>
  </div>
</main>
<script>
const METHODS=[["wxpay","微信支付"],["alipay","支付宝"],["ecny","数字人民币"],["usdt","USDT"]];
let token=sessionStorage.getItem("adminToken")||"";
const $=id=>document.getElementById(id);
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function fmt(ts){return ts?new Date(ts).toLocaleString("zh-CN",{hour12:false}):"—"}
function msg(t){$("msg").textContent=t||""}
async function api(path,opts){
  opts=opts||{};opts.headers=Object.assign({"Authorization":"Bearer "+token,"Content-Type":"application/json"},opts.headers||{});
  const r=await fetch(path,opts);const data=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(data.message||data.error||("HTTP "+r.status));
  return data;
}
async function login(){
  token=$("tokenInput").value.trim();if(!token)return;
  try{await api("/v1/admin/settings");sessionStorage.setItem("adminToken",token);show();loadAll();}
  catch(e){alert("登录失败："+e.message)}
}
function logout(){token="";sessionStorage.removeItem("adminToken");location.reload()}
function switchTab(name){
  document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("active",b.dataset.tab===name));
  document.querySelectorAll(".tab-panel").forEach(pn=>pn.classList.toggle("hidden",pn.dataset.panel!==name));
}
function show(){$("loginCard").classList.add("hidden");$("panel").classList.remove("hidden");$("logoutBtn").classList.remove("hidden")}
async function loadAll(){try{await Promise.all([loadSettings(),loadUsers(),loadOrders(),loadFeedback()]);msg("已刷新 "+new Date().toLocaleTimeString("zh-CN",{hour12:false}))}catch(e){msg("加载失败："+e.message)}}
async function loadSettings(){
  const s=await api("/v1/admin/settings");
  $("trialDays").value=s.trialDays;$("priceYuan").value=(s.priceCents/100).toFixed(2);
  $("epayApiUrl").value=s.epayApiUrl||"";$("epayPid").value=s.epayPid||"";
  $("downloadUrlAndroid").value=s.downloadUrlAndroid||s.downloadUrl||"";
  $("downloadUrlWindows").value=s.downloadUrlWindows||s.downloadUrl||"";
  $("downloadUrlMacos").value=s.downloadUrlMacos||"";
  $("latestVersion").value=s.latestVersion||"";
  $("changelog").value=s.changelog||"";
  $("epayKey").value="";$("epayKey").placeholder=s.epayKeySet?"已设置（********），留空不修改":"尚未设置";
  $("methods").innerHTML=METHODS.map(([m,label])=>{
    const cfg=(s.payMethods||{})[m]||{};
    return '<div class="method"><label><input type="checkbox" id="m_'+m+'_enabled" '+(cfg.enabled?"checked":"")+'> '+label+'</label>'+
      '<input type="text" id="m_'+m+'_type" placeholder="type，如 '+m+'" value="'+esc(cfg.type||"")+'"></div>';
  }).join("");
  $("smtpHost").value=s.smtpHost||"";$("smtpPort").value=s.smtpPort||465;
  $("smtpUsername").value=s.smtpUsername||"";$("smtpFrom").value=s.smtpFrom||"";
  $("smtpSecurity").value=s.smtpSecurity||"ssl";
  $("smtpPassword").value="";$("smtpPassword").placeholder=s.smtpPasswordSet?"已设置（********），留空不修改":"尚未设置";
  $("smtpState").textContent=s.smtpConfigured
    ?"SMTP 已配置完整，邮箱验证码可发送；开放注册将强制邮箱验证。"
    :(s.smtpConfigError?("SMTP 配置有误："+s.smtpConfigError):"SMTP 尚未配置完整，验证码暂无法发送（接口会明确报错，不会假装成功）。")
    +(s.settingsEncryptionKeySet?"":" 服务端未设置 SETTINGS_ENCRYPTION_KEY，暂不能保存 SMTP 密码。")
    +(s.emailDevEchoCode?" 警告：EMAIL_DEV_ECHO_CODE 开发回显已开启，生产环境务必关闭！":"");
  $("adminPasswordState").textContent=s.adminPasswordSet?"当前使用后台设置的管理员密码（初始令牌已失效）。":"当前使用初始令牌登录，建议立即改为自己的密码。";
  $("payState").textContent=s.epayConfigured?"易支付已配置完整。":"易支付尚未配置完整（接口地址/商户ID/密钥缺一不可），用户暂不能下单。";
}
async function saveSettings(){
  const payMethods={};
  for(const [m] of METHODS)payMethods[m]={enabled:$("m_"+m+"_enabled").checked,type:$("m_"+m+"_type").value.trim()};
  const body={trialDays:parseInt($("trialDays").value,10),priceCents:Math.round(parseFloat($("priceYuan").value)*100),
    epayApiUrl:$("epayApiUrl").value.trim(),epayPid:$("epayPid").value.trim(),
    downloadUrlAndroid:$("downloadUrlAndroid").value.trim(),
    downloadUrlWindows:$("downloadUrlWindows").value.trim(),
    downloadUrlMacos:$("downloadUrlMacos").value.trim(),
    downloadUrl:$("downloadUrlAndroid").value.trim()||$("downloadUrlWindows").value.trim(),
    latestVersion:$("latestVersion").value.trim(),
    changelog:$("changelog").value.trim(),
    smtpHost:$("smtpHost").value.trim(),
    smtpPort:parseInt($("smtpPort").value,10)||465,
    smtpUsername:$("smtpUsername").value.trim(),
    smtpFrom:$("smtpFrom").value.trim(),
    smtpSecurity:$("smtpSecurity").value,
    payMethods};
  const key=$("epayKey").value.trim();if(key)body.epayKey=key;
  const smtpPassword=$("smtpPassword").value;if(smtpPassword)body.smtpPassword=smtpPassword;
  try{await api("/v1/admin/settings",{method:"PUT",body:JSON.stringify(body)});msg("设置已保存");loadSettings();}
  catch(e){msg("保存失败："+e.message)}
}
async function testSmtp(){
  const to=prompt("测试邮件收件邮箱（留空发到发件人邮箱）","");if(to===null)return;
  try{
    const d=await api("/v1/admin/smtp/test",{method:"POST",body:JSON.stringify(to.trim()?{to:to.trim()}:{})});
    msg("测试邮件已发送至 "+d.to+"，请查收（包括垃圾箱）");
  }catch(e){msg("测试发送失败："+e.message)}
}
async function changeAdminPassword(){
  const next=$("newAdminPassword").value,confirm=$("confirmAdminPassword").value;
  if(next.length<8){msg("新密码至少 8 个字符");return}
  if(next!==confirm){msg("两次输入的新密码不一致");return}
  try{
    await api("/v1/admin/password",{method:"POST",body:JSON.stringify({newPassword:next,confirmPassword:confirm})});
    token=next;sessionStorage.setItem("adminToken",token);
    $("newAdminPassword").value="";$("confirmAdminPassword").value="";
    msg("管理员密码已修改，旧令牌/旧密码已失效");loadSettings();
  }catch(e){msg("修改失败："+e.message)}
}
const STATUS_LABEL={buyout:"买断",trial:"试用中",trial_expired:"试用到期",disabled:"已禁用"};
async function loadUsers(){
  const d=await api("/v1/admin/users?limit=500");
  $("usersBody").innerHTML=(d.users||[]).map(u=>{
    const st=u.entitlementStatus||u.plan;
    return "<tr><td>"+esc(u.username)+(u.exempt?' <span class="tag">首用户豁免</span>':"")+"</td>"+
      '<td><span class="tag '+esc(st)+'">'+esc(STATUS_LABEL[st]||st)+"</span></td>"+
      "<td>"+fmt(u.trialExpiresAtMs)+"</td><td>"+fmt(u.paidAtMs)+"</td><td>"+esc(u.deviceCount)+"</td><td>"+fmt(u.createdAtMs)+"</td>"+
      '<td><div class="actions">'+
      '<button class="ghost" onclick="userAction(\''+u.userId+'\',\'grant-buyout\')">开通买断</button>'+
      '<button class="ghost" onclick="extendTrial(\''+u.userId+'\')">延长试用</button>'+
      '<button class="ghost" onclick="userAction(\''+u.userId+'\',\'revoke\')">撤销权益</button>'+
      (u.disabled
        ?'<button class="ghost" onclick="userAction(\''+u.userId+'\',\'enable\')">启用</button>'
        :'<button class="danger" onclick="userAction(\''+u.userId+'\',\'disable\')">禁用</button>')+
      "</div></td></tr>";
  }).join("")||'<tr><td colspan="7">暂无用户</td></tr>';
}
async function userAction(id,action){
  if(action==="revoke"&&!confirm("撤销该用户买断权益并置为试用到期？"))return;
  if(action==="disable"&&!confirm("禁用该用户？其现有令牌将立即失效。"))return;
  try{await api("/v1/admin/users/"+id+"/"+action,{method:"POST",body:"{}"});msg("操作成功");loadUsers();}
  catch(e){msg("操作失败："+e.message)}
}
async function extendTrial(id){
  const v=prompt("延长试用天数（可为负数）","7");if(v===null)return;
  const days=parseInt(v,10);if(!days){msg("天数无效");return}
  try{await api("/v1/admin/users/"+id+"/extend-trial",{method:"POST",body:JSON.stringify({days})});msg("已延长试用");loadUsers();}
  catch(e){msg("操作失败："+e.message)}
}
async function loadOrders(){
  const d=await api("/v1/admin/orders?limit=200");
  $("ordersBody").innerHTML=(d.orders||[]).map(o=>
    "<tr><td>"+esc(o.outTradeNo)+"</td><td>"+esc(o.username||"")+"</td><td>¥"+esc(o.money)+"</td>"+
    "<td>"+esc(o.methodLabel||o.method)+"</td>"+
    '<td><span class="tag '+esc(o.status)+'">'+(o.status==="paid"?"已支付":o.status==="closed"?"已关闭":"待支付")+"</span></td>"+
    "<td>"+fmt(o.createdAtMs)+"</td>"+
    '<td><div class="actions">'+(o.status==="paid"?"":'<button class="ghost" onclick="markPaid(\''+o.orderId+'\')">手动补单</button>')+"</div></td></tr>"
  ).join("")||'<tr><td colspan="7">暂无订单</td></tr>';
}
async function markPaid(id){
  if(!confirm("确认手动补单并为该用户开通买断？"))return;
  try{await api("/v1/admin/orders/"+id+"/mark-paid",{method:"POST",body:"{}"});msg("补单成功");loadAll();}
  catch(e){msg("补单失败："+e.message)}
}
async function loadFeedback(){
  const d=await api("/v1/admin/feedback?limit=200");
  const unread=d.unreadCount||0;
  $("feedbackUnread").textContent=unread?("（未读 "+unread+"）"):"";
  const badge=$("feedbackTabBadge");badge.textContent=unread;badge.classList.toggle("hidden",!unread);
  $("feedbackBody").innerHTML=(d.items||[]).map(f=>{
    const read=!!f.readAtMs;
    return '<tr class="'+(read?"":"unread")+'"><td>'+fmt(f.createdAtMs)+"</td><td>"+esc(f.username)+"</td><td>"+esc(f.contact||"—")+'</td><td class="fb-content">'+esc(f.content)+"</td><td>"+esc(f.clientVersion||"—")+"</td>"+
      '<td><span class="tag '+(read?"paid":"unread")+'">'+(read?"已读":"未读")+"</span></td>"+
      '<td><div class="actions">'+(read?"":'<button class="ghost" onclick="feedbackRead(\''+esc(f.id)+'\')">标记已读</button>')+
      '<button class="danger" onclick="feedbackDelete(\''+esc(f.id)+'\')">删除</button></div></td></tr>';
  }).join("")||'<tr><td colspan="7">暂无反馈</td></tr>';
}
async function feedbackRead(id){
  try{await api("/v1/admin/feedback/"+id+"/read",{method:"POST",body:"{}"});msg("已标记已读");loadFeedback();}
  catch(e){msg("操作失败："+e.message)}
}
async function feedbackDelete(id){
  if(!confirm("删除这条反馈？"))return;
  try{await api("/v1/admin/feedback/"+id,{method:"DELETE"});msg("已删除");loadFeedback();}
  catch(e){msg("操作失败："+e.message)}
}
if(token){api("/v1/admin/settings").then(()=>{show();loadAll()}).catch(()=>{token="";sessionStorage.removeItem("adminToken")})}
</script>
</body>
</html>
"##;

// ---------------------------------------------------------------------------
// Email verification codes: register / login / bind.
//
// Codes are 6 digits, stored only as a salted PBKDF2 hash (bound to
// email+purpose), valid 10 minutes, at most
// 5 verify attempts, 60s resend cooldown per (email, purpose) and at most
// 10 sends per email per rolling 24h. Sending a new code supersedes any
// still-unused code for the same (email, purpose).
//
// Registration compatibility: accounts predating email have email/nickname
// NULL and keep working (password login, profile emailBound=false). New
// registrations must verify an email code only once email auth is actually
// usable (SMTP configured, or the dev echo switch on) and registration is
// open; before SMTP is filled in, legacy username+password registration
// keeps working so nobody is locked out by an unconfigured mail server.
// If a client sends an email at registration it is always verified.
// ---------------------------------------------------------------------------

const EMAIL_CODE_TTL_MS: i64 = 10 * 60 * 1000;
const EMAIL_CODE_RESEND_MS: i64 = 60 * 1000;
const EMAIL_CODE_DAILY_LIMIT: i64 = 10;
const EMAIL_CODE_MAX_ATTEMPTS: i64 = 5;

fn normalize_email(raw: &str) -> Result<String, Response> {
  let clean = raw.trim().to_ascii_lowercase();
  let invalid = || json_error(StatusCode::BAD_REQUEST, "invalid_email", "邮箱格式不正确");
  if clean.len() < 3
    || clean.len() > 254
    || clean.chars().any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(invalid());
  }
  let mut parts = clean.split('@');
  let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
    return Err(invalid());
  };
  if local.is_empty()
    || local.len() > 64
    || local.starts_with('.')
    || local.ends_with('.')
    || !local
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'%'))
  {
    return Err(invalid());
  }
  if domain.len() < 4
    || !domain.contains('.')
    || domain.starts_with(['.', '-'])
    || domain.ends_with(['.', '-'])
    || !domain
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    || domain
      .rsplit('.')
      .next()
      .map(|tld| tld.len() < 2)
      .unwrap_or(true)
  {
    return Err(invalid());
  }
  Ok(clean)
}

fn normalize_nickname(raw: Option<&str>) -> Result<Option<String>, Response> {
  let Some(raw) = raw else { return Ok(None) };
  let clean = raw.trim();
  if clean.is_empty() {
    return Ok(None);
  }
  if clean.chars().count() > 32 || clean.chars().any(|c| c.is_control()) {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_nickname",
      "昵称需在 1~32 个字符之间",
    ));
  }
  Ok(Some(clean.to_string()))
}

fn normalize_email_purpose(raw: &str) -> Result<&'static str, Response> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "register" => Ok("register"),
    "login" => Ok("login"),
    "bind" => Ok("bind"),
    _ => Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_purpose",
      "验证码用途需为 register / login / bind",
    )),
  }
}

fn generate_email_code() -> String {
  // Rejection-sample to avoid modulo bias on the 6-digit space.
  loop {
    let mut raw = [0u8; 4];
    OsRng.fill_bytes(&mut raw);
    let n = u32::from_le_bytes(raw);
    if n < 4_294_000_000 {
      return format!("{:06}", n % 1_000_000);
    }
  }
}

const EMAIL_CODE_PBKDF2_ITERS: u32 = 10_000;

fn email_code_hash(email: &str, purpose: &str, code: &str) -> String {
  let mut salt = [0u8; 16];
  OsRng.fill_bytes(&mut salt);
  let mut out = [0u8; 32];
  let _ = pbkdf2::<Hmac<Sha256>>(
    format!("{email}:{purpose}:{code}").as_bytes(),
    &salt,
    EMAIL_CODE_PBKDF2_ITERS,
    &mut out,
  );
  format!(
    "c1${}${}",
    URL_SAFE_NO_PAD.encode(salt),
    URL_SAFE_NO_PAD.encode(out)
  )
}

fn email_code_matches(email: &str, purpose: &str, code: &str, stored: &str) -> bool {
  let parts: Vec<&str> = stored.split('$').collect();
  if parts.len() != 3 || parts[0] != "c1" {
    return false;
  }
  let (Ok(salt), Ok(expected)) = (
    URL_SAFE_NO_PAD.decode(parts[1]),
    URL_SAFE_NO_PAD.decode(parts[2]),
  ) else {
    return false;
  };
  if expected.len() != 32 {
    return false;
  }
  let mut actual = [0u8; 32];
  let _ = pbkdf2::<Hmac<Sha256>>(
    format!("{email}:{purpose}:{code}").as_bytes(),
    &salt,
    EMAIL_CODE_PBKDF2_ITERS,
    &mut actual,
  );
  constant_time_eq(&actual, &expected)
}

/// Verify and consume a code inside the caller's transaction/connection.
/// Wrong codes burn one of EMAIL_CODE_MAX_ATTEMPTS attempts; the attempt
/// increment is written even when verification fails, so callers must not
/// roll back on Err (register runs this before inserting the user and
/// commits the attempt bump by returning the error response after commit;
/// see register_handler).
fn verify_email_code(
  conn: &Connection,
  email: &str,
  purpose: &str,
  code: &str,
) -> Result<(), Response> {
  let clean_code = code.trim();
  if clean_code.len() != 6 || !clean_code.bytes().all(|b| b.is_ascii_digit()) {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_email_code",
      "验证码为 6 位数字",
    ));
  }
  let row: Option<(String, String, i64, i64)> = conn
    .query_row(
      r#"
SELECT id, code_hash, attempts, expires_at_ms FROM email_codes
WHERE email =?1 AND purpose =?2 AND consumed_at_ms IS NULL
ORDER BY created_at_ms DESC, id DESC LIMIT 1
"#,
      params![email, purpose],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .optional()
    .map_err(|_| {
      json_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "db_error",
        "数据库读取失败",
      )
    })?;
  let Some((id, stored_hash, attempts, expires_at_ms)) = row else {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "email_code_not_found",
      "验证码不存在或已被使用，请重新获取",
    ));
  };
  if expires_at_ms <= now_ms() as i64 {
    let _ = conn.execute(
      "UPDATE email_codes SET consumed_at_ms =?1 WHERE id =?2",
      params![now_ms() as i64, id],
    );
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "email_code_expired",
      "验证码已过期，请重新获取",
    ));
  }
  if attempts >= EMAIL_CODE_MAX_ATTEMPTS {
    let _ = conn.execute(
      "UPDATE email_codes SET consumed_at_ms =?1 WHERE id =?2",
      params![now_ms() as i64, id],
    );
    return Err(json_error(
      StatusCode::TOO_MANY_REQUESTS,
      "email_code_attempts_exceeded",
      "验证码尝试次数过多，请重新获取",
    ));
  }
  if !email_code_matches(email, purpose, clean_code, &stored_hash) {
    let _ = conn.execute(
      "UPDATE email_codes SET attempts = attempts + 1 WHERE id =?1",
      params![id],
    );
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "email_code_incorrect",
      "验证码不正确",
    ));
  }
  conn
    .execute(
      "UPDATE email_codes SET consumed_at_ms =?1 WHERE id =?2 AND consumed_at_ms IS NULL",
      params![now_ms() as i64, id],
    )
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "操作失败"))?;
  Ok(())
}

fn user_email_nickname(conn: &Connection, user_id: &str) -> (Option<String>, Option<String>) {
  conn
    .query_row(
      "SELECT email, nickname FROM users WHERE id =?1",
      params![user_id],
      |r| {
        Ok((
          r.get::<_, Option<String>>(0)?,
          r.get::<_, Option<String>>(1)?,
        ))
      },
    )
    .optional()
    .ok()
    .flatten()
    .map(|(email, nickname)| {
      (
        email.filter(|v| !v.trim().is_empty()),
        nickname.filter(|v| !v.trim().is_empty()),
      )
    })
    .unwrap_or((None, None))
}

fn add_email_fields(body: &mut Value, email: &Option<String>, nickname: &Option<String>) {
  if let Some(obj) = body.as_object_mut() {
    obj.insert("email".to_string(), json!(email));
    obj.insert("nickname".to_string(), json!(nickname));
    obj.insert("emailBound".to_string(), json!(email.is_some()));
  }
}

/// True when a code can actually be delivered (SMTP configured) or the
/// explicit dev echo switch is on. Drives both the send-code endpoint and
/// whether open registration requires email verification.
fn email_auth_ready(state: &AppState, conn: &Connection) -> bool {
  state.config.email_dev_echo_code || smtp_configured(conn, &state.config)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendEmailCodeReq {
  email: String,
  purpose: String,
}

async fn send_email_code_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<SendEmailCodeReq>,
) -> Response {
  let email = match normalize_email(&req.email) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let purpose = match normalize_email_purpose(&req.purpose) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  // Binding a code to an account only makes sense logged in; requiring the
  // session also stops anonymous bind-code spam to arbitrary addresses.
  let bind_user_id = if purpose == "bind" {
    match authenticate_request(&state, &headers, None) {
      Ok(authed) => Some(authed.user_id),
      Err(resp) => return resp,
    }
  } else {
    None
  };

  let code = generate_email_code();
  let code_id = Uuid::new_v4().to_string();
  let ts = now_ms() as i64;
  let smtp = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    // Purpose-specific account checks (explicit errors over silent drops:
    // this product's clients need to tell the user what to fix).
    let owner: Option<String> = conn
      .query_row(
        "SELECT id FROM users WHERE email =?1",
        params![email],
        |r| r.get(0),
      )
      .optional()
      .ok()
      .flatten();
    match purpose {
      "register" if owner.is_some() => {
        return json_error(
          StatusCode::CONFLICT,
          "email_taken",
          "该邮箱已注册，请直接登录",
        );
      }
      "login" if owner.is_none() => {
        return json_error(
          StatusCode::NOT_FOUND,
          "email_not_registered",
          "该邮箱尚未注册或未绑定账号",
        );
      }
      "bind" => {
        if let Some(owner_id) = &owner {
          if Some(owner_id.as_str()) != bind_user_id.as_deref() {
            return json_error(
              StatusCode::CONFLICT,
              "email_taken",
              "该邮箱已被其他账号绑定",
            );
          }
          return json_error(
            StatusCode::CONFLICT,
            "email_already_bound",
            "该邮箱已绑定当前账号",
          );
        }
      }
      _ => {}
    }
    // Resend cooldown per (email, purpose).
    let last_sent: Option<i64> = conn
      .query_row(
        "SELECT MAX(created_at_ms) FROM email_codes WHERE email =?1 AND purpose =?2",
        params![email, purpose],
        |r| r.get::<_, Option<i64>>(0),
      )
      .optional()
      .ok()
      .flatten()
      .flatten();
    if let Some(last) = last_sent {
      let elapsed = ts - last;
      if elapsed < EMAIL_CODE_RESEND_MS {
        let retry_after = ((EMAIL_CODE_RESEND_MS - elapsed) + 999) / 1000;
        let mut resp = json_error(
          StatusCode::TOO_MANY_REQUESTS,
          "email_code_resend_too_soon",
          format!("发送过于频繁，请 {retry_after} 秒后再试"),
        );
        if let Ok(value) = header::HeaderValue::from_str(&retry_after.to_string()) {
          resp.headers_mut().insert(header::RETRY_AFTER, value);
        }
        return resp;
      }
    }
    // Daily cap per email across purposes (rolling 24h).
    let sent_today: i64 = conn
      .query_row(
        "SELECT COUNT(*) FROM email_codes WHERE email =?1 AND created_at_ms >?2",
        params![email, ts - 86_400_000],
        |r| r.get(0),
      )
      .unwrap_or(0);
    if sent_today >= EMAIL_CODE_DAILY_LIMIT {
      return json_error(
        StatusCode::TOO_MANY_REQUESTS,
        "email_code_daily_limit",
        "该邮箱今日验证码发送次数已达上限，请明日再试",
      );
    }
    // Resolve SMTP before recording the code: when mail is not configured
    // we fail loudly and leave no row behind, so a retry after the admin
    // fills SMTP in is not eaten by the cooldown.
    let smtp = if state.config.email_dev_echo_code {
      None
    } else {
      match load_smtp_settings(&conn, &state.config) {
        Ok(Some(settings)) => Some(settings),
        Ok(None) => {
          return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "smtp_not_configured",
            "服务端尚未配置邮件发送（SMTP），暂时无法发送验证码，请联系管理员",
          );
        }
        Err(reason) => {
          return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "smtp_misconfigured",
            format!("服务端邮件配置有误：{reason}"),
          );
        }
      }
    };
    // Supersede older unused codes, then store only the hash.
    let _ = conn.execute(
"UPDATE email_codes SET consumed_at_ms =?1 WHERE email =?2 AND purpose =?3 AND consumed_at_ms IS NULL",
params![ts, email, purpose],
);
    if conn
.execute(
"INSERT INTO email_codes (id, email, purpose, code_hash, attempts, created_at_ms, expires_at_ms, consumed_at_ms) VALUES (?1,?2,?3,?4, 0,?5,?6, NULL)",
params![
code_id,
email,
purpose,
email_code_hash(&email, purpose, &code),
ts,
ts + EMAIL_CODE_TTL_MS
],
)
.is_err()
{
return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_insert", "验证码生成失败");
}
    // Opportunistic cleanup of long-dead rows.
    let _ = conn.execute(
      "DELETE FROM email_codes WHERE expires_at_ms <?1 AND consumed_at_ms IS NOT NULL",
      params![ts - 7 * 86_400_000],
    );
    smtp
  };

  if state.config.email_dev_echo_code {
    // Dev-only echo (EMAIL_DEV_ECHO_CODE, default off): no mail is sent.
    return Json(json!({
    "ok": true,
    "email": email,
    "purpose": purpose,
    "expiresInSeconds": EMAIL_CODE_TTL_MS / 1000,
    "resendAfterSeconds": EMAIL_CODE_RESEND_MS / 1000,
    "devEcho": true,
    "devCode": code,
    }))
    .into_response();
  }
  let Some(smtp) = smtp else {
    return json_error(
      StatusCode::SERVICE_UNAVAILABLE,
      "smtp_not_configured",
      "服务端尚未配置邮件发送（SMTP），暂时无法发送验证码，请联系管理员",
    );
  };
  let purpose_label = match purpose {
    "register" => "注册",
    "login" => "登录",
    _ => "绑定邮箱",
  };
  let subject = format!("{purpose_label}验证码：{code}");
  let body = format!(
"您好，\n\n您正在进行{purpose_label}操作，验证码为：{code}\n验证码 10 分钟内有效，请勿泄露给他人。\n\n如非本人操作，请忽略本邮件。\n\n智能组织引擎\n"
);
  if let Err(reason) = send_email(&smtp, &email, &subject, &body).await {
    // Delivery failed: drop the row so the user can retry immediately
    // instead of waiting out the resend cooldown for a code never sent.
    if let Ok(conn) = state.db.lock() {
      let _ = conn.execute("DELETE FROM email_codes WHERE id =?1", params![code_id]);
    }
    return json_error(
      StatusCode::BAD_GATEWAY,
      "smtp_send_failed",
      format!("验证码邮件发送失败：{reason}"),
    );
  }
  Json(json!({
  "ok": true,
  "email": email,
  "purpose": purpose,
  "expiresInSeconds": EMAIL_CODE_TTL_MS / 1000,
  "resendAfterSeconds": EMAIL_CODE_RESEND_MS / 1000,
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailLoginReq {
  email: String,
  #[serde(alias = "emailCode")]
  code: String,
  device_id: Option<String>,
  device_name: Option<String>,
  platform: Option<String>,
}

async fn email_login_handler(
  State(state): State<Arc<AppState>>,
  Json(req): Json<EmailLoginReq>,
) -> Response {
  let email = match normalize_email(&req.email) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(
    String,
    String,
    Option<String>,
    String,
    Option<i64>,
    Option<i64>,
    i64,
    i64,
  )> = conn
    .query_row(
      r#"
SELECT id, username, nickname, plan, trial_expires_at_ms, paid_at_ms, disabled,
(id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1))
FROM users WHERE email =?1
"#,
      params![email],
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
        ))
      },
    )
    .optional()
    .ok()
    .flatten();
  let Some((
    user_id,
    username,
    nickname,
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    disabled,
    is_first,
  )) = row
  else {
    return json_error(
      StatusCode::NOT_FOUND,
      "email_not_registered",
      "该邮箱尚未注册或未绑定账号",
    );
  };
  if let Err(resp) = verify_email_code(&conn, &email, "login", &req.code) {
    return resp;
  }
  let entitlement = Entitlement {
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    disabled: disabled != 0,
    exempt: state.config.allow_register == RegisterMode::FirstOnly && is_first != 0,
  };
  if entitlement.disabled {
    return account_disabled_error(&entitlement);
  }
  let avatar_url = user_avatar_url(&conn, &user_id);
  let active_ids = active_device_ids_for_user(&state, &user_id);
  let Ok((device_id, token)) = upsert_device_session(
    &conn,
    &active_ids,
    &user_id,
    req.device_name.as_deref(),
    req.platform.as_deref(),
    req.device_id.as_deref(),
  ) else {
    return json_error(
      StatusCode::INTERNAL_SERVER_ERROR,
      "db_device",
      "签发设备令牌失败",
    );
  };
  let mut body = json!({
  "userId": user_id,
  "username": username,
  "deviceId": device_id,
  "accessToken": token,
  "avatarUrl": avatar_url,
  });
  add_email_fields(&mut body, &Some(email), &nickname);
  add_entitlement_fields(&mut body, &entitlement);
  if entitlement.trial_expired() {
    if let Some(obj) = body.as_object_mut() {
      obj.insert("error".to_string(), json!("trial_expired"));
      obj.insert(
        "message".to_string(),
        json!("试用已到期，买断后可继续同步；当前仅可查看账号与完成支付"),
      );
    }
    return (StatusCode::FORBIDDEN, Json(body)).into_response();
  }
  Json(body).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BindEmailReq {
  email: String,
  #[serde(alias = "emailCode")]
  code: String,
  nickname: Option<String>,
}

async fn bind_email_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<BindEmailReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let email = match normalize_email(&req.email) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let nickname = match normalize_nickname(req.nickname.as_deref()) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let owner: Option<String> = conn
    .query_row(
      "SELECT id FROM users WHERE email =?1",
      params![email],
      |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten();
  if let Some(owner_id) = &owner {
    if owner_id != &authed.user_id {
      return json_error(
        StatusCode::CONFLICT,
        "email_taken",
        "该邮箱已被其他账号绑定",
      );
    }
    return json_error(
      StatusCode::CONFLICT,
      "email_already_bound",
      "该邮箱已绑定当前账号",
    );
  }
  if let Err(resp) = verify_email_code(&conn, &email, "bind", &req.code) {
    return resp;
  }
  let updated = match &nickname {
    Some(nick) => conn.execute(
      "UPDATE users SET email =?1, nickname =?2 WHERE id =?3",
      params![email, nick, authed.user_id],
    ),
    None => conn.execute(
      "UPDATE users SET email =?1 WHERE id =?2",
      params![email, authed.user_id],
    ),
  };
  match updated {
    Ok(0) => json_error(StatusCode::NOT_FOUND, "user_not_found", "账号不存在"),
    Ok(_) => {
      let (email_now, nickname_now) = user_email_nickname(&conn, &authed.user_id);
      let mut body = json!({ "ok": true});
      add_email_fields(&mut body, &email_now, &nickname_now);
      Json(body).into_response()
    }
    // Unique-index race with a concurrent bind/register of the same email.
    Err(_) => json_error(
      StatusCode::CONFLICT,
      "email_taken",
      "该邮箱已被其他账号绑定",
    ),
  }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutProfileReq {
  nickname: Option<String>,
}

async fn put_profile_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<PutProfileReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let nickname = match normalize_nickname(req.nickname.as_deref()) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let Some(nickname) = nickname else {
    return json_error(StatusCode::BAD_REQUEST, "invalid_nickname", "昵称不能为空");
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  match conn.execute(
    "UPDATE users SET nickname =?1 WHERE id =?2",
    params![nickname, authed.user_id],
  ) {
    Ok(0) => json_error(StatusCode::NOT_FOUND, "user_not_found", "账号不存在"),
    Ok(_) => {
      let (email, nickname_now) = user_email_nickname(&conn, &authed.user_id);
      let mut body = json!({
      "userId": authed.user_id,
      "username": authed.username,
      "avatarUrl": user_avatar_url(&conn, &authed.user_id),
      });
      add_email_fields(&mut body, &email, &nickname_now);
      add_entitlement_fields(&mut body, &authed.entitlement);
      Json(body).into_response()
    }
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "操作失败"),
  }
}

// ----- SMTP settings + sending (hand-rolled over tokio-rustls) -----
//
// Why not lettre: tokio-rustls / rustls / webpki-roots are already in
// Cargo.lock (via the reqwest dev-dependency), so promoting them to direct
// dependencies adds zero new crates and keeps the lockfile dependency set
// unchanged for merging. lettre would pull ~15 new crates for a protocol
// surface we only use in one fixed shape (AUTH LOGIN + one text part).
// The client below handles implicit TLS (ssl, typically 465), STARTTLS
// (typically 587) and plain (none, local relays only), multiline replies,
// AUTH LOGIN, RFC 2047 subject/display-name and base64 UTF-8 body.
//
// The SMTP password is stored AES-256-GCM encrypted in settings
// (smtp_password_enc). The key is derived with PBKDF2-HMAC-SHA256 from the
// SETTINGS_ENCRYPTION_KEY environment variable; existing settings had no
// encryption scheme to reuse (epay_key is plaintext). Without the env key
// the admin API refuses to save an SMTP password instead of storing it in
// plaintext, and a stored password that cannot be decrypted makes SMTP
// report misconfigured rather than silently failing at send time.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmtpSecurity {
  Ssl,
  StartTls,
  None,
}

impl SmtpSecurity {
  fn parse(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "ssl" | "tls" | "implicit" => Some(Self::Ssl),
      "starttls" => Some(Self::StartTls),
      "none" | "plain" => Some(Self::None),
      _ => None,
    }
  }

  fn as_str(&self) -> &'static str {
    match self {
      Self::Ssl => "ssl",
      Self::StartTls => "starttls",
      Self::None => "none",
    }
  }
}

#[derive(Debug, Clone)]
struct SmtpSettings {
  host: String,
  port: u16,
  username: String,
  password: String,
  from: String,
  security: SmtpSecurity,
}

fn settings_encryption_key(config: &ServerConfig) -> Option<[u8; 32]> {
  let raw = config.settings_encryption_key.as_deref()?.trim();
  if raw.is_empty() {
    return None;
  }
  // Cache by digest of the raw key material: derivation is PBKDF2 100k and
  // this runs on health/settings/send paths.
  static CACHE: std::sync::OnceLock<Mutex<Option<(String, [u8; 32])>>> =
    std::sync::OnceLock::new();
  let digest = sha256_hex(raw.as_bytes());
  let cache = CACHE.get_or_init(|| Mutex::new(None));
  if let Ok(guard) = cache.lock() {
    if let Some((cached_digest, key)) = guard.as_ref() {
      if *cached_digest == digest {
        return Some(*key);
      }
    }
  }
  let mut key = [0u8; 32];
  let _ = pbkdf2::<Hmac<Sha256>>(
    raw.as_bytes(),
    b"diehao-settings-encryption-v1",
    100_000,
    &mut key,
  );
  if let Ok(mut guard) = cache.lock() {
    *guard = Some((digest, key));
  }
  Some(key)
}

fn encrypt_setting(config: &ServerConfig, plaintext: &str) -> Result<String, String> {
  use aes_gcm::aead::Aead as _;
  use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
  let key = settings_encryption_key(config).ok_or_else(|| {
    "服务端未设置环境变量 SETTINGS_ENCRYPTION_KEY，拒绝以明文保存 SMTP 密码".to_string()
  })?;
  let cipher = Aes256Gcm::new((&key).into());
  let mut nonce = [0u8; 12];
  OsRng.fill_bytes(&mut nonce);
  let ciphertext = cipher
    .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
    .map_err(|_| "SMTP 密码加密失败".to_string())?;
  Ok(format!(
    "v1:{}:{}",
    BASE64_STANDARD.encode(nonce),
    BASE64_STANDARD.encode(ciphertext)
  ))
}

fn decrypt_setting(config: &ServerConfig, stored: &str) -> Result<String, String> {
  use aes_gcm::aead::Aead as _;
  use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
  let key = settings_encryption_key(config)
    .ok_or_else(|| "已保存的 SMTP 密码需要环境变量 SETTINGS_ENCRYPTION_KEY 才能解密".to_string())?;
  let mut parts = stored.split(':');
  let (Some("v1"), Some(nonce_b64), Some(ciphertext_b64), None) =
    (parts.next(), parts.next(), parts.next(), parts.next())
  else {
    return Err("已保存的 SMTP 密码格式损坏，请在后台重新填写".to_string());
  };
  let nonce = BASE64_STANDARD
    .decode(nonce_b64)
    .map_err(|_| "已保存的 SMTP 密码格式损坏，请在后台重新填写".to_string())?;
  let ciphertext = BASE64_STANDARD
    .decode(ciphertext_b64)
    .map_err(|_| "已保存的 SMTP 密码格式损坏，请在后台重新填写".to_string())?;
  if nonce.len() != 12 {
    return Err("已保存的 SMTP 密码格式损坏，请在后台重新填写".to_string());
  }
  let cipher = Aes256Gcm::new((&key).into());
  let plaintext = cipher
.decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
.map_err(|_| {
"SMTP 密码解密失败（SETTINGS_ENCRYPTION_KEY 与保存时不一致？），请核对环境变量或在后台重新填写密码"
.to_string()
})?;
  String::from_utf8(plaintext).map_err(|_| "SMTP 密码解密结果无效".to_string())
}

/// Ok(None) = SMTP not filled in yet; Err(reason) = filled in but unusable
/// (bad port/security, username without password, undecryptable password).
fn load_smtp_settings(
  conn: &Connection,
  config: &ServerConfig,
) -> Result<Option<SmtpSettings>, String> {
  let host = get_setting(conn, "smtp_host").unwrap_or_default();
  let host = host.trim().to_string();
  let from = get_setting(conn, "smtp_from").unwrap_or_default();
  let from = from.trim().to_ascii_lowercase();
  if host.is_empty() && from.is_empty() {
    return Ok(None);
  }
  if host.is_empty() {
    return Err("SMTP 服务器地址（smtp_host）未填写".to_string());
  }
  if from.is_empty() {
    return Err("发件人邮箱（smtp_from）未填写".to_string());
  }
  let port_raw = get_setting(conn, "smtp_port").unwrap_or_default();
  let port: u16 = match port_raw.trim() {
    "" => 465,
    raw => raw
      .parse()
      .ok()
      .filter(|p| *p > 0)
      .ok_or_else(|| format!("SMTP 端口无效：{raw}"))?,
  };
  let security_raw = get_setting(conn, "smtp_security").unwrap_or_default();
  let security = match security_raw.trim() {
    "" => SmtpSecurity::Ssl,
    raw => SmtpSecurity::parse(raw)
      .ok_or_else(|| format!("SMTP 加密方式无效：{raw}（应为 ssl / starttls / none）"))?,
  };
  let username = get_setting(conn, "smtp_username")
    .unwrap_or_default()
    .trim()
    .to_string();
  let password_enc = get_setting(conn, "smtp_password_enc").unwrap_or_default();
  let password = if password_enc.trim().is_empty() {
    String::new()
  } else {
    decrypt_setting(config, password_enc.trim())?
  };
  if !username.is_empty() && password.is_empty() {
    return Err("已填写 SMTP 用户名但密码为空，请在后台填写密码（授权码）".to_string());
  }
  Ok(Some(SmtpSettings {
    host,
    port,
    username,
    password,
    from,
    security,
  }))
}

fn smtp_configured(conn: &Connection, config: &ServerConfig) -> bool {
  matches!(load_smtp_settings(conn, config), Ok(Some(_)))
}

fn smtp_settings_json(conn: &Connection, config: &ServerConfig) -> Value {
  let password_set = get_setting(conn, "smtp_password_enc")
    .map(|v| !v.trim().is_empty())
    .unwrap_or(false);
  let (configured, config_error) = match load_smtp_settings(conn, config) {
    Ok(Some(_)) => (true, Value::Null),
    Ok(None) => (false, Value::Null),
    Err(reason) => (false, json!(reason)),
  };
  json!({
  "smtpHost": get_setting(conn, "smtp_host").unwrap_or_default(),
  "smtpPort": get_setting(conn, "smtp_port")
  .and_then(|v| v.trim().parse::<i64>().ok())
  .unwrap_or(465),
  "smtpUsername": get_setting(conn, "smtp_username").unwrap_or_default(),
  "smtpPasswordSet": password_set,
  "smtpPasswordMasked": if password_set { "********"} else { ""},
  "smtpFrom": get_setting(conn, "smtp_from").unwrap_or_default(),
  "smtpSecurity": get_setting(conn, "smtp_security")
  .map(|v| v.trim().to_ascii_lowercase())
  .filter(|v|!v.is_empty())
  .unwrap_or_else(|| "ssl".to_string()),
  "smtpConfigured": configured,
  "smtpConfigError": config_error,
  "settingsEncryptionKeySet": settings_encryption_key(config).is_some(),
  "emailDevEchoCode": config.email_dev_echo_code,
  })
}

fn rfc2047_encode(text: &str) -> String {
  if text.is_ascii() {
    return text.to_string();
  }
  format!("=?UTF-8?B?{}?=", BASE64_STANDARD.encode(text.as_bytes()))
}

fn smtp_date_header() -> String {
  // Civil-from-days conversion (Howard Hinnant's algorithm), UTC.
  let secs = (now_ms() / 1000) as i64;
  let days = secs.div_euclid(86_400);
  let secs_of_day = secs.rem_euclid(86_400);
  let (hour, minute, second) = (
    secs_of_day / 3600,
    (secs_of_day % 3600) / 60,
    secs_of_day % 60,
  );
  let z = days + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z.rem_euclid(146_097);
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let day = doy - (153 * mp + 2) / 5 + 1;
  let month = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = if month <= 2 { y + 1 } else { y };
  const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
  const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
  ];
  let weekday = WEEKDAYS[days.rem_euclid(7) as usize];
  format!(
    "{weekday}, {day:02} {} {year} {hour:02}:{minute:02}:{second:02} +0000",
    MONTHS[(month - 1) as usize]
  )
}

enum SmtpStream {
  Plain(tokio::net::TcpStream),
  Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl tokio::io::AsyncRead for SmtpStream {
  fn poll_read(
    self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
  ) -> std::task::Poll<std::io::Result<()>> {
    match self.get_mut() {
      SmtpStream::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
      SmtpStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_read(cx, buf),
    }
  }
}

impl tokio::io::AsyncWrite for SmtpStream {
  fn poll_write(
    self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
    buf: &[u8],
  ) -> std::task::Poll<std::io::Result<usize>> {
    match self.get_mut() {
      SmtpStream::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
      SmtpStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_write(cx, buf),
    }
  }

  fn poll_flush(
    self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
  ) -> std::task::Poll<std::io::Result<()>> {
    match self.get_mut() {
      SmtpStream::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
      SmtpStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
    }
  }

  fn poll_shutdown(
    self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
  ) -> std::task::Poll<std::io::Result<()>> {
    match self.get_mut() {
      SmtpStream::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
      SmtpStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_shutdown(cx),
    }
  }
}

struct SmtpConn {
  stream: SmtpStream,
  buf: Vec<u8>,
}

impl SmtpConn {
  async fn read_line(&mut self) -> Result<String, String> {
    use tokio::io::AsyncReadExt as _;
    loop {
      if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
        let line: Vec<u8> = self.buf.drain(..pos + 2).collect();
        return Ok(String::from_utf8_lossy(&line[..line.len() - 2]).to_string());
      }
      if self.buf.len() > 8192 {
        return Err("SMTP 服务器响应过长".to_string());
      }
      let mut chunk = [0u8; 1024];
      let read = tokio::time::timeout(Duration::from_secs(15), self.stream.read(&mut chunk))
        .await
        .map_err(|_| "SMTP 服务器响应超时".to_string())?
        .map_err(|e| format!("SMTP 连接读取失败：{e}"))?;
      if read == 0 {
        return Err("SMTP 服务器关闭了连接".to_string());
      }
      self.buf.extend_from_slice(&chunk[..read]);
    }
  }

  /// Read a (possibly multiline) SMTP reply; returns (code, full text).
  async fn read_reply(&mut self) -> Result<(u16, String), String> {
    let mut text = String::new();
    loop {
      let line = self.read_line().await?;
      if line.len() < 3 || !line.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
        return Err(format!("SMTP 服务器响应无法解析：{}", line.trim()));
      }
      let code: u16 = line[..3].parse().unwrap_or(0);
      let more = line.as_bytes().get(3) == Some(&b'-');
      if !text.is_empty() {
        text.push('\n');
      }
      text.push_str(line.trim());
      if !more {
        return Ok((code, text));
      }
    }
  }

  async fn command(&mut self, line: &str, expect: &[u16]) -> Result<String, String> {
    use tokio::io::AsyncWriteExt as _;
    tokio::time::timeout(
      Duration::from_secs(15),
      self.stream.write_all(format!("{line}\r\n").as_bytes()),
    )
    .await
    .map_err(|_| "SMTP 发送超时".to_string())?
    .map_err(|e| format!("SMTP 发送失败：{e}"))?;
    let (code, text) = self.read_reply().await?;
    if expect.contains(&code) {
      Ok(text)
    } else {
      // Server text is safe to surface (it never contains our credentials);
      // cap it so a hostile/broken server cannot flood the client.
      Err(format!(
        "SMTP 服务器拒绝（{code}）：{}",
        text.chars().take(300).collect::<String>()
      ))
    }
  }
}

async fn smtp_tls_wrap(stream: tokio::net::TcpStream, host: &str) -> Result<SmtpStream, String> {
  let mut roots = rustls::RootCertStore::empty();
  roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
  let client_config = rustls::ClientConfig::builder()
    .with_root_certificates(roots)
    .with_no_client_auth();
  let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
  let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
    .map_err(|_| format!("SMTP 服务器地址不是有效的主机名：{host}"))?;
  let tls = tokio::time::timeout(
    Duration::from_secs(15),
    connector.connect(server_name, stream),
  )
  .await
  .map_err(|_| "SMTP TLS 握手超时".to_string())?
  .map_err(|e| format!("SMTP TLS 握手失败：{e}"))?;
  Ok(SmtpStream::Tls(Box::new(tls)))
}

async fn send_email(
  smtp: &SmtpSettings,
  to: &str,
  subject: &str,
  body: &str,
) -> Result<(), String> {
  use tokio::io::AsyncWriteExt as _;
  let tcp = tokio::time::timeout(
    Duration::from_secs(15),
    tokio::net::TcpStream::connect((smtp.host.as_str(), smtp.port)),
  )
  .await
  .map_err(|_| format!("连接 SMTP 服务器 {}:{} 超时", smtp.host, smtp.port))?
  .map_err(|e| format!("连接 SMTP 服务器 {}:{} 失败：{e}", smtp.host, smtp.port))?;
  let stream: SmtpStream = if smtp.security == SmtpSecurity::Ssl {
    smtp_tls_wrap(tcp, &smtp.host).await?
  } else {
    SmtpStream::Plain(tcp)
  };
  let mut conn = SmtpConn {
    stream,
    buf: Vec::new(),
  };
  let (code, text) = conn.read_reply().await?;
  if code != 220 {
    return Err(format!(
      "SMTP 服务器问候异常（{code}）：{}",
      text.chars().take(300).collect::<String>()
    ));
  }
  conn.command("EHLO localhost", &[250]).await?;
  if smtp.security == SmtpSecurity::StartTls {
    conn.command("STARTTLS", &[220]).await?;
    if !conn.buf.is_empty() {
      return Err("SMTP STARTTLS 响应后有未预期数据，已中止".to_string());
    }
    // Recover the plain TCP stream for the TLS upgrade.
    let SmtpStream::Plain(tcp) = conn.stream else {
      return Err("SMTP STARTTLS 内部状态异常".to_string());
    };
    conn = SmtpConn {
      stream: smtp_tls_wrap(tcp, &smtp.host).await?,
      buf: Vec::new(),
    };
    conn.command("EHLO localhost", &[250]).await?;
  }
  if !smtp.username.is_empty() {
    conn.command("AUTH LOGIN", &[334]).await?;
    conn
      .command(&BASE64_STANDARD.encode(smtp.username.as_bytes()), &[334])
      .await?;
    conn
      .command(&BASE64_STANDARD.encode(smtp.password.as_bytes()), &[235])
      .await
      .map_err(|e| format!("SMTP 登录失败（请核对用户名与授权码）：{e}"))?;
  }
  conn
    .command(&format!("MAIL FROM:<{}>", smtp.from), &[250])
    .await?;
  conn
    .command(&format!("RCPT TO:<{to}>"), &[250, 251])
    .await?;
  conn.command("DATA", &[354]).await?;
  let from_domain = smtp.from.rsplit('@').next().unwrap_or("localhost");
  let body_b64 = BASE64_STANDARD.encode(body.as_bytes());
  let mut body_wrapped = String::new();
  let mut rest = body_b64.as_str();
  while !rest.is_empty() {
    let take = rest.len().min(76);
    body_wrapped.push_str(&rest[..take]);
    body_wrapped.push_str("\r\n");
    rest = &rest[take..];
  }
  let message = format!(
"From: {} <{}>\r\nTo: <{}>\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}@{}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}.\r\n",
rfc2047_encode("智能组织引擎"),
smtp.from,
to,
rfc2047_encode(subject),
smtp_date_header(),
Uuid::new_v4().simple(),
from_domain,
body_wrapped,
);
  tokio::time::timeout(
    Duration::from_secs(15),
    conn.stream.write_all(message.as_bytes()),
  )
  .await
  .map_err(|_| "SMTP 发送超时".to_string())?
  .map_err(|e| format!("SMTP 发送失败：{e}"))?;
  let (code, text) = conn.read_reply().await?;
  if code != 250 {
    return Err(format!(
      "SMTP 服务器未接受邮件（{code}）：{}",
      text.chars().take(300).collect::<String>()
    ));
  }
  let _ = conn.command("QUIT", &[221]).await;
  Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdminSmtpTestReq {
  to: Option<String>,
}

async fn admin_smtp_test_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<AdminSmtpTestReq>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let smtp = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    match load_smtp_settings(&conn, &state.config) {
      Ok(Some(settings)) => settings,
      Ok(None) => {
        return json_error(
          StatusCode::SERVICE_UNAVAILABLE,
          "smtp_not_configured",
          "SMTP 尚未配置：请先填写服务器地址、端口、用户名、密码（授权码）与发件人邮箱并保存",
        );
      }
      Err(reason) => {
        return json_error(
          StatusCode::SERVICE_UNAVAILABLE,
          "smtp_misconfigured",
          format!("SMTP 配置有误：{reason}"),
        );
      }
    }
  };
  let to = match req.to.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
    Some(raw) => match normalize_email(raw) {
      Ok(v) => v,
      Err(resp) => return resp,
    },
    None => smtp.from.clone(),
  };
  match send_email(
&smtp,
&to,
"SMTP 测试邮件",
"您好，\n\n这是一封来自智能组织引擎管理后台的 SMTP 测试邮件。收到它说明邮件发送配置可用，邮箱验证码可以正常发送。\n",
)
.await
{
Ok(()) => Json(json!({ "ok": true, "to": to})).into_response(),
Err(reason) => json_error(
StatusCode::BAD_GATEWAY,
"smtp_send_failed",
format!("测试邮件发送失败：{reason}"),
),
}
}

#[cfg(test)]
mod commerce_unit_tests {
  use super::*;

  #[test]
  fn md5_known_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
      md5_hex(b"The quick brown fox jumps over the lazy dog"),
      "9e107d9d372bb6826bd81d3542a419d6"
    );
    // Multi-block input.
    assert_eq!(
      md5_hex(&vec![b'a'; 1000]),
      "cabe45dcc9ae5b66ba86600cca6b8ba8"
    );
  }

  #[test]
  fn epay_sign_matches_reference() {
    // Reference computed independently (python hashlib) for the generic
    // epay rule: sorted k=v joined by &, key appended, MD5 lowercase.
    let params: Vec<(String, String)> = [
      ("pid", "1001"),
      ("type", "wxpay"),
      ("out_trade_no", "SO123"),
      ("notify_url", "https://ai.opcgrow.org/v1/pay/notify"),
      ("return_url", "https://ai.opcgrow.org/v1/pay/return"),
      ("name", "智能组织引擎买断版"),
      ("money", "99.00"),
      ("sign_type", "MD5"),
      ("empty", ""),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    assert_eq!(
      epay_sign(&params, "testkey123"),
      "3d9f10749e2b172d5296d4079f6c6e83"
    );
    let mut signed = params.clone();
    signed.push((
      "sign".to_string(),
      "3d9f10749e2b172d5296d4079f6c6e83".to_string(),
    ));
    assert!(epay_verify(&signed, "testkey123"));
    assert!(!epay_verify(&signed, "wrong-key"));
  }

  #[test]
  fn money_parse_and_format() {
    assert_eq!(format_money(9900), "99.00");
    assert_eq!(format_money(5), "0.05");
    assert_eq!(parse_money_to_cents("99.00"), Some(9900));
    assert_eq!(parse_money_to_cents("99"), Some(9900));
    assert_eq!(parse_money_to_cents("99.5"), Some(9950));
    assert_eq!(parse_money_to_cents("0.01"), Some(1));
    assert_eq!(parse_money_to_cents("99.005"), None);
    assert_eq!(parse_money_to_cents("-1.00"), None);
    assert_eq!(parse_money_to_cents("abc"), None);
    assert_eq!(parse_money_to_cents(""), None);
  }

  #[test]
  fn avatar_validation_requires_real_image_bytes() {
    // Real 1x1-ish headers for each accepted kind.
    assert!(validate_avatar_data_url("data:image/png;base64,iVBORw0KGgo=").is_ok());
    assert!(validate_avatar_data_url("data:image/jpeg;base64,/9j/4AAQSkZJRg==").is_ok());
    assert!(validate_avatar_data_url("data:image/webp;base64,UklGRgAAAABXRUJQ").is_ok());
    // Markup / quote payloads and format mismatches are rejected.
    assert!(validate_avatar_data_url("data:image/png;base64,\"><script>alert(1)</script>").is_err());
    assert!(validate_avatar_data_url("data:image/png;base64,/9j/4AAQSkZJRg==").is_err());
    assert!(validate_avatar_data_url("data:image/png;base64,not*base64*").is_err());
    assert!(validate_avatar_data_url("data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=").is_err());
  }

  #[test]
  fn host_header_validation() {
    assert!(valid_host_header("ai.opcgrow.org"));
    assert!(valid_host_header("ai.opcgrow.org:8787"));
    assert!(valid_host_header("144.34.182.184:8787"));
    assert!(valid_host_header("[::1]:8787"));
    assert!(!valid_host_header("evil.example/path"));
    assert!(!valid_host_header("evil.example?x=1"));
    assert!(!valid_host_header("user@evil.example"));
    assert!(!valid_host_header("evil.example:99999"));
    assert!(!valid_host_header("evil.example:abc"));
    assert!(!valid_host_header(""));
    assert!(!valid_host_header("-evil.example"));
  }

  #[test]
  fn url_codec_roundtrip() {
    let raw = "智能组织引擎 buyout&=?";
    assert_eq!(url_decode(&url_encode(raw)), raw);
    assert_eq!(url_decode("a+b%20c"), "a b c");
    let params = parse_form_params("pid=1001&name=%E4%B8%AD%E6%96%87&empty=");
    assert_eq!(param_get(&params, "pid"), Some("1001"));
    assert_eq!(param_get(&params, "name"), Some("中文"));
  }
}
