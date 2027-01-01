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

mod oauth;

const PASSWORD_PBKDF2_ITERS: u32 = 200_000;
/// Well-formed but never-matching password hash for timing equalization.
const DUMMY_PASSWORD_HASH: &str =
  "v1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MAX_EVENTS_BATCH: usize = 200;
/// Large (chunked) snapshot manifest limits: at most 256 content-addressed
/// chunks totalling at most 1 GiB. Chunks themselves are ordinary blobs
/// (each still bounded by MAX_BLOB_BYTES) tagged kind='snapshot-chunk'.
pub const MAX_LARGE_SNAPSHOT_CHUNKS: usize = 256;
pub const MAX_LARGE_SNAPSHOT_BYTES: i64 = 1024 * 1024 * 1024;
/// A snapshot-chunk blob not referenced by the newly committed manifest is
/// only garbage-collected once it is older than this grace window, so an
/// in-flight upload/download of another device is never cut off.
const LARGE_CHUNK_GC_GRACE_MS: i64 = 3600 * 1000;
const BLOB_KIND_MEDIA: &str = "media";
const BLOB_KIND_SNAPSHOT_CHUNK: &str = "snapshot-chunk";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisterMode {
  FirstOnly,
  True,
  False,
}

impl RegisterMode {
  /// Instance flavour for the admin panel / health: the personal
  /// first_only instance vs the open (commercial) instance. A closed
  /// instance is still the commercial flavour, just not registering.
  pub fn instance_mode(self) -> &'static str {
    match self {
      Self::FirstOnly => "first_only",
      Self::True | Self::False => "open",
    }
  }

  pub fn is_personal(self) -> bool {
    self == Self::FirstOnly
  }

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
  /// Brute-force guard: key -> (consecutive failures, locked_until_ms).
  auth_failures: Mutex<HashMap<String, (u32, u64)>>,
}

impl AppState {
  pub fn new(config: ServerConfig) -> Result<Arc<Self>, String> {
    std::fs::create_dir_all(&config.data_dir)
      .map_err(|e| format!("failed to create data dir: {e}"))?;
    let blobs_dir = config.data_dir.join("blobs");
    std::fs::create_dir_all(&blobs_dir)
      .map_err(|e| format!("failed to create blobs dir: {e}"))?;
    // The DB holds password/token hashes and the (encrypted) epay key in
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
          paid_until_ms INTEGER,
          disabled INTEGER NOT NULL DEFAULT 0,
          privacy_consent_at INTEGER,
          privacy_consent_version TEXT,
          email TEXT,
          nickname TEXT,
          totp_secret_enc TEXT,
          totp_enabled INTEGER NOT NULL DEFAULT 0,
          recovery_codes_hash TEXT
        );

        CREATE TABLE IF NOT EXISTS devices (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          name TEXT NOT NULL,
          platform TEXT NOT NULL,
          token_hash TEXT UNIQUE NOT NULL,
          created_at_ms INTEGER NOT NULL,
          last_seen_ms INTEGER NOT NULL,
          kind TEXT NOT NULL DEFAULT 'client',
          expires_at_ms INTEGER,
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
          kind TEXT NOT NULL DEFAULT 'media',
          PRIMARY KEY(user_id, sha256),
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS snapshot_manifests (
          user_id TEXT PRIMARY KEY,
          revision INTEGER NOT NULL,
          chunk_sha256s TEXT NOT NULL,
          total_bytes INTEGER NOT NULL,
          sha256 TEXT NOT NULL,
          exported_at_ms INTEGER NOT NULL,
          updated_at_ms INTEGER NOT NULL,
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

        CREATE TABLE IF NOT EXISTS web_sessions (code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at_ms INTEGER NOT NULL, consumed_at_ms INTEGER, device_id TEXT);
        CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback(created_at_ms);
        CREATE INDEX IF NOT EXISTS idx_feedback_user_created ON feedback(user_id, created_at_ms);

        CREATE TABLE IF NOT EXISTS admin_audit_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          action TEXT NOT NULL,
          target TEXT NOT NULL DEFAULT '',
          detail TEXT NOT NULL DEFAULT '',
          created_at_ms INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_logs(created_at_ms);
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
      ("paid_until_ms", "ALTER TABLE users ADD COLUMN paid_until_ms INTEGER"),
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
      (
        "totp_secret_enc",
        "ALTER TABLE users ADD COLUMN totp_secret_enc TEXT",
      ),
      (
        "totp_enabled",
        "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0",
      ),
      (
        "recovery_codes_hash",
        "ALTER TABLE users ADD COLUMN recovery_codes_hash TEXT",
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
    // Migration: web user-center sessions get their own device kind with
    // an expiry, and one-time web codes remember the issuing device so
    // logout/kick/password changes can revoke unredeemed codes.
    for (table, col, ddl) in [
      (
        "devices",
        "kind",
        "ALTER TABLE devices ADD COLUMN kind TEXT NOT NULL DEFAULT 'client'",
      ),
      (
        "devices",
        "expires_at_ms",
        "ALTER TABLE devices ADD COLUMN expires_at_ms INTEGER",
      ),
      (
        "web_sessions",
        "device_id",
        "ALTER TABLE web_sessions ADD COLUMN device_id TEXT",
      ),
      (
        "blobs",
        "kind",
        "ALTER TABLE blobs ADD COLUMN kind TEXT NOT NULL DEFAULT 'media'",
      ),
    ] {
      let cols: HashSet<String> = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .and_then(|mut stmt| {
          let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
          Ok(rows.flatten().collect::<HashSet<String>>())
        })
        .unwrap_or_default();
      if !cols.contains(col) {
        conn
          .execute(ddl, [])
          .map_err(|e| format!("failed to migrate {table}.{col}: {e}"))?;
      }
    }
    // Index for manifest-commit GC scans; created only after the kind
    // column migration above so pre-existing blobs tables do not fail.
    conn
      .execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_blobs_user_kind_created ON blobs(user_id, kind, created_at_ms);",
      )
      .map_err(|e| format!("failed to create blobs kind index: {e}"))?;
    // Adopt legacy web rows (created per entry, full-power, no expiry):
    // mark them web, expire 7 days after last use, and keep only the
    // most recent one per user so stale browser tokens stop working.
    let _ = conn.execute(
      "UPDATE devices SET kind = 'web', expires_at_ms = COALESCE(expires_at_ms, last_seen_ms + 604800000) WHERE kind = 'client' AND platform = 'web' AND name = 'Web User Center'",
      [],
    );
    let _ = conn.execute(
      "DELETE FROM devices WHERE kind = 'web' AND id NOT IN (SELECT id FROM devices d WHERE d.kind = 'web' AND d.last_seen_ms = (SELECT MAX(last_seen_ms) FROM devices WHERE user_id = d.user_id AND kind = 'web'))",
      [],
    );
    let _ = conn.execute(
      "DELETE FROM web_sessions WHERE consumed_at_ms IS NOT NULL OR expires_at_ms <= ?1",
      params![now_ms() as i64],
    );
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
    oauth::init_schema(&conn)?;
    if config.allow_register != RegisterMode::FirstOnly {
      // Existing paid (formerly buyout) accounts move to the 3-year
      // service model from their latest paid order. Grandfathered /
      // admin-granted buyout accounts without a paid order are untouched.
      let years = get_setting(&conn, "service_years")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|y| (1..=50).contains(y))
        .unwrap_or(3);
      conn
        .execute(
          &format!(
            "UPDATE users SET plan = 'paid',              paid_at_ms = (SELECT MAX(paid_at_ms) FROM orders WHERE orders.user_id = users.id AND orders.status = 'paid'),              paid_until_ms = CAST(strftime('%s', datetime((SELECT MAX(paid_at_ms) FROM orders WHERE orders.user_id = users.id AND orders.status = 'paid') / 1000, 'unixepoch', '+{years} years')) AS INTEGER) * 1000                + ((SELECT MAX(paid_at_ms) FROM orders WHERE orders.user_id = users.id AND orders.status = 'paid') % 1000)              WHERE plan = 'buyout' AND paid_until_ms IS NULL                AND EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id AND orders.status = 'paid' AND orders.paid_at_ms IS NOT NULL)"
          ),
          [],
        )
        .map_err(|e| format!("failed to migrate paid users to service term: {e}"))?;
    }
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
      auth_failures: Mutex::new(HashMap::new()),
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


// ----- brute-force guard (login / admin) -----
fn client_ip(headers: &HeaderMap) -> String {
  if let Some(v) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
    let v = v.trim();
    if !v.is_empty() { return v.to_string(); }
  }
  if let Some(v) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
    if let Some(first) = v.split(',').next() {
      let first = first.trim();
      if !first.is_empty() { return first.to_string(); }
    }
  }
  "unknown".to_string()
}

/// Returns Some(response) when the key is currently locked out.
fn auth_lockout_check(state: &AppState, key: &str) -> Option<Response> {
  let now = now_ms();
  if let Ok(map) = state.auth_failures.lock() {
    if let Some((_, locked_until)) = map.get(key) {
      if *locked_until > now {
        let secs = (*locked_until - now).div_ceil(1000);
        return Some(json_error(
          StatusCode::TOO_MANY_REQUESTS,
          "too_many_attempts",
          &format!("尝试次数过多，请 {secs} 秒后再试"),
        ));
      }
    }
  }
  None
}

/// Record a failed attempt; from the 5th consecutive failure the key is
/// locked with exponential backoff (30s doubling, capped at 15 minutes).
fn auth_record_failure(state: &AppState, key: &str) {
  let now = now_ms();
  if let Ok(mut map) = state.auth_failures.lock() {
    // Opportunistic cleanup so the map cannot grow unbounded.
    if map.len() > 4096 {
      map.retain(|_, (_, locked_until)| *locked_until > now);
    }
    let entry = map.entry(key.to_string()).or_insert((0, 0));
    entry.0 += 1;
    if entry.0 >= 5 {
      let shift = (entry.0 - 5).min(5);
      let lock_ms = (30_000u64 << shift).min(15 * 60 * 1000);
      entry.1 = now + lock_ms;
    }
  }
}

fn auth_record_success(state: &AppState, key: &str) {
  if let Ok(mut map) = state.auth_failures.lock() {
    map.remove(key);
  }
}

// ----- settings secret encryption (AES-256-GCM) -----
// SETTINGS_ENCRYPTION_KEY: base64 or hex encoded 32-byte key, injected via
// environment so it lives outside the DB. Without it, values are stored as
// before (personal instance compatibility); with it, epay_key is encrypted
// at rest and legacy plaintext is migrated on first read.
fn settings_encryption_key() -> Option<[u8; 32]> {
  let raw = std::env::var("SETTINGS_ENCRYPTION_KEY").ok()?;
  let raw = raw.trim();
  if raw.is_empty() { return None; }
  if let Ok(bytes) = BASE64_STANDARD.decode(raw) {
    if bytes.len() == 32 {
      let mut k = [0u8; 32];
      k.copy_from_slice(&bytes);
      return Some(k);
    }
  }
  if raw.len() == 64 {
    let mut k = [0u8; 32];
    for i in 0..32 {
      k[i] = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).ok()?;
    }
    return Some(k);
  }
  None
}

const ENC_PREFIX: &str = "enc:v1:";

fn encrypt_setting_value(plain: &str) -> String {
  if plain.is_empty() || plain.starts_with(ENC_PREFIX) {
    return plain.to_string();
  }
  let Some(key) = settings_encryption_key() else {
    return plain.to_string();
  };
  use aes_gcm::aead::{Aead, KeyInit};
  let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).expect("32-byte key");
  let mut nonce = [0u8; 12];
  OsRng.fill_bytes(&mut nonce);
  match cipher.encrypt(aes_gcm::Nonce::from_slice(&nonce), plain.as_bytes()) {
    Ok(ct) => {
      let mut buf = nonce.to_vec();
      buf.extend_from_slice(&ct);
      format!("{ENC_PREFIX}{}", BASE64_STANDARD.encode(buf))
    }
    Err(_) => plain.to_string(),
  }
}

fn decrypt_setting_value(stored: &str) -> String {
  let Some(b64) = stored.strip_prefix(ENC_PREFIX) else {
    return stored.to_string();
  };
  let Some(key) = settings_encryption_key() else {
    return String::new();
  };
  use aes_gcm::aead::{Aead, KeyInit};
  let Ok(buf) = BASE64_STANDARD.decode(b64) else {
    return String::new();
  };
  if buf.len() <= 12 { return String::new(); }
  let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).expect("32-byte key");
  match cipher.decrypt(aes_gcm::Nonce::from_slice(&buf[..12]), &buf[12..]) {
    Ok(pt) => String::from_utf8(pt).unwrap_or_default(),
    Err(_) => String::new(),
  }
}

// ----- TOTP two-factor authentication (RFC 6238, retired) -----
// Authenticator-app TOTP is intentionally disabled on every instance,
// including the personal first_only deployment. The legacy code and DB
// columns remain only for compatibility; TOTP_ENABLED and any previously
// stored binding must never re-enable an entry point or login challenge.
// Account security is provided by email verification codes and
// GitHub/Google/Microsoft OAuth instead.

fn totp_instance_enabled(_state: &AppState) -> bool {
  false
}

fn totp_disabled_error() -> Response {
  json_error(
    StatusCode::FORBIDDEN,
    "totp_disabled",
    "本实例未启用两步验证",
  )
}

const TOTP_ISSUER: &str = "智能组织引擎";
const TOTP_DIGITS: u32 = 6;
const TOTP_PERIOD_SECS: u64 = 30;
const RECOVERY_CODE_COUNT: usize = 8;

// SHA-1 implemented locally (like MD5 above) to avoid a new dependency;
// TOTP is the only consumer.
fn sha1_digest(input: &[u8]) -> [u8; 20] {
  let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
  let bit_len = (input.len() as u64).wrapping_mul(8);
  let mut msg = input.to_vec();
  msg.push(0x80);
  while msg.len() % 64 != 56 {
    msg.push(0);
  }
  msg.extend_from_slice(&bit_len.to_be_bytes());
  for chunk in msg.chunks_exact(64) {
    let mut w = [0u32; 80];
    for i in 0..16 {
      w[i] = u32::from_be_bytes([
        chunk[i * 4],
        chunk[i * 4 + 1],
        chunk[i * 4 + 2],
        chunk[i * 4 + 3],
      ]);
    }
    for i in 16..80 {
      w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
    for (i, &wi) in w.iter().enumerate() {
      let (f, k) = match i {
        0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
        20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
        _ => (b ^ c ^ d, 0xCA62C1D6),
      };
      let tmp = a
        .rotate_left(5)
        .wrapping_add(f)
        .wrapping_add(e)
        .wrapping_add(k)
        .wrapping_add(wi);
      e = d;
      d = c;
      c = b.rotate_left(30);
      b = a;
      a = tmp;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
  }
  let mut out = [0u8; 20];
  for (i, word) in h.iter().enumerate() {
    out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
  }
  out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
  let mut key_block = [0u8; 64];
  if key.len() > 64 {
    key_block[..20].copy_from_slice(&sha1_digest(key));
  } else {
    key_block[..key.len()].copy_from_slice(key);
  }
  let mut inner = Vec::with_capacity(64 + msg.len());
  inner.extend(key_block.iter().map(|b| b ^ 0x36));
  inner.extend_from_slice(msg);
  let inner_hash = sha1_digest(&inner);
  let mut outer = Vec::with_capacity(64 + 20);
  outer.extend(key_block.iter().map(|b| b ^ 0x5c));
  outer.extend_from_slice(&inner_hash);
  sha1_digest(&outer)
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
  let mut out = String::new();
  for chunk in data.chunks(5) {
    let mut buf = [0u8; 5];
    buf[..chunk.len()].copy_from_slice(chunk);
    let n = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
    let chars = match chunk.len() {
      1 => 2,
      2 => 4,
      3 => 5,
      4 => 7,
      _ => 8,
    };
    for i in 0..chars {
      let idx = ((n >> (35 - 5 * i)) & 0x1f) as usize;
      out.push(BASE32_ALPHABET[idx] as char);
    }
  }
  out
}

fn base32_decode(raw: &str) -> Option<Vec<u8>> {
  let clean: String = raw
    .chars()
    .filter(|c| !c.is_whitespace() && *c != '-')
    .collect::<String>()
    .to_ascii_uppercase();
  let clean = clean.trim_end_matches('=');
  if clean.is_empty() {
    return None;
  }
  let mut out = Vec::with_capacity(clean.len() * 5 / 8);
  let mut acc: u32 = 0;
  let mut bits: u32 = 0;
  for c in clean.bytes() {
    let val = match c {
      b'A'..=b'Z' => c - b'A',
      b'2'..=b'7' => c - b'2' + 26,
      _ => return None,
    };
    acc = (acc << 5) | val as u32;
    bits += 5;
    if bits >= 8 {
      bits -= 8;
      out.push((acc >> bits) as u8);
    }
  }
  if out.is_empty() {
    None
  } else {
    Some(out)
  }
}

fn hotp_code(secret: &[u8], counter: u64, digits: u32) -> String {
  let mac = hmac_sha1(secret, &counter.to_be_bytes());
  let offset = (mac[19] & 0x0f) as usize;
  let binary = ((mac[offset] as u32 & 0x7f) << 24)
    | ((mac[offset + 1] as u32) << 16)
    | ((mac[offset + 2] as u32) << 8)
    | (mac[offset + 3] as u32);
  let modulus = 10u32.pow(digits);
  format!("{:0width$}", binary % modulus, width = digits as usize)
}

fn totp_code_at(secret: &[u8], unix_secs: u64) -> String {
  hotp_code(secret, unix_secs / TOTP_PERIOD_SECS, TOTP_DIGITS)
}

/// Current 6-digit code for a base32 secret. Exposed for tests and for
/// clients that mirror the algorithm; the secret itself never leaves
/// the server after setup.
pub fn totp_current_code(secret_base32: &str) -> Option<String> {
  let secret = base32_decode(secret_base32)?;
  Some(totp_code_at(&secret, now_ms() / 1000))
}

fn normalize_totp_code(raw: &str) -> String {
  raw.chars().filter(|c| !c.is_whitespace() && *c != '-').collect()
}

/// Verify a 6-digit code against the current step with +/-1 step
/// tolerance for clock skew.
fn verify_totp_code(secret_base32: &str, raw_code: &str) -> bool {
  let code = normalize_totp_code(raw_code);
  if code.len() != TOTP_DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
    return false;
  }
  let Some(secret) = base32_decode(secret_base32) else {
    return false;
  };
  let counter = (now_ms() / 1000) / TOTP_PERIOD_SECS;
  [-1i64, 0, 1].iter().any(|delta| {
    let c = counter as i64 + delta;
    c >= 0 && constant_time_eq(hotp_code(&secret, c as u64, TOTP_DIGITS).as_bytes(), code.as_bytes())
  })
}

fn generate_totp_secret() -> String {
  let mut raw = [0u8; 20];
  OsRng.fill_bytes(&mut raw);
  base32_encode(&raw)
}

fn otpauth_url(account: &str, secret_base32: &str) -> String {
  format!(
    "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
    url_encode(TOTP_ISSUER),
    url_encode(account),
    secret_base32,
    url_encode(TOTP_ISSUER),
    TOTP_DIGITS,
    TOTP_PERIOD_SECS,
  )
}

// Recovery codes: 8 one-time codes, shown once at setup, stored only
// as SHA-256 hashes of the normalized (upper-case, separator-free)
// form in users.recovery_codes_hash (JSON array).
fn generate_recovery_codes() -> Vec<String> {
  (0..RECOVERY_CODE_COUNT)
    .map(|_| {
      let mut raw = [0u8; 5];
      OsRng.fill_bytes(&mut raw);
      let hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();
      format!("{}-{}", &hex[..5], &hex[5..])
    })
    .collect()
}

fn normalize_recovery_code(raw: &str) -> String {
  raw.chars()
    .filter(|c| c.is_ascii_alphanumeric())
    .collect::<String>()
    .to_ascii_uppercase()
}

fn hash_recovery_code(normalized: &str) -> String {
  sha256_hex(normalized.as_bytes())
}

fn recovery_hashes_json(codes: &[String]) -> String {
  let hashes: Vec<String> = codes
    .iter()
    .map(|c| hash_recovery_code(&normalize_recovery_code(c)))
    .collect();
  serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".to_string())
}

fn parse_recovery_hashes(stored: Option<&str>) -> Vec<String> {
  stored
    .and_then(|v| serde_json::from_str::<Vec<String>>(v).ok())
    .unwrap_or_default()
}

/// Accept either a dynamic code or a recovery code.
/// None = rejected; Some(None) = dynamic code matched;
/// Some(Some(remaining)) = recovery code matched and must be consumed
/// by persisting `remaining` as the new hash list.
fn verify_totp_or_recovery(
  secret_base32: &str,
  recovery_hashes: &[String],
  raw_code: &str,
) -> Option<Option<Vec<String>>> {
  if verify_totp_code(secret_base32, raw_code) {
    return Some(None);
  }
  let normalized = normalize_recovery_code(raw_code);
  if normalized.len() < 8 {
    return None;
  }
  let digest = hash_recovery_code(&normalized);
  let mut remaining: Vec<String> = Vec::with_capacity(recovery_hashes.len());
  let mut matched = false;
  for hash in recovery_hashes {
    if !matched && constant_time_eq(hash.as_bytes(), digest.as_bytes()) {
      matched = true;
    } else {
      remaining.push(hash.clone());
    }
  }
  if matched {
    Some(Some(remaining))
  } else {
    None
  }
}

/// Decrypt a stored user TOTP secret, migrating legacy plaintext to
/// ciphertext when an encryption key has since been configured.
fn resolve_totp_secret(conn: &Connection, user_id: &str, stored: &str) -> String {
  let plain = decrypt_setting_value(stored);
  if !stored.is_empty() && !stored.starts_with(ENC_PREFIX) && settings_encryption_key().is_some() {
    let enc = encrypt_setting_value(stored);
    if enc != stored {
      let _ = conn.execute(
        "UPDATE users SET totp_secret_enc = ?1 WHERE id = ?2",
        params![enc, user_id],
      );
    }
  }
  plain
}

fn totp_setup_response(account: &str, secret: &str, recovery_codes: &[String], stored: &str) -> Value {
  json!({
    "ok": true,
    "enabled": false,
    "pending": true,
    "secret": secret,
    "otpauthUrl": otpauth_url(account, secret),
    "recoveryCodes": recovery_codes,
    "issuer": TOTP_ISSUER,
    "account": account,
    "algorithm": "SHA1",
    "digits": TOTP_DIGITS,
    "period": TOTP_PERIOD_SECS,
    "secretEncrypted": stored.starts_with(ENC_PREFIX),
  })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpCodeReq {
  totp_code: Option<String>,
  code: Option<String>,
  recovery_code: Option<String>,
}

impl TotpCodeReq {
  fn provided_code(&self) -> Option<&str> {
    self
      .totp_code
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty())
      .or_else(|| self.code.as_deref().map(str::trim).filter(|v| !v.is_empty()))
      .or_else(|| {
        self
          .recovery_code
          .as_deref()
          .map(str::trim)
          .filter(|v| !v.is_empty())
      })
  }
}

/// POST /v1/auth/totp/setup (Bearer). Generates a pending secret +
/// recovery codes; TOTP stays disabled until /enable confirms a code.
/// Re-running setup while pending rotates the pending secret.
async fn totp_setup_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let enabled: i64 = conn
    .query_row(
      "SELECT totp_enabled FROM users WHERE id = ?1",
      params![authed.user_id],
      |r| r.get(0),
    )
    .unwrap_or(0);
  if enabled != 0 {
    return json_error(
      StatusCode::CONFLICT,
      "totp_already_enabled",
      "两步验证已启用，请先关闭后再重新绑定",
    );
  }
  let secret = generate_totp_secret();
  let recovery_codes = generate_recovery_codes();
  let stored = encrypt_setting_value(&secret);
  if conn
    .execute(
      "UPDATE users SET totp_secret_enc = ?1, totp_enabled = 0, recovery_codes_hash = ?2 WHERE id = ?3",
      params![stored, recovery_hashes_json(&recovery_codes), authed.user_id],
    )
    .is_err()
  {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_update", "保存两步验证密钥失败");
  }
  Json(totp_setup_response(&authed.username, &secret, &recovery_codes, &stored)).into_response()
}

/// POST /v1/auth/totp/enable (Bearer, {totpCode}). Confirms the
/// pending secret with a dynamic code and enables TOTP.
async fn totp_enable_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<TotpCodeReq>,
) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let lock_key = format!("totp:{}:{}", client_ip(&headers), authed.user_id);
  if let Some(resp) = auth_lockout_check(&state, &lock_key) {
    return resp;
  }
  let Some(code) = req.provided_code() else {
    return json_error(StatusCode::BAD_REQUEST, "totp_code_required", "请输入动态验证码");
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(Option<String>, i64, Option<String>)> = conn
    .query_row(
      "SELECT totp_secret_enc, totp_enabled, recovery_codes_hash FROM users WHERE id = ?1",
      params![authed.user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .ok()
    .flatten();
  let Some((secret_enc, enabled, recovery_hash)) = row else {
    return json_error(StatusCode::NOT_FOUND, "user_not_found", "账号不存在");
  };
  if enabled != 0 {
    return json_error(StatusCode::CONFLICT, "totp_already_enabled", "两步验证已启用");
  }
  let stored = secret_enc.unwrap_or_default();
  if stored.is_empty() {
    return json_error(
      StatusCode::CONFLICT,
      "totp_not_setup",
      "尚未生成两步验证密钥，请先绑定",
    );
  }
  let secret = resolve_totp_secret(&conn, &authed.user_id, &stored);
  if !verify_totp_code(&secret, code) {
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_totp_code", "动态验证码错误");
  }
  if conn
    .execute(
      "UPDATE users SET totp_enabled = 1 WHERE id = ?1",
      params![authed.user_id],
    )
    .is_err()
  {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_update", "启用两步验证失败");
  }
  auth_record_success(&state, &lock_key);
  Json(json!({
    "ok": true,
    "enabled": true,
    "pending": false,
    "recoveryCodesRemaining": parse_recovery_hashes(recovery_hash.as_deref()).len(),
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TotpDisableReq {
  // Optional at the extractor level so a body without it still reaches
  // the handler (instance gate / explicit 400) instead of a bare 422.
  password: Option<String>,
  totp_code: Option<String>,
  code: Option<String>,
  recovery_code: Option<String>,
}

/// POST /v1/auth/totp/disable (Bearer, {password, totpCode}).
/// totpCode may be a dynamic code or a one-time recovery code.
async fn totp_disable_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<TotpDisableReq>,
) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let lock_key = format!("totp:{}:{}", client_ip(&headers), authed.user_id);
  if let Some(resp) = auth_lockout_check(&state, &lock_key) {
    return resp;
  }
  let code = req
    .totp_code
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .or_else(|| req.code.as_deref().map(str::trim).filter(|v| !v.is_empty()))
    .or_else(|| {
      req
        .recovery_code
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    });
  let Some(code) = code else {
    return json_error(StatusCode::BAD_REQUEST, "totp_code_required", "请输入动态验证码");
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(String, Option<String>, i64, Option<String>)> = conn
    .query_row(
      "SELECT password_hash, totp_secret_enc, totp_enabled, recovery_codes_hash FROM users WHERE id = ?1",
      params![authed.user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .optional()
    .ok()
    .flatten();
  let Some((pwd_hash, secret_enc, enabled, recovery_hash)) = row else {
    return json_error(StatusCode::NOT_FOUND, "user_not_found", "账号不存在");
  };
  if enabled == 0 {
    return json_error(StatusCode::CONFLICT, "totp_not_enabled", "两步验证未启用");
  }
  let password = req.password.as_deref().unwrap_or("");
  if password.is_empty() {
    return json_error(StatusCode::BAD_REQUEST, "invalid_password", "请输入密码确认");
  }
  if !verify_password(password, &pwd_hash) {
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "密码错误");
  }
  let stored = secret_enc.unwrap_or_default();
  let secret = resolve_totp_secret(&conn, &authed.user_id, &stored);
  let hashes = parse_recovery_hashes(recovery_hash.as_deref());
  if verify_totp_or_recovery(&secret, &hashes, code).is_none() {
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_totp_code", "动态验证码错误");
  }
  if conn
    .execute(
      "UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, recovery_codes_hash = NULL WHERE id = ?1",
      params![authed.user_id],
    )
    .is_err()
  {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_update", "关闭两步验证失败");
  }
  auth_record_success(&state, &lock_key);
  Json(json!({ "ok": true, "enabled": false, "pending": false })).into_response()
}

/// GET /v1/auth/totp/status (Bearer).
async fn totp_status_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(Option<String>, i64, Option<String>)> = conn
    .query_row(
      "SELECT totp_secret_enc, totp_enabled, recovery_codes_hash FROM users WHERE id = ?1",
      params![authed.user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .ok()
    .flatten();
  let Some((secret_enc, enabled, recovery_hash)) = row else {
    return json_error(StatusCode::NOT_FOUND, "user_not_found", "账号不存在");
  };
  let stored = secret_enc.unwrap_or_default();
  Json(json!({
    "ok": true,
    "instanceEnabled": true,
    "enabled": enabled != 0,
    "pending": enabled == 0 && !stored.is_empty(),
    "recoveryCodesRemaining": if enabled != 0 {
      parse_recovery_hashes(recovery_hash.as_deref()).len()
    } else {
      0
    },
    "secretEncrypted": stored.starts_with(ENC_PREFIX),
  }))
  .into_response()
}

// ----- admin TOTP (settings key `admin_totp`, personal instance only) -----
// Stored as JSON {secretEnc, enabled, recoveryHashes}; secretEnc goes
// through the same AES-GCM settings encryption as user secrets. When
// enabled, every /v1/admin/* call must also carry X-Admin-Totp with a
// dynamic code (or a one-time recovery code, consumed on use). When
// not bound, admin auth is unchanged.

#[derive(Clone)]
struct AdminTotp {
  secret_enc: String,
  enabled: bool,
  recovery_hashes: Vec<String>,
}

fn load_admin_totp(conn: &Connection) -> Option<AdminTotp> {
  let raw = get_setting(conn, "admin_totp")?;
  if raw.trim().is_empty() {
    return None;
  }
  let value: Value = serde_json::from_str(&raw).ok()?;
  Some(AdminTotp {
    secret_enc: value
      .get("secretEnc")
      .and_then(|v| v.as_str())
      .unwrap_or_default()
      .to_string(),
    enabled: value
      .get("enabled")
      .and_then(|v| v.as_bool())
      .unwrap_or(false),
    recovery_hashes: value
      .get("recoveryHashes")
      .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
      .unwrap_or_default(),
  })
}

fn save_admin_totp(conn: &Connection, totp: &AdminTotp) -> Result<(), rusqlite::Error> {
  let value = json!({
    "secretEnc": totp.secret_enc,
    "enabled": totp.enabled,
    "recoveryHashes": totp.recovery_hashes,
  });
  set_setting(conn, "admin_totp", &value.to_string())
}

fn resolve_admin_totp_secret(conn: &Connection, totp: &mut AdminTotp) -> String {
  let plain = decrypt_setting_value(&totp.secret_enc);
  if !totp.secret_enc.is_empty()
    && !totp.secret_enc.starts_with(ENC_PREFIX)
    && settings_encryption_key().is_some()
  {
    let enc = encrypt_setting_value(&totp.secret_enc);
    if enc != totp.secret_enc {
      totp.secret_enc = enc;
      let _ = save_admin_totp(conn, totp);
    }
  }
  plain
}

pub const DATA_GRACE_DAYS: i64 = 30;

/// Delete sync ciphertext/blobs for paid accounts whose service expired
/// more than DATA_GRACE_DAYS ago (and whose trial/grace extension has
/// also ended). Account and devices remain so the user can renew and
/// start fresh; orders are anonymized and retained for accounting.
pub fn cleanup_expired_service_data(state: &AppState) -> usize {
  if state.config.allow_register == RegisterMode::FirstOnly {
    return 0;
  }
  let cutoff = now_ms() as i64 - DATA_GRACE_DAYS * 86_400_000;
  let user_ids: Vec<String> = {
    let Ok(mut conn) = state.db.lock() else { return 0 };
    let ids: Vec<String> = {
      let Ok(mut stmt) = conn.prepare(
        "SELECT id FROM users WHERE plan = 'paid' AND paid_until_ms IS NOT NULL          AND paid_until_ms <= ?1          AND (trial_expires_at_ms IS NULL OR trial_expires_at_ms <= ?2)          AND (EXISTS (SELECT 1 FROM snapshots WHERE snapshots.user_id = users.id)            OR EXISTS (SELECT 1 FROM events WHERE events.user_id = users.id)            OR EXISTS (SELECT 1 FROM blobs WHERE blobs.user_id = users.id)            OR EXISTS (SELECT 1 FROM snapshot_manifests WHERE snapshot_manifests.user_id = users.id)            OR EXISTS (SELECT 1 FROM orders WHERE orders.user_id = users.id))",
      ) else { return 0 };
      let now = now_ms() as i64;
      let Ok(rows) = stmt.query_map(params![cutoff, now], |r| r.get::<_, String>(0)) else {
        return 0;
      };
      rows.flatten().collect()
    };
    if ids.is_empty() {
      return 0;
    }
    let Ok(tx) = conn.transaction() else { return 0 };
    for user_id in &ids {
      let _ = tx.execute(
        "UPDATE orders SET user_id = NULL, notify_raw = NULL WHERE user_id = ?1",
        params![user_id],
      );
      let _ = tx.execute("DELETE FROM blobs WHERE user_id = ?1", params![user_id]);
      let _ = tx.execute("DELETE FROM events WHERE user_id = ?1", params![user_id]);
      let _ = tx.execute("DELETE FROM snapshots WHERE user_id = ?1", params![user_id]);
      let _ = tx.execute(
        "DELETE FROM snapshot_manifests WHERE user_id = ?1",
        params![user_id],
      );
    }
    if tx.commit().is_err() {
      return 0;
    }
    ids
  };
  for user_id in &user_ids {
    state.disconnect_user(user_id);
    let safe_user = user_id
      .chars()
      .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
      .collect::<String>();
    if !safe_user.is_empty() {
      let _ = std::fs::remove_dir_all(state.blobs_dir.join(safe_user));
    }
  }
  user_ids.len()
}

pub fn build_router(state: Arc<AppState>) -> Router {
  // Data-retention sweep: once at startup, then hourly. The grace
  // period is the deletion reminder window (client/landing/privacy
  // copy states the deletion date in advance).
  {
    let sweep_state = state.clone();
    tokio::spawn(async move {
      loop {
        let _ = cleanup_expired_service_data(&sweep_state);
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
      }
    });
  }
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
    .route("/v1/auth/oauth/providers", get(oauth::providers_handler))
    .route("/v1/auth/oauth/start", post(oauth::start_handler))
    .route("/v1/auth/oauth/poll", post(oauth::poll_handler))
    .route("/v1/auth/oauth/bind/start", post(oauth::bind_start_handler))
    .route("/v1/auth/oauth/unbind", post(oauth::unbind_handler))
    .route("/v1/auth/oauth/:provider", delete(oauth::unbind_path_handler))
    .route("/v1/auth/password/change", post(change_password_handler))
    .route("/v1/auth/password/reset", post(reset_password_handler))
    .route(
      "/v1/auth/oauth/:provider/callback",
      get(oauth::callback_handler),
    )
    .route(
      "/v1/auth/profile",
      get(profile_handler).put(put_profile_handler),
    )
    .route("/v1/auth/totp/setup", post(totp_setup_handler))
    .route("/v1/auth/totp/enable", post(totp_enable_handler))
    .route("/v1/auth/totp/disable", post(totp_disable_handler))
    .route("/v1/auth/totp/status", get(totp_status_handler))
    .route(
      "/v1/auth/avatar",
      axum::routing::put(put_avatar_handler).delete(delete_avatar_handler),
    )
    .route("/v1/snapshot", get(get_snapshot_handler).put(put_snapshot_handler))
    .route(
      "/v1/snapshot/large",
      get(get_large_snapshot_handler).put(put_large_snapshot_handler),
    )
    .route("/v1/events", get(get_events_handler).post(post_events_handler))
    .route("/v1/ws", get(ws_handler))
    .route(
      "/v1/blobs/:sha256",
      get(get_blob_handler).put(put_blob_handler).head(head_blob_handler),
    )
    .route("/v1/pay/config", get(pay_config_handler))
    .route("/v1/app/version", get(app_version_handler))
    .route("/v1/app/announcement", get(announcement_handler))
    .route(
      "/v1/pay/orders",
      post(create_order_handler).get(list_my_orders_handler),
    )
    .route("/v1/pay/orders/:id", get(get_order_handler))
    .route("/v1/pay/notify", get(pay_notify_handler).post(pay_notify_handler))
    .route("/v1/pay/return", get(pay_return_handler))
    .route("/v1/feedback", post(submit_feedback_handler))
    .route("/admin", get(admin_page_handler))
    .route("/account", get(account_page_handler))
    .route("/logos/:name", get(pay_logo_handler))
    .route("/v1/auth/web-session", post(web_session_create_handler))
    .route("/v1/auth/web-session/exchange", post(web_session_exchange_handler))
    .route("/v1/admin/overview", get(admin_overview_handler))
    .route(
      "/v1/admin/settings",
      get(admin_get_settings_handler).put(admin_put_settings_handler),
    )
    .route("/v1/admin/password", post(admin_change_password_handler))
    .route("/v1/admin/totp/setup", post(admin_totp_setup_handler))
    .route("/v1/admin/totp/enable", post(admin_totp_enable_handler))
    .route("/v1/admin/totp/disable", post(admin_totp_disable_handler))
    .route("/v1/admin/totp/status", get(admin_totp_status_handler))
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
    .route(
      "/v1/admin/users/:id/reset-password",
      post(admin_reset_password_handler),
    )
    .route(
      "/v1/admin/users/:id/unbind-oauth",
      post(admin_unbind_oauth_handler),
    )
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
    .route("/v1/admin/audit-logs", get(admin_list_audit_logs_handler))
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
  if raw.chars().count() < 8 || raw.len() > 256 {
    return Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_password",
      "密码长度需在 8~256 个字符之间",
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
  /// 'client' for app device sessions, 'web' for the browser user
  /// center. Web sessions expire and have a reduced scope.
  kind: String,
  entitlement: Entitlement,
}

/// Web user-center sessions live 7 days, then the user re-enters from
/// the client (which mints a fresh one-time code).
const WEB_SESSION_TTL_MS: i64 = 7 * 86_400_000;

/// Reject browser user-center tokens on client-only surfaces (sync
/// data, device management, minting new web codes, ...). User-center
/// functions (profile, bind email/OAuth, password, orders, export,
/// delete account) stay available to web sessions.
fn require_client_scope(authed: &AuthedDevice) -> Result<(), Response> {
  if authed.kind == "web" {
    return Err(json_error(
      StatusCode::FORBIDDEN,
      "web_session_scope",
      "网页用户中心会话不能执行此操作，请在客户端操作",
    ));
  }
  Ok(())
}

/// Drop unredeemed one-time web codes. With `device_id`, only codes
/// issued by that device; without, every code of the user.
fn delete_web_codes(conn: &Connection, user_id: &str, device_id: Option<&str>) {
  match device_id {
    Some(device_id) => {
      let _ = conn.execute(
        "DELETE FROM web_sessions WHERE user_id = ?1 AND device_id = ?2 AND consumed_at_ms IS NULL",
        params![user_id, device_id],
      );
    }
    None => {
      let _ = conn.execute(
        "DELETE FROM web_sessions WHERE user_id = ?1 AND consumed_at_ms IS NULL",
        params![user_id],
      );
    }
  }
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
  let row: Option<(String, String, String, String, Option<i64>, Option<i64>, Option<i64>, i64, i64, String, Option<i64>)> = conn
    .query_row(
      r#"
      SELECT d.id, d.user_id, u.username, u.plan, u.trial_expires_at_ms,
             u.paid_at_ms, u.paid_until_ms, u.disabled,
             (u.id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1)),
             d.kind, d.expires_at_ms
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
          r.get(8)?,
          r.get(9)?,
          r.get(10)?,
        ))
      },
    )
    .optional()
    .map_err(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_error", "数据库读取失败"))?;
  let Some((device_id, user_id, username, plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled, is_first, kind, expires_at_ms)) =
    row
  else {
    return Err(json_error(
      StatusCode::UNAUTHORIZED,
      "invalid_token",
      "登录令牌已失效或设备已被下线",
    ));
  };
  if let Some(expires_at_ms) = expires_at_ms {
    if expires_at_ms <= now_ms() as i64 {
      // Expired (web) session: remove the row so the token stays dead.
      let _ = conn.execute(
        "DELETE FROM devices WHERE id = ?1 AND user_id = ?2",
        params![device_id, user_id],
      );
      return Err(json_error(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "登录令牌已失效，请从客户端重新进入",
      ));
    }
  }
  let entitlement = Entitlement {
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    paid_until_ms,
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
    kind,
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
      "UPDATE devices SET name = ?1, platform = ?2, token_hash = ?3, last_seen_ms = ?4 WHERE id = ?5 AND user_id = ?6 AND kind = 'client'",
      params![clean_name, clean_platform, token_hash, ts, existing_id, user_id],
    )?;
    if updated > 0 {
      return Ok((existing_id.clone(), token));
    }
  }

  let stale_cutoff = ts - 7 * 86_400_000;
  let same_kind_ids: Vec<String> = {
    let mut stmt = conn.prepare(
      "SELECT id FROM devices WHERE user_id = ?1 AND name = ?2 AND platform = ?3 AND last_seen_ms < ?4 AND kind = 'client'",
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
    "INSERT INTO devices (id, user_id, name, platform, token_hash, created_at_ms, last_seen_ms, kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'client')",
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
        "originalPriceCents": settings.original_price_cents,
        "serviceYears": settings.service_years,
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
    "instanceMode": state.config.allow_register.instance_mode(),
    "registrationOpen": registration_open,
    "hasUsers": has_users,
    "requiresInviteCode": state.config.invite_code.is_some(),
    "emailAuth": email_auth,
    "commerce": commerce,
    "features": { "snapshotLargeV1": true },
    "snapshotLarge": {
      "maxChunks": MAX_LARGE_SNAPSHOT_CHUNKS,
      "maxTotalBytes": MAX_LARGE_SNAPSHOT_BYTES,
      "maxBlobBytes": state.config.max_blob_bytes,
    },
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
    let owner_password_set: Option<i64> = tx
      .query_row(
        "SELECT password_set FROM users WHERE email = ?1",
        params![email],
        |r| r.get(0),
      )
      .optional()
      .ok()
      .flatten();
    if let Some(owner_password_set) = owner_password_set {
      // A passwordless (OAuth-created) account cannot "just log in" with
      // this email + a password; guide it to provider login / binding.
      let message = if owner_password_set == 0 {
        "该邮箱已通过授权登录注册，请使用授权登录，或登录后在用户中心绑定邮箱"
      } else {
        "该邮箱已注册，请直接登录"
      };
      return json_error(StatusCode::CONFLICT, "email_taken", message);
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
      "INSERT INTO users (id, username, password_hash, created_at_ms, plan, trial_expires_at_ms, paid_at_ms, disabled, privacy_consent_at, privacy_consent_version, email, nickname, email_verified) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12)",
      params![user_id, username, pwd_hash, ts, plan, trial_expires_at_ms, paid_at_ms, consent_at, consent_version, reg_email, reg_nickname, reg_email.is_some() as i64],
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
    paid_until_ms: None,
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
  if let Some(obj) = body.as_object_mut() {
    obj.insert("passwordSet".to_string(), json!(true));
    obj.insert("hasPassword".to_string(), json!(true));
    obj.insert("emailVerified".to_string(), json!(reg_email.is_some()));
    obj.insert(
      "oauthIdentities".to_string(),
      oauth::identities_json(&conn, &user_id),
    );
  }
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
  /// Dynamic TOTP code, or a one-time recovery code (personal instance
  /// only, when the account has TOTP enabled).
  totp_code: Option<String>,
  recovery_code: Option<String>,
}

async fn login_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<LoginReq>,
) -> Response {
  let username = match normalize_username(&req.username) {
    Ok(u) => u,
    Err(resp) => return resp,
  };
  let lock_key = format!("login:{}:{}", client_ip(&headers), username);
  if let Some(resp) = auth_lockout_check(&state, &lock_key) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  #[allow(clippy::type_complexity)]
  let row: Option<(
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    i64,
    i64,
    Option<String>,
    i64,
    Option<String>,
  )> = conn
    .query_row(
      r#"
      SELECT id, password_hash, plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled,
             (id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1)),
             totp_secret_enc, totp_enabled, recovery_codes_hash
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
  let Some((
    user_id,
    pwd_hash,
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    paid_until_ms,
    disabled,
    is_first,
    totp_secret_enc,
    totp_enabled,
    recovery_codes_hash,
  )) = row
  else {
    // Burn the same PBKDF2 work as a real verify so response timing does
    // not reveal whether the username exists.
    let _ = verify_password(&req.password, DUMMY_PASSWORD_HASH);
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误");
  };
  if !verify_password(&req.password, &pwd_hash) {
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_credentials", "用户名或密码错误");
  }
  let entitlement = Entitlement {
    plan,
    trial_expires_at_ms,
    paid_at_ms,
    paid_until_ms,
    disabled: disabled != 0,
    exempt: state.config.allow_register == RegisterMode::FirstOnly && is_first != 0,
  };
  if entitlement.disabled {
    return account_disabled_error(&entitlement);
  }
  // TOTP second factor (personal instance only). The failure counter is
  // only cleared after the second factor passes, so a correct password
  // alone cannot reset the brute-force lockout between code guesses.
  let totp_active = totp_instance_enabled(&state) && totp_enabled != 0;
  if totp_active {
    let provided = req
      .totp_code
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty())
      .or_else(|| {
        req
          .recovery_code
          .as_deref()
          .map(str::trim)
          .filter(|v| !v.is_empty())
      });
    let Some(code) = provided else {
      return (
        StatusCode::UNAUTHORIZED,
        Json(json!({
          "error": "totp_required",
          "totpRequired": true,
          "message": "请输入动态验证码",
        })),
      )
        .into_response();
    };
    let stored_secret = totp_secret_enc.clone().unwrap_or_default();
    let secret = resolve_totp_secret(&conn, &user_id, &stored_secret);
    let hashes = parse_recovery_hashes(recovery_codes_hash.as_deref());
    match verify_totp_or_recovery(&secret, &hashes, code) {
      None => {
        auth_record_failure(&state, &lock_key);
        return (
          StatusCode::UNAUTHORIZED,
          Json(json!({
            "error": "invalid_totp_code",
            "totpRequired": true,
            "message": "动态验证码错误",
          })),
        )
          .into_response();
      }
      Some(Some(remaining)) => {
        // Recovery code consumed: persist the remaining hashes.
        let _ = conn.execute(
          "UPDATE users SET recovery_codes_hash = ?1 WHERE id = ?2",
          params![serde_json::to_string(&remaining).unwrap_or_else(|_| "[]".to_string()), user_id],
        );
      }
      Some(None) => {}
    }
  }
  auth_record_success(&state, &lock_key);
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
    "totpEnabled": totp_active,
  });
  add_email_fields(&mut body, &login_email, &login_nickname);
  if let Some(obj) = body.as_object_mut() {
    let pwd_set = oauth::password_set(&conn, &user_id);
    obj.insert("passwordSet".to_string(), json!(pwd_set));
    obj.insert("hasPassword".to_string(), json!(pwd_set));
    obj.insert(
      "emailVerified".to_string(),
      json!(login_email.is_some()),
    );
    obj.insert(
      "oauthIdentities".to_string(),
      oauth::identities_json(&conn, &user_id),
    );
  }
  add_entitlement_fields(&mut body, &entitlement);
  if entitlement.trial_expired() {
    // Restricted state: token is still issued (in this body) so the client
    // can call profile / pay endpoints, but sync endpoints reject with the
    // same trial_expired error until service is activated.
    if let Some(obj) = body.as_object_mut() {
      obj.insert("error".to_string(), json!("trial_expired"));
      obj.insert(
        "message".to_string(),
        json!("试用已到期，开通 3 年服务后可继续同步；当前仅可查看账号与完成支付"),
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let mut stmt = match conn.prepare(
    "SELECT id, name, platform, created_at_ms, last_seen_ms, kind, expires_at_ms FROM devices WHERE user_id = ?1 ORDER BY last_seen_ms DESC",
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
    let kind: String = r.get(5)?;
    let expires_at_ms: Option<i64> = r.get(6)?;
    Ok(json!({
      "deviceId": id,
      "deviceName": if kind == "web" { "网页用户中心".to_string() } else { name },
      "platform": platform,
      "kind": kind,
      "createdAtMs": created_at_ms,
      "lastSeenMs": last_seen_ms,
      "expiresAtMs": expires_at_ms,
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  let clean_target = device_id.trim().to_string();
  let changed = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let changed = conn
      .execute(
        "DELETE FROM devices WHERE id = ?1 AND user_id = ?2",
        params![clean_target, authed.user_id],
      )
      .unwrap_or(0);
    if changed > 0 {
      // Kicking a device also revokes web codes it issued.
      delete_web_codes(&conn, &authed.user_id, Some(&clean_target));
    }
    changed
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
    // Logging out revokes web codes this device issued but nobody
    // redeemed yet.
    delete_web_codes(&conn, &authed.user_id, Some(&authed.device_id));
  }
  state.disconnect_device(&authed.user_id, &authed.device_id);
  Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteAccountReq {
  #[serde(default)]
  password: Option<String>,
  /// Email verification code (purpose=delete_account) sent to the bound
  /// email; the verification path for passwordless OAuth accounts.
  #[serde(default, alias = "code")]
  email_code: Option<String>,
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
  let row: Option<(String, i64, Option<String>)> = match state.db.lock() {
    Ok(conn) => conn
      .query_row(
        "SELECT password_hash, password_set, CASE WHEN email_verified != 0 THEN email END FROM users WHERE id = ?1",
        params![authed.user_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
      )
      .optional()
      .ok()
      .flatten(),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let Some((pwd_hash, password_set, bound_email)) = row else {
    return json_error(StatusCode::UNAUTHORIZED, "invalid_token", "账号不存在或已注销");
  };
  if password_set != 0 {
    let password = req.password.as_deref().unwrap_or("");
    if password.is_empty() {
      return json_error(StatusCode::BAD_REQUEST, "invalid_password", "请输入密码确认注销");
    }
    if !verify_password(password, &pwd_hash) {
      // 403 (not 401) so clients do not treat a typo as session expiry.
      return json_error(StatusCode::FORBIDDEN, "password_incorrect", "密码不正确，注销未执行");
    }
  } else {
    // Passwordless (OAuth-created) account: verify with a code sent to
    // the bound email instead of a password that does not exist.
    let Some(email) = bound_email
      .as_deref()
      .map(str::trim)
      .filter(|e| !e.is_empty())
      .map(|e| e.to_ascii_lowercase())
    else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "email_not_bound",
        "当前账号未设置密码也未绑定邮箱，请先绑定邮箱或设置密码后再注销",
      );
    };
    let Some(code) = req
      .email_code
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty())
    else {
      return json_error(
        StatusCode::BAD_REQUEST,
        "email_code_required",
        "请输入邮箱验证码确认注销",
      );
    };
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    if let Err(resp) = verify_email_code(&conn, &email, "delete_account", code) {
      return resp;
    }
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
      tx.execute(
        "DELETE FROM snapshot_manifests WHERE user_id = ?1",
        params![authed.user_id],
      )?;
      tx.execute("DELETE FROM web_sessions WHERE user_id = ?1", params![authed.user_id])?;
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
  let (avatar, email, nickname, totp_enabled, identities, pwd_set) = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let (email, nickname, totp_enabled, pwd_set) = conn
      .query_row(
        "SELECT email, nickname, totp_enabled, password_set, email_verified FROM users WHERE id = ?1",
        params![authed.user_id],
        |r| {
          Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
          ))
        },
      )
      .optional()
      .ok()
      .flatten()
      .map(|(email, nickname, totp, pwd, verified)| {
        // users.email only counts as the bound account email once the
        // user confirmed it with a verification code.
        (
          if verified != 0 { email } else { None },
          nickname,
          totp,
          pwd,
        )
      })
      .unwrap_or((None, None, 0, 1));
    (
      user_avatar_url(&conn, &authed.user_id),
      email,
      nickname,
      totp_enabled != 0,
      oauth::identities_json(&conn, &authed.user_id),
      pwd_set != 0,
    )
  };
  let mut body = json!({
    "userId": authed.user_id,
    "username": authed.username,
    "avatarUrl": avatar,
    "email": email,
    "nickname": nickname,
    "totpEnabled": totp_instance_enabled(&state) && totp_enabled,
    "oauthIdentities": identities,
    "passwordSet": pwd_set,
    "hasPassword": pwd_set,
    "emailVerified": email.is_some(),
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  if let Ok(conn) = state.db.lock() {
    let _ = conn.execute(
      "UPDATE users SET avatar_url = NULL WHERE id = ?1",
      params![authed.user_id],
    );
  }
  Json(json!({ "ok": true, "avatarUrl": Value::Null })).into_response()
}

// ----- user center: change / reset password -----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordReq {
  old_password: Option<String>,
  new_password: String,
  /// Email verification code (purpose=reset_password) sent to the bound
  /// email; alternative to oldPassword, and the only way for
  /// OAuth-created accounts (passwordSet=false) to set a first password.
  #[serde(alias = "code")]
  email_code: Option<String>,
}

/// Logged-in password change. Verifies the old password or a
/// reset_password email code, marks password_set, and revokes every
/// other device session (the current device stays logged in).
async fn change_password_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<ChangePasswordReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let new_password = match validate_password(&req.new_password) {
    Ok(p) => p.to_string(),
    Err(resp) => return resp,
  };
  let old_password = req
    .old_password
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(ToString::to_string);
  let email_code = req
    .email_code
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(ToString::to_string);
  if old_password.is_none() && email_code.is_none() {
    return json_error(
      StatusCode::BAD_REQUEST,
      "password_verification_required",
      "请输入旧密码或邮箱验证码",
    );
  }
  let lock_key = format!("change-password:{}:{}", client_ip(&headers), authed.user_id);
  if let Some(resp) = auth_lockout_check(&state, &lock_key) {
    return resp;
  }
  let revoked_devices: Vec<String> = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let row: Option<(String, Option<String>)> = conn
      .query_row(
        "SELECT password_hash, CASE WHEN email_verified != 0 THEN email END FROM users WHERE id = ?1",
        params![authed.user_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .ok()
      .flatten();
    let Some((pwd_hash, email)) = row else {
      return json_error(StatusCode::UNAUTHORIZED, "invalid_token", "账号不存在或已注销");
    };
    if let Some(old) = &old_password {
      // Verified against the hash regardless of password_set, so an
      // account conservatively backfilled as unset can still prove its
      // real password here. 403 (not 401) so clients do not treat a
      // typo as session expiry.
      if !verify_password(old, &pwd_hash) {
        auth_record_failure(&state, &lock_key);
        return json_error(StatusCode::FORBIDDEN, "password_incorrect", "旧密码不正确");
      }
    } else if let Some(code) = &email_code {
      let Some(email) = email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| e.to_ascii_lowercase())
      else {
        return json_error(
          StatusCode::BAD_REQUEST,
          "email_not_bound",
          "当前账号未绑定邮箱，无法使用验证码修改密码",
        );
      };
      if let Err(resp) = verify_email_code(&conn, &email, "reset_password", code) {
        return resp;
      }
    }
    if verify_password(&new_password, &pwd_hash) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "same_password",
        "新密码不能与当前密码相同",
      );
    }
    if conn
      .execute(
        "UPDATE users SET password_hash = ?1, password_set = 1 WHERE id = ?2",
        params![hash_password(&new_password), authed.user_id],
      )
      .is_err()
    {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "修改密码失败");
    }
    let others: Vec<String> = conn
      .prepare("SELECT id FROM devices WHERE user_id = ?1 AND id <> ?2")
      .and_then(|mut stmt| {
        let rows = stmt.query_map(params![authed.user_id, authed.device_id], |r| {
          r.get::<_, String>(0)
        })?;
        Ok(rows.flatten().collect::<Vec<String>>())
      })
      .unwrap_or_default();
    let _ = conn.execute(
      "DELETE FROM devices WHERE user_id = ?1 AND id <> ?2",
      params![authed.user_id, authed.device_id],
    );
    // Password change revokes every unredeemed web code, including
    // ones the current device issued; it can mint a fresh code.
    delete_web_codes(&conn, &authed.user_id, None);
    others
  };
  for device_id in &revoked_devices {
    state.disconnect_device(&authed.user_id, device_id);
  }
  auth_record_success(&state, &lock_key);
  Json(json!({
    "ok": true,
    "passwordSet": true,
    "hasPassword": true,
    "revokedOtherDevices": revoked_devices.len(),
  }))
  .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResetPasswordReq {
  email: String,
  #[serde(alias = "emailCode")]
  code: String,
  new_password: String,
}

/// Forgot-password reset: bound email + reset_password code, no session
/// required. Revokes every device session of the account.
async fn reset_password_handler(
  State(state): State<Arc<AppState>>,
  Json(req): Json<ResetPasswordReq>,
) -> Response {
  let email = match normalize_email(&req.email) {
    Ok(v) => v,
    Err(resp) => return resp,
  };
  let new_password = match validate_password(&req.new_password) {
    Ok(p) => p.to_string(),
    Err(resp) => return resp,
  };
  let user_id: String = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let row: Option<(String, String, i64)> = conn
      .query_row(
        "SELECT id, password_hash, disabled FROM users WHERE email = ?1 AND email_verified != 0",
        params![email],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
      )
      .optional()
      .ok()
      .flatten();
    let Some((user_id, pwd_hash, disabled)) = row else {
      return json_error(
        StatusCode::NOT_FOUND,
        "email_not_registered",
        "该邮箱尚未注册或未绑定账号",
      );
    };
    if let Err(resp) = verify_email_code(&conn, &email, "reset_password", &req.code) {
      return resp;
    }
    if disabled != 0 {
      return json_error(StatusCode::FORBIDDEN, "account_disabled", "账号已被禁用，请联系管理员");
    }
    if verify_password(&new_password, &pwd_hash) {
      return json_error(
        StatusCode::BAD_REQUEST,
        "same_password",
        "新密码不能与当前密码相同",
      );
    }
    if conn
      .execute(
        "UPDATE users SET password_hash = ?1, password_set = 1 WHERE id = ?2",
        params![hash_password(&new_password), user_id],
      )
      .is_err()
    {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "重置密码失败");
    }
    let _ = conn.execute("DELETE FROM devices WHERE user_id = ?1", params![user_id]);
    delete_web_codes(&conn, &user_id, None);
    user_id
  };
  state.disconnect_user(&user_id);
  Json(json!({ "ok": true, "passwordSet": true, "hasPassword": true })).into_response()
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
    "kind": "core",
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


// ----- large (chunked) snapshot manifest -----
// The core /v1/snapshot path is unchanged for old clients. A large
// snapshot is stored as content-addressed blobs (PUT /v1/blobs/:sha256
// with header X-Blob-Kind: snapshot-chunk) plus one manifest row naming
// the ordered chunk hashes. Committing a manifest garbage-collects
// snapshot-chunk blobs that are in neither the new nor the previous
// manifest and are older than the 1h grace window; media blobs are
// never garbage-collected.

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct LargeSnapshotManifestReq {
  chunk_sha256s: Vec<String>,
  total_bytes: i64,
  sha256: String,
  exported_at_ms: i64,
}

/// Accepts both the nested shape {manifest:{...}, expectedRevision} and
/// the flat shape {chunkSha256s,totalBytes,sha256,exportedAtMs,
/// expectedRevision} so either client encoding commits identically.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutLargeSnapshotReq {
  manifest: Option<LargeSnapshotManifestReq>,
  chunk_sha256s: Option<Vec<String>>,
  total_bytes: Option<i64>,
  sha256: Option<String>,
  exported_at_ms: Option<i64>,
  expected_revision: Option<i64>,
}

fn large_snapshot_json(
  exists: bool,
  revision: i64,
  chunk_sha256s: &[String],
  total_bytes: i64,
  sha256: &str,
  exported_at_ms: i64,
  updated_at_ms: i64,
) -> Value {
  json!({
    "exists": exists,
    "revision": revision,
    "updatedAtMs": updated_at_ms,
    "chunkSha256s": chunk_sha256s,
    "totalBytes": total_bytes,
    "sha256": sha256,
    "exportedAtMs": exported_at_ms,
    "manifest": {
      "chunkSha256s": chunk_sha256s,
      "totalBytes": total_bytes,
      "sha256": sha256,
      "exportedAtMs": exported_at_ms,
    },
  })
}

async fn get_large_snapshot_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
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
  let row: Option<(i64, String, i64, String, i64, i64)> = conn
    .query_row(
      "SELECT revision, chunk_sha256s, total_bytes, sha256, exported_at_ms, updated_at_ms FROM snapshot_manifests WHERE user_id = ?1",
      params![authed.user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
    )
    .optional()
    .ok()
    .flatten();
  match row {
    Some((revision, chunks_json, total_bytes, sha256, exported_at_ms, updated_at_ms)) => {
      let chunks: Vec<String> = serde_json::from_str(&chunks_json).unwrap_or_default();
      Json(large_snapshot_json(
        true,
        revision,
        &chunks,
        total_bytes,
        &sha256,
        exported_at_ms,
        updated_at_ms,
      ))
      .into_response()
    }
    None => Json(large_snapshot_json(false, 0, &[], 0, "", 0, 0)).into_response(),
  }
}

async fn put_large_snapshot_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<PutLargeSnapshotReq>,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let manifest = match req.manifest {
    Some(m) => m,
    None => match (req.chunk_sha256s, req.total_bytes, req.sha256, req.exported_at_ms) {
      (Some(chunk_sha256s), Some(total_bytes), Some(sha256), Some(exported_at_ms)) => {
        LargeSnapshotManifestReq {
          chunk_sha256s,
          total_bytes,
          sha256,
          exported_at_ms,
        }
      }
      _ => {
        return json_error(
          StatusCode::BAD_REQUEST,
          "invalid_manifest",
          "manifest 需包含 chunkSha256s、totalBytes、sha256、exportedAtMs",
        );
      }
    },
  };
  if manifest.chunk_sha256s.len() > MAX_LARGE_SNAPSHOT_CHUNKS {
    return json_error(
      StatusCode::BAD_REQUEST,
      "too_many_chunks",
      format!("分片数量超出上限（最多 {MAX_LARGE_SNAPSHOT_CHUNKS} 片）"),
    );
  }
  if manifest.total_bytes < 0 || manifest.exported_at_ms < 0 {
    return json_error(
      StatusCode::BAD_REQUEST,
      "invalid_manifest",
      "totalBytes 与 exportedAtMs 不能为负数",
    );
  }
  if manifest.total_bytes > MAX_LARGE_SNAPSHOT_BYTES {
    return json_error(
      StatusCode::PAYLOAD_TOO_LARGE,
      "large_snapshot_too_large",
      "大快照总量超出服务端限制（上限 1GiB）",
    );
  }
  if manifest.chunk_sha256s.is_empty() && manifest.total_bytes != 0 {
    return json_error(
      StatusCode::BAD_REQUEST,
      "invalid_manifest",
      "空分片列表的 totalBytes 必须为 0",
    );
  }
  let whole_sha256 = match validate_blob_sha256(&manifest.sha256) {
    Ok(h) => h,
    Err(resp) => return resp,
  };
  let mut chunk_sha256s: Vec<String> = Vec::with_capacity(manifest.chunk_sha256s.len());
  for raw in &manifest.chunk_sha256s {
    match validate_blob_sha256(raw) {
      Ok(h) => chunk_sha256s.push(h),
      Err(resp) => return resp,
    }
  }

  let (new_revision, updated_at_ms, gc_hashes) = {
    let mut conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    let tx = match conn.transaction() {
      Ok(t) => t,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_tx", "事务开启失败"),
    };
    let current: Option<(i64, String)> = tx
      .query_row(
        "SELECT revision, chunk_sha256s FROM snapshot_manifests WHERE user_id = ?1",
        params![authed.user_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .ok()
      .flatten();
    let (current_rev, prev_chunks) = match &current {
      Some((rev, chunks_json)) => (
        *rev,
        serde_json::from_str::<Vec<String>>(chunks_json).unwrap_or_default(),
      ),
      None => (0, Vec::new()),
    };
    if let Some(exp) = req.expected_revision {
      if exp != current_rev {
        return (
          StatusCode::CONFLICT,
          Json(json!({
            "error": "revision_conflict",
            "message": "云端大快照已被其他设备更新，请先拉取合并后重试",
            "currentRevision": current_rev,
          })),
        )
          .into_response();
      }
    }
    // Every chunk must already be an uploaded blob of this user (row and
    // file). Kind is not required to be snapshot-chunk: identical content
    // may already exist as a media blob (dedup), which is then simply
    // retained forever like all media.
    let unique_chunks: HashSet<&str> = chunk_sha256s.iter().map(String::as_str).collect();
    let mut sizes: HashMap<String, i64> = HashMap::new();
    let mut missing: Vec<String> = Vec::new();
    for hash in &unique_chunks {
      let size: Option<i64> = tx
        .query_row(
          "SELECT size_bytes FROM blobs WHERE user_id = ?1 AND sha256 = ?2",
          params![authed.user_id, hash],
          |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
      let file_ok = blob_path_for(&state.blobs_dir, &authed.user_id, hash).exists();
      match size {
        Some(size) if file_ok => {
          sizes.insert(hash.to_string(), size);
        }
        _ => missing.push(hash.to_string()),
      }
    }
    if !missing.is_empty() {
      missing.sort();
      return (
        StatusCode::BAD_REQUEST,
        Json(json!({
          "error": "chunk_missing",
          "message": "manifest 引用的分片尚未上传或不属于该账号，请补传后重试",
          "missingChunkSha256s": missing,
        })),
      )
        .into_response();
    }
    // Duplicated chunk hashes count once per occurrence in the total.
    let mut sum_bytes: i64 = 0;
    for hash in &chunk_sha256s {
      sum_bytes = match sum_bytes.checked_add(sizes[hash]) {
        Some(v) => v,
        None => {
          return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "large_snapshot_too_large",
            "大快照总量超出服务端限制（上限 1GiB）",
          );
        }
      };
    }
    if sum_bytes > MAX_LARGE_SNAPSHOT_BYTES {
      return json_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "large_snapshot_too_large",
        "大快照总量超出服务端限制（上限 1GiB）",
      );
    }
    if sum_bytes != manifest.total_bytes {
      return (
        StatusCode::BAD_REQUEST,
        Json(json!({
          "error": "total_bytes_mismatch",
          "message": "totalBytes 与分片大小之和不一致",
          "chunkBytes": sum_bytes,
        })),
      )
        .into_response();
    }

    let next_rev = current_rev + 1;
    let ts = now_ms() as i64;
    let chunks_json = serde_json::to_string(&chunk_sha256s).unwrap_or_else(|_| "[]".to_string());
    if tx
      .execute(
        r#"
        INSERT INTO snapshot_manifests
          (user_id, revision, chunk_sha256s, total_bytes, sha256, exported_at_ms, updated_at_ms)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        ON CONFLICT(user_id) DO UPDATE SET
          revision = excluded.revision,
          chunk_sha256s = excluded.chunk_sha256s,
          total_bytes = excluded.total_bytes,
          sha256 = excluded.sha256,
          exported_at_ms = excluded.exported_at_ms,
          updated_at_ms = excluded.updated_at_ms
        "#,
        params![
          authed.user_id,
          next_rev,
          chunks_json,
          manifest.total_bytes,
          whole_sha256,
          manifest.exported_at_ms,
          ts
        ],
      )
      .is_err()
    {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "写入大快照 manifest 失败");
    }

    // GC: snapshot-chunk blobs referenced by neither the new nor the
    // previous manifest and older than the grace window. Previous
    // manifest chunks just superseded get their clock restarted (touch)
    // so a device still downloading them has a full grace hour; media
    // blobs are never collected.
    let prev_set: HashSet<&str> = prev_chunks.iter().map(String::as_str).collect();
    let gc_cutoff = ts - LARGE_CHUNK_GC_GRACE_MS;
    let mut gc_hashes: Vec<String> = Vec::new();
    {
      let mut stmt = match tx.prepare(
        "SELECT sha256 FROM blobs WHERE user_id = ?1 AND kind = 'snapshot-chunk' AND created_at_ms < ?2",
      ) {
        Ok(stmt) => stmt,
        Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
      };
      let rows = stmt.query_map(params![authed.user_id, gc_cutoff], |r| r.get::<_, String>(0));
      if let Ok(mapped) = rows {
        for hash in mapped.flatten() {
          if !unique_chunks.contains(hash.as_str()) && !prev_set.contains(hash.as_str()) {
            gc_hashes.push(hash);
          }
        }
      }
    }
    for hash in &gc_hashes {
      let _ = tx.execute(
        "DELETE FROM blobs WHERE user_id = ?1 AND sha256 = ?2 AND kind = 'snapshot-chunk'",
        params![authed.user_id, hash],
      );
    }
    for hash in &prev_set {
      if !unique_chunks.contains(hash) {
        let _ = tx.execute(
          "UPDATE blobs SET created_at_ms = ?1 WHERE user_id = ?2 AND sha256 = ?3 AND kind = 'snapshot-chunk'",
          params![ts, authed.user_id, hash],
        );
      }
    }
    if tx.commit().is_err() {
      return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_commit", "提交失败");
    }
    (next_rev, ts, gc_hashes)
  };

  // Remove GC'd chunk files under the DB lock, re-checking the row is
  // still gone so a concurrent re-upload of the same hash (which
  // re-inserts the row under the same lock) can never lose its file.
  if !gc_hashes.is_empty() {
    if let Ok(conn) = state.db.lock() {
      for hash in &gc_hashes {
        let still_present: bool = conn
          .query_row(
            "SELECT EXISTS(SELECT 1 FROM blobs WHERE user_id = ?1 AND sha256 = ?2)",
            params![authed.user_id, hash],
            |r| r.get::<_, i64>(0),
          )
          .map(|v| v != 0)
          .unwrap_or(true);
        if !still_present {
          let _ = std::fs::remove_file(blob_path_for(&state.blobs_dir, &authed.user_id, hash));
        }
      }
    }
  }

  let notify = json!({
    "type": "snapshot_updated",
    "kind": "large",
    "revision": new_revision,
    "updatedAtMs": updated_at_ms,
    "exportedAtMs": manifest.exported_at_ms,
    "totalBytes": manifest.total_bytes,
    "sha256": whole_sha256,
    "sourceDeviceId": authed.device_id,
  })
  .to_string();
  state.broadcast_user(&authed.user_id, Some(&authed.device_id), &notify);

  let mut body = large_snapshot_json(
    true,
    new_revision,
    &chunk_sha256s,
    manifest.total_bytes,
    &whole_sha256,
    manifest.exported_at_ms,
    updated_at_ms,
  );
  body["ok"] = json!(true);
  body["gcDeletedChunks"] = json!(gc_hashes.len());
  Json(body).into_response()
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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

  let (latest_seq, snapshot_revision, snapshot_large_revision) = state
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
      let large_rev: i64 = conn
        .query_row(
          "SELECT revision FROM snapshot_manifests WHERE user_id = ?1",
          params![authed.user_id],
          |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or(0);
      (seq, rev, large_rev)
    })
    .unwrap_or((0, 0, 0));

  let welcome = json!({
    "type": "welcome",
    "deviceId": authed.device_id,
    "latestSeq": latest_seq,
    "snapshotRevision": snapshot_revision,
    "snapshotLargeRevision": snapshot_large_revision,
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

/// X-Blob-Kind header: absent means media (old clients); only
/// 'snapshot-chunk' blobs are ever garbage-collected, media never is.
fn parse_blob_kind(headers: &HeaderMap) -> Result<&'static str, Response> {
  match headers.get("x-blob-kind").and_then(|v| v.to_str().ok()) {
    None => Ok(BLOB_KIND_MEDIA),
    Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
      "media" => Ok(BLOB_KIND_MEDIA),
      "snapshot-chunk" => Ok(BLOB_KIND_SNAPSHOT_CHUNK),
      _ => Err(json_error(
        StatusCode::BAD_REQUEST,
        "invalid_blob_kind",
        "X-Blob-Kind 仅支持 media 或 snapshot-chunk",
      )),
    },
  }
}

fn blob_kind_of(state: &AppState, user_id: &str, hash: &str) -> &'static str {
  let kind: Option<String> = state
    .db
    .lock()
    .ok()
    .and_then(|conn| {
      conn
        .query_row(
          "SELECT kind FROM blobs WHERE user_id = ?1 AND sha256 = ?2",
          params![user_id, hash],
          |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    });
  match kind.as_deref() {
    Some(BLOB_KIND_SNAPSHOT_CHUNK) => BLOB_KIND_SNAPSHOT_CHUNK,
    _ => BLOB_KIND_MEDIA,
  }
}

async fn write_blob_file(path: &StdPath, body: &Bytes) -> Result<(), Response> {
  if let Some(parent) = path.parent() {
    if tokio::fs::create_dir_all(parent).await.is_err() {
      return Err(json_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "fs_mkdir",
        "创建 Blob 目录失败",
      ));
    }
  }
  let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
  if tokio::fs::write(&tmp, body).await.is_err() {
    let _ = tokio::fs::remove_file(&tmp).await;
    return Err(json_error(
      StatusCode::INTERNAL_SERVER_ERROR,
      "fs_write",
      "写入 Blob 失败",
    ));
  }
  if tokio::fs::rename(&tmp, path).await.is_err() {
    let _ = tokio::fs::remove_file(&tmp).await;
    return Err(json_error(
      StatusCode::INTERNAL_SERVER_ERROR,
      "fs_rename",
      "保存 Blob 失败",
    ));
  }
  Ok(())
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let hash = match validate_blob_sha256(&sha256) {
    Ok(h) => h,
    Err(resp) => return resp,
  };
  let path = blob_path_for(&state.blobs_dir, &authed.user_id, &hash);
  if path.exists() {
    let mut resp = StatusCode::OK.into_response();
    if let Ok(value) = blob_kind_of(&state, &authed.user_id, &hash).parse() {
      resp.headers_mut().insert("x-blob-kind", value);
    }
    resp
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  if let Err(resp) = require_entitlement(&authed) {
    return resp;
  }
  let hash = match validate_blob_sha256(&sha256) {
    Ok(h) => h,
    Err(resp) => return resp,
  };
  let kind = match parse_blob_kind(&headers) {
    Ok(k) => k,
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
  if !path.exists() {
    if let Err(resp) = write_blob_file(&path, &body).await {
      return resp;
    }
  }
  // Media is sticky: identical content used both as media and as a
  // snapshot chunk stays media (never GC'd). Re-uploading a chunk
  // refreshes its GC grace clock; media timestamps never move.
  if let Ok(conn) = state.db.lock() {
    let _ = conn.execute(
      r#"
      INSERT INTO blobs (user_id, sha256, size_bytes, created_at_ms, kind)
      VALUES (?1, ?2, ?3, ?4, ?5)
      ON CONFLICT(user_id, sha256) DO UPDATE SET
        size_bytes = excluded.size_bytes,
        kind = CASE
          WHEN blobs.kind = 'media' OR excluded.kind = 'media' THEN 'media'
          ELSE 'snapshot-chunk'
        END,
        created_at_ms = CASE
          WHEN excluded.kind = 'snapshot-chunk' AND blobs.kind = 'snapshot-chunk'
            THEN excluded.created_at_ms
          ELSE blobs.created_at_ms
        END
      "#,
      params![authed.user_id, hash, body.len() as i64, now_ms() as i64, kind],
    );
  }
  // A manifest-commit GC may have removed the file between the existence
  // check above and the row upsert; rewrite it so row and file agree.
  if !path.exists() {
    if let Err(resp) = write_blob_file(&path, &body).await {
      return resp;
    }
  }
  let effective_kind = blob_kind_of(&state, &authed.user_id, &hash);
  Json(json!({ "ok": true, "sha256": hash, "sizeBytes": body.len(), "kind": effective_kind }))
    .into_response()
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
  let mut resp = ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response();
  if let Ok(value) = blob_kind_of(&state, &authed.user_id, &hash).parse() {
    resp.headers_mut().insert("x-blob-kind", value);
  }
  resp
}

// ---------------------------------------------------------------------------
// Commerce: trial / paid-service entitlement, settings, epay, admin panel.
// Personal first_only instances are protected two ways: pre-commerce users
// are grandfathered to buyout at migration time, and the first user of a
// first_only server is dynamically exempt from entitlement checks.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Entitlement {
  plan: String,
  trial_expires_at_ms: Option<i64>,
  paid_at_ms: Option<i64>,
  paid_until_ms: Option<i64>,
  disabled: bool,
  exempt: bool,
}

impl Entitlement {
  fn paid_active(&self) -> bool {
    if self.exempt || self.plan == "buyout" {
      return true;
    }
    self.plan == "paid"
      && self
        .paid_until_ms
        .map(|until| until > now_ms() as i64)
        .unwrap_or(false)
  }

  fn service_expired(&self) -> bool {
    self.plan == "paid" && !self.paid_active()
  }

  /// Compatibility: active paid service reports "buyout" so older
  /// clients keep working; expired service reports "trial" so they
  /// enter the restricted payment flow.
  fn effective_plan(&self) -> &str {
    if self.paid_active() {
      "buyout"
    } else {
      "trial"
    }
  }

  fn trial_expired(&self) -> bool {
    if self.paid_active() {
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
    } else if self.plan == "paid" && self.paid_active() {
      "paid"
    } else if self.service_expired() && self.trial_expired() {
      "service_expired"
    } else if self.effective_plan() == "buyout" {
      "buyout"
    } else if self.trial_expired() {
      "trial_expired"
    } else {
      "trial"
    }
  }
}

fn add_years_ms(conn: &Connection, base_ms: i64, years: i64) -> i64 {
  conn
    .query_row(
      "SELECT CAST(strftime('%s', datetime(?1 / 1000, 'unixepoch', printf('+%d years', ?2))) AS INTEGER) * 1000 + (?1 % 1000)",
      params![base_ms, years],
      |r| r.get::<_, i64>(0),
    )
    .unwrap_or_else(|_| base_ms + years * 365 * 86_400_000)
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
    obj.insert("paidUntilMs".to_string(), json!(ent.paid_until_ms));
    // Never null: the client's plan_expires_at_ms is a plain u64 and
    // serde rejects null, breaking auth parsing for trial/buyout users.
    obj.insert(
      "planExpiresAtMs".to_string(),
      json!(ent.paid_until_ms.unwrap_or(0)),
    );
    obj.insert(
      "dataDeletionAtMs".to_string(),
      json!(ent.paid_until_ms.map(|until| until + DATA_GRACE_DAYS * 86_400_000)),
    );
    obj.insert("dataGraceDays".to_string(), json!(DATA_GRACE_DAYS));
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
    let message = if authed.entitlement.service_expired() {
      "服务已到期，请续费后继续同步；当前仅可查看账号与完成支付"
    } else {
      "试用已到期，开通 3 年服务后可继续同步；当前仅可查看账号与完成支付"
    };
    return Err(entitlement_error(
      StatusCode::FORBIDDEN,
      "trial_expired",
      message,
      &authed.entitlement,
    ));
  }
  Ok(())
}

fn load_entitlement(conn: &Connection, state: &AppState, user_id: &str) -> Option<Entitlement> {
  conn
    .query_row(
      r#"
      SELECT plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled,
             (id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1))
      FROM users WHERE id = ?1
      "#,
      params![user_id],
      |r| {
        Ok((
          r.get::<_, String>(0)?,
          r.get::<_, Option<i64>>(1)?,
          r.get::<_, Option<i64>>(2)?,
          r.get::<_, Option<i64>>(3)?,
          r.get::<_, i64>(4)?,
          r.get::<_, i64>(5)?,
        ))
      },
    )
    .optional()
    .ok()
    .flatten()
    .map(|(plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled, is_first)| Entitlement {
      plan,
      trial_expires_at_ms,
      paid_at_ms,
      paid_until_ms,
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
    ("original_price_cents", "28000".to_string()),
    ("service_years", "3".to_string()),
    ("epay_api_url", String::new()),
    ("epay_pid", String::new()),
    ("epay_key", String::new()),
    ("pay_methods", default_pay_methods().to_string()),
    ("download_url", String::new()),
    ("download_url_android", String::new()),
    ("download_url_windows", String::new()),
    ("download_url_macos", String::new()),
    ("admin_password_hash", String::new()),
    ("admin_totp", String::new()),
    ("latest_version", String::new()),
    ("update_changelog", String::new()),
    ("force_update", "0".to_string()),
    ("announcement_text", String::new()),
    ("announcement_updated_at_ms", "0".to_string()),
    ("smtp_enabled", "0".to_string()),
    ("smtp_host", "smtp.qq.com".to_string()),
    ("smtp_port", "465".to_string()),
    ("smtp_username", String::new()),
    ("smtp_password", String::new()),
    ("smtp_from", String::new()),
    ("smtp_secure", "ssl".to_string()),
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
  original_price_cents: i64,
  service_years: i64,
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
  announcement_text: String,
  announcement_updated_at_ms: i64,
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
  let original_price_cents = get_setting(conn, "original_price_cents")
    .and_then(|v| v.trim().parse::<i64>().ok())
    .filter(|c| *c > 0)
    .unwrap_or(28000);
  let service_years = get_setting(conn, "service_years")
    .and_then(|v| v.trim().parse::<i64>().ok())
    .filter(|y| (1..=50).contains(y))
    .unwrap_or(3);
  let pay_methods = get_setting(conn, "pay_methods")
    .and_then(|v| serde_json::from_str::<Value>(&v).ok())
    .filter(|v| v.is_object())
    .unwrap_or_else(default_pay_methods);
  CommerceSettings {
    trial_days,
    price_cents,
    original_price_cents,
    service_years,
    epay_api_url: get_setting(conn, "epay_api_url").unwrap_or_default(),
    epay_pid: get_setting(conn, "epay_pid").unwrap_or_default(),
    epay_key: {
      let stored = get_setting(conn, "epay_key").unwrap_or_default();
      let plain = decrypt_setting_value(&stored);
      // Migrate legacy plaintext to encrypted form when a key is set.
      if !stored.is_empty() && !stored.starts_with(ENC_PREFIX) {
        let enc = encrypt_setting_value(&stored);
        if enc != stored {
          let _ = set_setting(conn, "epay_key", &enc);
        }
      }
      plain
    },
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
    announcement_text: get_setting(conn, "announcement_text").unwrap_or_default(),
    announcement_updated_at_ms: get_setting(conn, "announcement_updated_at_ms")
      .and_then(|v| v.trim().parse::<i64>().ok())
      .unwrap_or(0),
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

/// Mark an order paid and activate/renew paid service. Idempotent per
/// order: repeat calls do not extend the term again.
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
    let settings = load_settings(&tx);
    let current_until: Option<i64> = tx
      .query_row(
        "SELECT paid_until_ms FROM users WHERE id = ?1",
        params![user_id],
        |r| r.get(0),
      )
      .optional()
      .map_err(|e| e.to_string())?
      .flatten();
    let base = current_until.unwrap_or(ts).max(ts);
    let paid_until = add_years_ms(&tx, base, settings.service_years);
    tx.execute(
      "UPDATE users SET plan = 'paid', paid_at_ms = ?1, paid_until_ms = ?2 WHERE id = ?3",
      params![ts, paid_until, user_id],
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
    "originalPriceCents": settings.original_price_cents,
    "serviceYears": settings.service_years,
    "dataGraceDays": DATA_GRACE_DAYS,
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
    "announcement": settings.announcement_text.trim(),
    "announcementUpdatedAtMs": settings.announcement_updated_at_ms,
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
  // Trial, expired and active paid users may pay (renewal stacks).
  // Only exempt personal-instance accounts have nothing to buy.
  if authed.entitlement.exempt {
    return entitlement_error(
      StatusCode::CONFLICT,
      "already_buyout",
      "该账号为豁免账号，无需支付",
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
    (
      "name".to_string(),
      format!("账号与数据管理服务 {} 年", settings.service_years),
    ),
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

/// Read-only list of the caller's own orders (web user center).
async fn list_my_orders_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  let authed = match authenticate_request(&state, &headers, None) {
    Ok(a) => a,
    Err(resp) => return resp,
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let orders: Vec<Value> = conn
    .prepare(&format!(
      "{ORDER_SELECT} WHERE o.user_id = ?1 ORDER BY o.created_at_ms DESC LIMIT 50"
    ))
    .and_then(|mut stmt| {
      let rows = stmt.query_map(params![authed.user_id], order_from_row)?;
      Ok(rows
        .flatten()
        .map(|order| {
          let mut body = order_json(&order);
          if let Some(obj) = body.as_object_mut() {
            obj.remove("userId");
            obj.remove("username");
            obj.remove("tradeNo");
          }
          body
        })
        .collect::<Vec<Value>>())
    })
    .unwrap_or_default();
  Json(json!({ "orders": orders })).into_response()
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
     <p style=\"color:#9aa3b2\">请返回客户端查看服务状态，如未生效请稍等片刻后刷新。</p>\
     <p style=\"color:#9aa3b2\">Payment complete. Return to the app to check your service status; if it has not taken effect yet, wait a moment and refresh.</p></div>\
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

fn verify_admin_credential(state: &AppState, token: &str) -> bool {
  // A password set in the panel (stored as a PBKDF2 hash in settings)
  // takes precedence: once set, the ADMIN_TOKEN env value no longer
  // authenticates. Before that, ADMIN_TOKEN is the initial credential.
  let stored_hash = state
    .db
    .lock()
    .ok()
    .and_then(|conn| admin_password_hash(&conn));
  match &stored_hash {
    Some(hash) => {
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
    None => state
      .config
      .admin_token
      .as_ref()
      .map(|expected| constant_time_eq(token.as_bytes(), expected.as_bytes()))
      .unwrap_or(false),
  }
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response> {
  let lock_key = format!("admin:{}", client_ip(headers));
  if let Some(resp) = auth_lockout_check(state, &lock_key) {
    return Err(resp);
  }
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
  let authorized = provided
    .as_deref()
    .map(|token| verify_admin_credential(state, token))
    .unwrap_or(false);
  if !authorized {
    // Only count attempts that actually presented a credential, so
    // unauthenticated probes of the panel do not lock the real admin out
    // when sharing an IP.
    if provided.is_some() {
      auth_record_failure(state, &lock_key);
    }
    return Err(json_error(
      StatusCode::UNAUTHORIZED,
      "admin_unauthorized",
      "管理员密码无效",
    ));
  }
  // Optional admin TOTP (personal instance only, once bound): every
  // admin call must also carry X-Admin-Totp. A missing code is not a
  // failure (the panel prompts for it); a wrong code counts toward
  // the same lockout, and the counter only clears after both factors.
  if totp_instance_enabled(state) {
    let admin_totp = state
      .db
      .lock()
      .ok()
      .and_then(|conn| load_admin_totp(&conn))
      .filter(|t| t.enabled);
    if let Some(mut totp) = admin_totp {
      let code = headers
        .get("x-admin-totp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty());
      let Some(code) = code else {
        return Err((
          StatusCode::UNAUTHORIZED,
          Json(json!({
            "error": "admin_totp_required",
            "totpRequired": true,
            "message": "请输入管理员动态验证码",
          })),
        )
          .into_response());
      };
      let verified = match state.db.lock() {
        Ok(conn) => {
          let secret = resolve_admin_totp_secret(&conn, &mut totp);
          match verify_totp_or_recovery(&secret, &totp.recovery_hashes, code) {
            Some(Some(remaining)) => {
              totp.recovery_hashes = remaining;
              let _ = save_admin_totp(&conn, &totp);
              true
            }
            Some(None) => true,
            None => false,
          }
        }
        Err(_) => false,
      };
      if !verified {
        auth_record_failure(state, &lock_key);
        return Err((
          StatusCode::UNAUTHORIZED,
          Json(json!({
            "error": "invalid_totp_code",
            "totpRequired": true,
            "message": "动态验证码错误",
          })),
        )
          .into_response());
      }
    }
  }
  auth_record_success(state, &lock_key);
  Ok(())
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
  if let Ok(conn) = state.db.lock() {
    audit_admin(&conn, "admin_password_change", "", "");
  }
  if let Ok(mut cache) = state.admin_auth_cache.lock() {
    *cache = None;
  }
  Json(json!({ "ok": true, "adminPasswordSet": true })).into_response()
}

/// POST /v1/admin/totp/setup (admin auth). Pending until /enable.
async fn admin_totp_setup_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  if load_admin_totp(&conn).map(|t| t.enabled).unwrap_or(false) {
    return json_error(
      StatusCode::CONFLICT,
      "totp_already_enabled",
      "管理员两步验证已启用，请先关闭后再重新绑定",
    );
  }
  let secret = generate_totp_secret();
  let recovery_codes = generate_recovery_codes();
  let stored = encrypt_setting_value(&secret);
  let totp = AdminTotp {
    secret_enc: stored.clone(),
    enabled: false,
    recovery_hashes: recovery_codes
      .iter()
      .map(|c| hash_recovery_code(&normalize_recovery_code(c)))
      .collect(),
  };
  if save_admin_totp(&conn, &totp).is_err() {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_update", "保存两步验证密钥失败");
  }
  Json(totp_setup_response("admin", &secret, &recovery_codes, &stored)).into_response()
}

/// POST /v1/admin/totp/enable (admin auth, {totpCode}).
async fn admin_totp_enable_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(req): Json<TotpCodeReq>,
) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let lock_key = format!("admin-totp:{}", client_ip(&headers));
  if let Some(resp) = auth_lockout_check(&state, &lock_key) {
    return resp;
  }
  let Some(code) = req.provided_code() else {
    return json_error(StatusCode::BAD_REQUEST, "totp_code_required", "请输入动态验证码");
  };
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let Some(mut totp) = load_admin_totp(&conn) else {
    return json_error(
      StatusCode::CONFLICT,
      "totp_not_setup",
      "尚未生成两步验证密钥，请先绑定",
    );
  };
  if totp.enabled {
    return json_error(StatusCode::CONFLICT, "totp_already_enabled", "管理员两步验证已启用");
  }
  let secret = resolve_admin_totp_secret(&conn, &mut totp);
  if !verify_totp_code(&secret, code) {
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "invalid_totp_code", "动态验证码错误");
  }
  totp.enabled = true;
  if save_admin_totp(&conn, &totp).is_err() {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_update", "启用两步验证失败");
  }
  auth_record_success(&state, &lock_key);
  Json(json!({
    "ok": true,
    "enabled": true,
    "pending": false,
    "recoveryCodesRemaining": totp.recovery_hashes.len(),
  }))
  .into_response()
}

/// POST /v1/admin/totp/disable (admin auth incl. X-Admin-Totp header,
/// {password}). The header already proves possession of the second
/// factor for this call; the admin password is re-checked in the body.
async fn admin_totp_disable_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Json(body): Json<Value>,
) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let lock_key = format!("admin-totp:{}", client_ip(&headers));
  if let Some(resp) = auth_lockout_check(&state, &lock_key) {
    return resp;
  }
  let password = body_string(&body, &["password"]).unwrap_or_default();
  if password.is_empty() || !verify_admin_credential(&state, &password) {
    auth_record_failure(&state, &lock_key);
    return json_error(StatusCode::UNAUTHORIZED, "admin_unauthorized", "管理员密码无效");
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  if !load_admin_totp(&conn).map(|t| t.enabled).unwrap_or(false) {
    return json_error(StatusCode::CONFLICT, "totp_not_enabled", "管理员两步验证未启用");
  }
  if set_setting(&conn, "admin_totp", "").is_err() {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_update", "关闭两步验证失败");
  }
  auth_record_success(&state, &lock_key);
  Json(json!({ "ok": true, "enabled": false, "pending": false })).into_response()
}

/// GET /v1/admin/totp/status (admin auth; X-Admin-Totp required once enabled).
async fn admin_totp_status_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  if !totp_instance_enabled(&state) {
    return totp_disabled_error();
  }
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let totp = load_admin_totp(&conn);
  let enabled = totp.as_ref().map(|t| t.enabled).unwrap_or(false);
  Json(json!({
    "ok": true,
    "instanceEnabled": true,
    "enabled": enabled,
    "pending": totp.as_ref().map(|t| !t.enabled && !t.secret_enc.is_empty()).unwrap_or(false),
    "recoveryCodesRemaining": if enabled {
      totp.as_ref().map(|t| t.recovery_hashes.len()).unwrap_or(0)
    } else {
      0
    },
    "secretEncrypted": totp
      .as_ref()
      .map(|t| t.secret_enc.starts_with(ENC_PREFIX))
      .unwrap_or(false),
  }))
  .into_response()
}

// ----- web user center (/account) -----
async fn account_page_handler() -> Response {
  axum::response::Html(include_str!("../account.html")).into_response()
}
/// Official payment-method icons for the web user center orders section.
/// Same artwork the landing page ships (landing/logos/pay-*.png), embedded
/// so the personal instance serves them too. Whitelist only.
async fn pay_logo_handler(Path(name): Path<String>) -> Response {
  let bytes: &'static [u8] = match name.as_str() {
    "pay-wxpay.png" => include_bytes!("../landing/logos/pay-wxpay.png"),
    "pay-alipay.png" => include_bytes!("../landing/logos/pay-alipay.png"),
    "pay-ecny.png" => include_bytes!("../landing/logos/pay-ecny.png"),
    "pay-usdt.png" => include_bytes!("../landing/logos/pay-usdt.png"),
    _ => return json_error(StatusCode::NOT_FOUND, "not_found", "不存在"),
  };
  (
    [
      (header::CONTENT_TYPE, "image/png"),
      (header::CACHE_CONTROL, "public, max-age=86400"),
    ],
    bytes,
  )
    .into_response()
}
async fn web_session_create_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
  let authed = match authenticate_request(&state, &headers, None) { Ok(a) => a, Err(r) => return r };
  // Only a real client session may mint web entry codes; a web
  // session must not chain itself into fresh codes.
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
  let code = generate_access_token();
  let hash = sha256_hex(code.as_bytes());
  let exp = now_ms() as i64 + 5 * 60 * 1000;
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  // Only the newest code per issuing device stays redeemable.
  delete_web_codes(&conn, &authed.user_id, Some(&authed.device_id));
  if conn
    .execute(
      "INSERT INTO web_sessions(code_hash,user_id,expires_at_ms,device_id) VALUES(?1,?2,?3,?4)",
      params![hash, authed.user_id, exp, authed.device_id],
    )
    .is_err()
  {
    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "创建用户中心链接失败");
  }
  Json(json!({"code": code, "expiresInSeconds": 300, "path": format!("/account?code={code}")})).into_response()
}

/// Issue (or rotate) the single web user-center session for a user:
/// one device row per user, token rotated on every entry, 7-day
/// expiry. Older duplicate web rows are deleted, revoking their
/// tokens.
fn issue_web_session_token(conn: &Connection, user_id: &str) -> Result<(String, i64), rusqlite::Error> {
  let token = generate_access_token();
  let token_hash = sha256_hex(token.as_bytes());
  let now = now_ms() as i64;
  let expires_at_ms = now + WEB_SESSION_TTL_MS;
  // Adopt any legacy per-entry web rows first.
  conn.execute(
    "UPDATE devices SET kind = 'web' WHERE user_id = ?1 AND kind = 'client' AND platform = 'web' AND name = 'Web User Center'",
    params![user_id],
  )?;
  let existing: Option<String> = conn
    .query_row(
      "SELECT id FROM devices WHERE user_id = ?1 AND kind = 'web' ORDER BY last_seen_ms DESC LIMIT 1",
      params![user_id],
      |r| r.get(0),
    )
    .optional()?;
  match existing {
    Some(device_id) => {
      conn.execute(
        "DELETE FROM devices WHERE user_id = ?1 AND kind = 'web' AND id <> ?2",
        params![user_id, device_id],
      )?;
      conn.execute(
        "UPDATE devices SET name = '网页用户中心', platform = 'web', token_hash = ?1, last_seen_ms = ?2, expires_at_ms = ?3 WHERE id = ?4 AND user_id = ?5",
        params![token_hash, now, expires_at_ms, device_id, user_id],
      )?;
    }
    None => {
      conn.execute(
        "INSERT INTO devices (id, user_id, name, platform, token_hash, created_at_ms, last_seen_ms, kind, expires_at_ms) VALUES (?1, ?2, '网页用户中心', 'web', ?3, ?4, ?4, 'web', ?5)",
        params![Uuid::new_v4().to_string(), user_id, token_hash, now, expires_at_ms],
      )?;
    }
  }
  Ok((token, expires_at_ms))
}
#[derive(Deserialize)]
struct WebExchangeReq { code: String }
async fn web_session_exchange_handler(State(state): State<Arc<AppState>>, Json(req): Json<WebExchangeReq>) -> Response {
  let hash = sha256_hex(req.code.trim().as_bytes());
  let now = now_ms() as i64;
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  // Atomic one-time consumption: exactly one redemption can win.
  let consumed = conn.execute(
    "UPDATE web_sessions SET consumed_at_ms = ?1 WHERE code_hash = ?2 AND consumed_at_ms IS NULL AND expires_at_ms > ?1",
    params![now, hash],
  );
  match consumed {
    Ok(1) => {}
    Ok(_) => {
      return json_error(
        StatusCode::UNAUTHORIZED,
        "invalid_code",
        "链接已失效，请从客户端重新进入",
      )
    }
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "创建会话失败"),
  }
  let row: Option<(String, Option<String>)> = conn
    .query_row(
      "SELECT user_id, device_id FROM web_sessions WHERE code_hash = ?1",
      params![hash],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .ok()
    .flatten();
  let Some((user_id, issuing_device_id)) = row else {
    return json_error(StatusCode::UNAUTHORIZED, "invalid_code", "链接已失效，请从客户端重新进入");
  };
  // The issuing client session must still exist (logout/kick/password
  // change revoke it, and with it any unredeemed code), and the
  // account must not be disabled. Legacy codes without a device
  // binding (issued before this column existed, 5-minute lifetime)
  // only get the disabled check.
  let disabled: Option<i64> = match &issuing_device_id {
    Some(device_id) => conn
      .query_row(
        "SELECT u.disabled FROM users u WHERE u.id = ?1 AND EXISTS (SELECT 1 FROM devices d WHERE d.id = ?2 AND d.user_id = u.id AND d.kind = 'client')",
        params![user_id, device_id],
        |r| r.get(0),
      )
      .optional()
      .ok()
      .flatten(),
    None => conn
      .query_row(
        "SELECT disabled FROM users WHERE id = ?1",
        params![user_id],
        |r| r.get(0),
      )
      .optional()
      .ok()
      .flatten(),
  };
  let Some(disabled) = disabled else {
    return json_error(StatusCode::UNAUTHORIZED, "invalid_code", "链接已失效，请从客户端重新进入");
  };
  if disabled != 0 {
    return json_error(StatusCode::FORBIDDEN, "account_disabled", "账号已被禁用，请联系管理员");
  }
  let (token, expires_at_ms) = match issue_web_session_token(&conn, &user_id) {
    Ok(v) => v,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "session", "创建会话失败"),
  };
  let _ = conn.execute("DELETE FROM web_sessions WHERE code_hash = ?1", params![hash]);
  Json(json!({"token": token, "expiresAtMs": expires_at_ms})).into_response()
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
    "originalPriceCents": settings.original_price_cents,
    "serviceYears": settings.service_years,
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
    "announcement": settings.announcement_text,
    "announcementUpdatedAtMs": settings.announcement_updated_at_ms,
  })
}

/// Full admin settings payload shared by GET and PUT so both instances
/// (personal first_only / open commercial) see the same shape: instance
/// mode for tab visibility, and OAuth callback URLs generated from this
/// instance's own domain (PUBLIC_BASE_URL when configured, otherwise the
/// request Host), never a hardcoded domain.
fn admin_settings_response(state: &AppState, headers: &HeaderMap, conn: &Connection) -> Value {
  let mut value = admin_settings_json(&load_settings(conn));
  value["instanceMode"] = json!(state.config.allow_register.instance_mode());
  value["adminPasswordSet"] = json!(admin_password_hash(conn).is_some());
  if let (Some(obj), Some(auth)) = (
    value.as_object_mut(),
    oauth::admin_auth_settings_json(conn).as_object().cloned(),
  ) {
    obj.extend(auth);
  }
  let callbacks = oauth::admin_callback_urls(state, headers);
  value["publicBaseUrl"] = callbacks["publicBaseUrl"].clone();
  value["oauthCallbackUrls"] = callbacks["oauthCallbackUrls"].clone();
  if let Some(providers) = value["oauthProviders"].as_object_mut() {
    for (provider, cfg) in providers.iter_mut() {
      cfg["callbackUrl"] = callbacks["oauthCallbackUrls"][provider.as_str()].clone();
    }
  }
  value["totpInstanceEnabled"] = json!(totp_instance_enabled(state));
  value["adminTotpEnabled"] = json!(
    totp_instance_enabled(state)
      && load_admin_totp(conn).map(|t| t.enabled).unwrap_or(false)
  );
  if let (Some(obj), Some(smtp)) = (
    value.as_object_mut(),
    smtp_settings_json(conn, &state.config).as_object().cloned(),
  ) {
    obj.extend(smtp);
  }
  value
}

async fn admin_get_settings_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  match state.db.lock() {
    Ok(conn) => Json(admin_settings_response(&state, &headers, &conn)).into_response(),
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  }
}

/// GET /v1/admin/overview (admin auth): instance mode, user/device
/// counts with the device list (name / platform / last active), sync
/// state (snapshot / event / blob counts and latest sync time) and the
/// on-disk database size. Same payload on personal and commercial
/// instances; the panel only hides commercial tabs on first_only.
async fn admin_overview_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let scalar = |sql: &str| -> i64 {
    conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0)
  };
  let scalar_opt = |sql: &str| -> Option<i64> {
    conn
      .query_row(sql, [], |r| r.get::<_, Option<i64>>(0))
      .ok()
      .flatten()
  };
  let user_count = scalar("SELECT COUNT(*) FROM users");
  let disabled_user_count = scalar("SELECT COUNT(*) FROM users WHERE disabled != 0");
  let device_count = scalar("SELECT COUNT(*) FROM devices");
  let snapshot_count = scalar("SELECT COUNT(*) FROM snapshots");
  let snapshot_bytes =
    scalar("SELECT COALESCE(SUM(LENGTH(CAST(payload AS BLOB))), 0) FROM snapshots");
  let snapshot_latest_ms = scalar_opt("SELECT MAX(updated_at_ms) FROM snapshots");
  let event_count = scalar("SELECT COUNT(*) FROM events");
  let event_latest_ms = scalar_opt("SELECT MAX(created_at_ms) FROM events");
  let blob_count = scalar("SELECT COUNT(*) FROM blobs");
  let blob_bytes = scalar("SELECT COALESCE(SUM(size_bytes), 0) FROM blobs");
  let blob_latest_ms = scalar_opt("SELECT MAX(created_at_ms) FROM blobs");
  let unread_feedback_count =
    scalar("SELECT COUNT(*) FROM feedback WHERE read_at_ms IS NULL");
  let last_sync_at_ms = [snapshot_latest_ms, event_latest_ms, blob_latest_ms]
    .into_iter()
    .flatten()
    .max();
  let devices: Vec<Value> = {
    let mut stmt = match conn.prepare(
      "SELECT d.id, d.user_id, u.username, d.name, d.platform, d.created_at_ms, d.last_seen_ms \
       FROM devices d JOIN users u ON u.id = d.user_id \
       ORDER BY d.last_seen_ms DESC, d.id ASC LIMIT 500",
    ) {
      Ok(stmt) => stmt,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
    };
    let rows = stmt.query_map([], |r| {
      Ok(json!({
        "deviceId": r.get::<_, String>(0)?,
        "id": r.get::<_, String>(0)?,
        "userId": r.get::<_, String>(1)?,
        "username": r.get::<_, String>(2)?,
        "name": r.get::<_, String>(3)?,
        "platform": r.get::<_, String>(4)?,
        "createdAtMs": r.get::<_, i64>(5)?,
        "lastSeenMs": r.get::<_, i64>(6)?,
        "lastActiveMs": r.get::<_, i64>(6)?,
      }))
    });
    match rows {
      Ok(mapped) => mapped.flatten().collect(),
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
    }
  };
  let file_len = |name: &str| -> i64 {
    std::fs::metadata(state.config.data_dir.join(name))
      .map(|m| m.len() as i64)
      .unwrap_or(0)
  };
  let db_size_bytes = file_len("sync.db");
  let db_wal_size_bytes = file_len("sync.db-wal");
  let db_shm_size_bytes = file_len("sync.db-shm");
  let database_size_bytes = db_size_bytes + db_wal_size_bytes + db_shm_size_bytes;
  Json(json!({
    "ok": true,
    "instanceMode": state.config.allow_register.instance_mode(),
    "version": env!("CARGO_PKG_VERSION"),
    "generatedAtMs": now_ms() as i64,
    "userCount": user_count,
    "disabledUserCount": disabled_user_count,
    "deviceCount": device_count,
    "devices": devices,
    "unreadFeedbackCount": unread_feedback_count,
    "sync": {
      "snapshotCount": snapshot_count,
      "snapshotBytes": snapshot_bytes,
      "snapshotLatestAtMs": snapshot_latest_ms,
      "eventCount": event_count,
      "eventLatestAtMs": event_latest_ms,
      "blobCount": blob_count,
      "blobBytes": blob_bytes,
      "blobLatestAtMs": blob_latest_ms,
      "lastSyncAtMs": last_sync_at_ms,
    },
    "database": {
      "sizeBytes": database_size_bytes,
      "dbSizeBytes": db_size_bytes,
      "walSizeBytes": db_wal_size_bytes,
      "shmSizeBytes": db_shm_size_bytes,
    },
    "databaseSizeBytes": database_size_bytes,
  }))
  .into_response()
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
      _ => return json_error(StatusCode::BAD_REQUEST, "invalid_price", "服务费特惠价无效"),
    }
  }
  let mut original_price_cents: Option<i64> = None;
  if body.get("originalPriceCents").is_some() || body.get("original_price_cents").is_some() {
    match body_i64(&body, &["originalPriceCents", "original_price_cents"]) {
      Some(cents) if (1..=100_000_000).contains(&cents) => original_price_cents = Some(cents),
      _ => return json_error(StatusCode::BAD_REQUEST, "invalid_original_price", "服务费原价无效"),
    }
  }
  let mut service_years: Option<i64> = None;
  if body.get("serviceYears").is_some() || body.get("service_years").is_some() {
    match body_i64(&body, &["serviceYears", "service_years"]) {
      Some(years) if (1..=50).contains(&years) => service_years = Some(years),
      _ => return json_error(StatusCode::BAD_REQUEST, "invalid_service_years", "服务年限需在 1~50 之间"),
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
  let mut announcement: Option<String> = None;
  if body.get("announcement").is_some() {
    let Some(raw) = body_string(&body, &["announcement"]) else {
      return json_error(StatusCode::BAD_REQUEST, "invalid_announcement", "站内公告不能超过 1000 字");
    };
    let clean = raw.trim().to_string();
    if clean.chars().count() > 1000 {
      return json_error(StatusCode::BAD_REQUEST, "invalid_announcement", "站内公告不能超过 1000 字");
    }
    announcement = Some(clean);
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
  if let Some(cents) = original_price_cents {
    let _ = set_setting(&conn, "original_price_cents", &cents.to_string());
  }
  if let Some(years) = service_years {
    let _ = set_setting(&conn, "service_years", &years.to_string());
  }
  if let Some(url) = epay_api_url {
    let _ = set_setting(&conn, "epay_api_url", &url);
  }
  if let Some(pid) = epay_pid {
    let _ = set_setting(&conn, "epay_pid", &pid);
  }
  if let Some(key) = epay_key {
    let _ = set_setting(&conn, "epay_key", &encrypt_setting_value(&key));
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
  if let Some(text) = announcement {
    let _ = set_setting(&conn, "announcement_text", &text);
    let _ = set_setting(&conn, "announcement_updated_at_ms", &(now_ms() as i64).to_string());
  }
  if let Some(host) = smtp_host { let _ = set_setting(&conn, "smtp_host", &host); }
  if let Some(port) = smtp_port { let _ = set_setting(&conn, "smtp_port", &port.to_string()); }
  if let Some(username) = smtp_username { let _ = set_setting(&conn, "smtp_username", &username); }
  if let Some(from) = smtp_from { let _ = set_setting(&conn, "smtp_from", &from); }
  if let Some(security) = smtp_security { let _ = set_setting(&conn, "smtp_secure", &security); }
  if let Some(enc) = smtp_password_enc { let _ = set_setting(&conn, "smtp_password", &enc); let _ = set_setting(&conn, "smtp_enabled", "1"); }
  // Audit: record which fields changed, never their values (secrets).
  let changed: Vec<&str> = body
    .as_object()
    .map(|o| o.keys().map(|k| k.as_str()).collect())
    .unwrap_or_default();
  audit_admin(&conn, "settings_update", "", &changed.join(","));
  if let Err(resp) = oauth::apply_admin_auth_settings(&conn, &body) {
    return resp;
  }
  Json(admin_settings_response(&state, &headers, &conn)).into_response()
}

#[allow(clippy::too_many_arguments)]
fn admin_user_json(
  state: &AppState,
  conn: &Connection,
  user_id: &str,
  username: &str,
  created_at_ms: i64,
  device_count: i64,
  ent: &Entitlement,
  email: &Option<String>,
  email_verified: bool,
  nickname: &Option<String>,
  password_set: bool,
) -> Value {
  // True account state for the admin panel: only a verified email counts
  // as bound. An unverified users.email (legacy provider fill) is
  // reported separately and must never render as 绑定邮箱; provider
  // emails live in oauthIdentities and are labeled 授权邮箱 by the page.
  let bound_email = if email_verified { email.clone() } else { None };
  let unverified_email = if email_verified { None } else { email.clone() };
  let mut body = json!({
    "userId": user_id,
    "id": user_id,
    "username": username,
    "createdAtMs": created_at_ms,
    "deviceCount": device_count,
    "allowRegisterMode": state.config.allow_register,
    "email": bound_email,
    "emailBound": bound_email.is_some(),
    "unverifiedEmail": unverified_email,
    "nickname": nickname,
    "passwordSet": password_set,
    "hasPassword": password_set,
    "oauthIdentities": oauth::identities_json(conn, user_id),
  });
  add_entitlement_fields(&mut body, ent);
  body
}

fn load_admin_user(state: &AppState, conn: &Connection, user_id: &str) -> Option<Value> {
  let row: Option<(String, i64, i64, Option<String>, Option<String>, i64, i64)> = conn
    .query_row(
      "SELECT username, created_at_ms, (SELECT COUNT(*) FROM devices WHERE user_id = users.id), email, nickname, email_verified, password_set FROM users WHERE id = ?1",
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
        ))
      },
    )
    .optional()
    .ok()
    .flatten();
  let (username, created_at_ms, device_count, email, nickname, email_verified, password_set) =
    row?;
  let ent = load_entitlement(conn, state, user_id)?;
  Some(admin_user_json(
    state,
    conn,
    user_id,
    &username,
    created_at_ms,
    device_count,
    &ent,
    &email.filter(|v| !v.trim().is_empty()),
    email_verified != 0,
    &nickname.filter(|v| !v.trim().is_empty()),
    password_set != 0,
  ))
}

#[derive(Deserialize)]
struct AdminListQuery {
  limit: Option<i64>,
  offset: Option<i64>,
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
  let offset = query.offset.unwrap_or(0).clamp(0, 1_000_000);
  let q_escaped = query
    .q
    .unwrap_or_default()
    .trim()
    .to_ascii_lowercase()
    .replace('\\', "\\\\")
    .replace('%', "\\%")
    .replace('_', "\\_");
  let pattern = format!("%{q_escaped}%");
  // Search username, nickname, account email (bound or legacy
  // unverified) and provider identity email/nickname. Newest first.
  const USER_SEARCH_WHERE: &str = "username LIKE ?1 ESCAPE '\\' \
    OR IFNULL(nickname, '') LIKE ?1 ESCAPE '\\' \
    OR IFNULL(email, '') LIKE ?1 ESCAPE '\\' \
    OR EXISTS (SELECT 1 FROM oauth_identities oi WHERE oi.user_id = users.id \
      AND (IFNULL(oi.email, '') LIKE ?1 ESCAPE '\\' \
        OR IFNULL(oi.nickname, '') LIKE ?1 ESCAPE '\\'))";
  let total: i64 = conn
    .query_row(
      &format!("SELECT COUNT(*) FROM users WHERE {USER_SEARCH_WHERE}"),
      params![pattern],
      |r| r.get(0),
    )
    .unwrap_or(0);
  let ids: Vec<String> = {
    let sql = format!(
      "SELECT id FROM users WHERE {USER_SEARCH_WHERE} \
       ORDER BY created_at_ms DESC, id DESC LIMIT ?2 OFFSET ?3"
    );
    let mut stmt = match conn.prepare(&sql) {
      Ok(s) => s,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
    };
    let rows = stmt.query_map(params![pattern, limit, offset], |r| r.get::<_, String>(0));
    match rows {
      Ok(mapped) => mapped.flatten().collect(),
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
    }
  };
  let users: Vec<Value> = ids
    .iter()
    .filter_map(|id| load_admin_user(&state, &conn, id))
    .collect();
  Json(json!({
    "users": users,
    "total": total,
    "limit": limit,
    "offset": offset,
    "serviceYears": load_settings(&conn).service_years,
  }))
  .into_response()
}

fn admin_update_user(
  state: &AppState,
  headers: &HeaderMap,
  user_id: &str,
  action: &str,
  update: impl FnOnce(&Connection, &Entitlement) -> Result<String, Response>,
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
  let detail = match update(&conn, &ent) {
    Ok(detail) => detail,
    Err(resp) => return resp,
  };
  audit_admin(&conn, action, user_id, &detail);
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
  let resp = admin_update_user(&state, &headers, id.trim(), "user_disable", |conn, _| {
    let _ = conn.execute("UPDATE users SET disabled = 1 WHERE id = ?1", params![id.trim()]);
    // Disabling revokes unredeemed web codes and live web sessions so
    // re-enabling later cannot resurrect them.
    delete_web_codes(conn, id.trim(), None);
    let _ = conn.execute(
      "DELETE FROM devices WHERE user_id = ?1 AND kind = 'web'",
      params![id.trim()],
    );
    Ok(String::new())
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
  admin_update_user(&state, &headers, id.trim(), "user_enable", |conn, _| {
    let _ = conn.execute("UPDATE users SET disabled = 0 WHERE id = ?1", params![id.trim()]);
    Ok(String::new())
  })
}

async fn admin_grant_buyout_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
  body: Option<Json<Value>>,
) -> Response {
  // Idempotency / explicit extend-from semantics: the page sends the
  // paidUntilMs it showed in the confirmation dialog. If the stored
  // value no longer matches (double-click, second admin, payment in
  // between), refuse instead of silently stacking another period.
  let expected: Option<Option<i64>> = body.as_ref().and_then(|Json(v)| {
    v.as_object()
      .filter(|o| o.contains_key("expectedPaidUntilMs"))
      .map(|o| o.get("expectedPaidUntilMs").and_then(|x| x.as_i64()))
  });
  admin_update_user(&state, &headers, id.trim(), "user_grant_buyout", |conn, ent| {
    if ent.exempt || ent.plan == "buyout" {
      return Err(json_error(
        StatusCode::CONFLICT,
        "already_permanent",
        "该用户为长期权益（历史权益/豁免），无需开通/续期，已阻止把长期权益降级为限期服务",
      ));
    }
    if let Some(expected_until) = expected {
      if ent.paid_until_ms != expected_until {
        return Err(json_error(
          StatusCode::CONFLICT,
          "grant_conflict",
          "该用户服务到期时间已变化（可能刚刚已开通/续期），请刷新列表后重新确认",
        ));
      }
    }
    let settings = load_settings(conn);
    let now = now_ms() as i64;
    let base = ent.paid_until_ms.unwrap_or(now).max(now);
    let paid_until = add_years_ms(conn, base, settings.service_years);
    let _ = conn.execute(
      "UPDATE users SET plan = 'paid', paid_at_ms = ?1, paid_until_ms = ?2 WHERE id = ?3",
      params![now, paid_until, id.trim()],
    );
    Ok(format!(
      "paidUntilMs={paid_until} disabled={}",
      ent.disabled
    ))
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
  let resp = admin_update_user(&state, &headers, id.trim(), "user_extend_trial", |conn, ent| {
    if ent.paid_active() && !ent.exempt {
      return Err(json_error(
        StatusCode::CONFLICT,
        "already_paid",
        "该用户服务有效期内，无需延长试用",
      ));
    }
    let now = now_ms() as i64;
    let base = ent.trial_expires_at_ms.unwrap_or(now).max(now);
    let next = base + req.days * 86_400_000;
    let _ = conn.execute(
      "UPDATE users SET trial_expires_at_ms = ?1 WHERE id = ?2",
      params![next, id.trim()],
    );
    Ok(format!("days={} trialExpiresAtMs={next}", req.days))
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
  let resp = admin_update_user(&state, &headers, id.trim(), "user_revoke", |conn, _| {
    let _ = conn.execute(
      "UPDATE users SET plan = 'trial', trial_expires_at_ms = ?1, paid_at_ms = NULL, paid_until_ms = NULL WHERE id = ?2",
      params![now_ms() as i64, id.trim()],
    );
    Ok(String::new())
  });
  if resp.status() == StatusCode::OK {
    state.disconnect_user_if_restricted(id.trim());
  }
  resp
}

fn generate_temporary_password() -> String {
  // Unambiguous alphabet (no 0/O/1/l/I) so the admin can read it aloud
  // or paste it into a chat without transcription errors.
  const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
  // Derive the modulus from the alphabet itself (55 chars): a hardcoded
  // 56 indexed one past the end and panicked on ~1/56 of draws.
  let n = ALPHABET.len() as u8;
  let limit = (256u16 / n as u16) * n as u16; // largest multiple of n within a byte range
  let mut out = String::with_capacity(16);
  while out.len() < 16 {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    for b in raw {
      // Rejection sampling keeps the distribution uniform.
      if (b as u16) < limit && out.len() < 16 {
        out.push(ALPHABET[(b % n) as usize] as char);
      }
    }
  }
  out
}

/// POST /v1/admin/users/:id/reset-password (admin auth): rescue tool.
/// Sets a one-time-shown temporary password, clears user TOTP, and
/// revokes every device/web session. Audited; the password itself is
/// never written to the audit log.
async fn admin_reset_password_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let user_id = id.trim().to_string();
  let temporary_password = generate_temporary_password();
  let resp = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    if load_entitlement(&conn, &state, &user_id).is_none() {
      return json_error(StatusCode::NOT_FOUND, "user_not_found", "用户不存在");
    }
    let _ = conn.execute(
      "UPDATE users SET password_hash = ?1, password_set = 1, totp_enabled = 0, totp_secret_enc = NULL, recovery_codes_hash = NULL WHERE id = ?2",
      params![hash_password(&temporary_password), user_id],
    );
    let _ = conn.execute("DELETE FROM devices WHERE user_id = ?1", params![user_id]);
    let _ = conn.execute(
      "DELETE FROM web_sessions WHERE user_id = ?1",
      params![user_id],
    );
    audit_admin(
      &conn,
      "user_password_reset",
      &user_id,
      "temporary_password_issued sessions_revoked totp_cleared",
    );
    match load_admin_user(&state, &conn, &user_id) {
      Some(user) => Json(json!({
        "ok": true,
        "temporaryPassword": temporary_password,
        "user": user,
      }))
      .into_response(),
      None => json_error(StatusCode::NOT_FOUND, "user_not_found", "用户不存在"),
    }
  };
  if resp.status() == StatusCode::OK {
    state.disconnect_user(&user_id);
  }
  resp
}

#[derive(Deserialize)]
struct AdminUnbindOauthReq {
  provider: String,
}

/// POST /v1/admin/users/:id/unbind-oauth (admin auth) {provider}:
/// rescue tool. Refuses to remove the account's last login method
/// (no password set, no bound email, no other identity).
async fn admin_unbind_oauth_handler(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(id): Path<String>,
  Json(req): Json<AdminUnbindOauthReq>,
) -> Response {
  if let Err(resp) = require_admin(&state, &headers) {
    return resp;
  }
  let user_id = id.trim().to_string();
  let provider = req.provider.trim().to_ascii_lowercase();
  if !oauth::OAUTH_PROVIDERS.iter().any(|(pid, _)| *pid == provider) {
    return json_error(StatusCode::BAD_REQUEST, "invalid_provider", "未知授权方式");
  }
  let conn = match state.db.lock() {
    Ok(c) => c,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  let row: Option<(i64, Option<String>, i64)> = conn
    .query_row(
      "SELECT password_set, email, email_verified FROM users WHERE id = ?1",
      params![user_id],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .ok()
    .flatten();
  let Some((password_set, email, email_verified)) = row else {
    return json_error(StatusCode::NOT_FOUND, "user_not_found", "用户不存在");
  };
  let identity_count: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?1",
      params![user_id],
      |r| r.get(0),
    )
    .unwrap_or(0);
  let bound: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM oauth_identities WHERE user_id = ?1 AND provider = ?2",
      params![user_id, provider],
      |r| r.get(0),
    )
    .unwrap_or(0);
  if bound == 0 {
    return json_error(
      StatusCode::NOT_FOUND,
      "identity_not_bound",
      "该用户未绑定此授权方式",
    );
  }
  let has_bound_email = email_verified != 0
    && email.as_deref().map(|v| !v.trim().is_empty()).unwrap_or(false);
  let remaining_methods = (password_set != 0) as i64
    + has_bound_email as i64
    + (identity_count - 1).max(0);
  if remaining_methods == 0 {
    return json_error(
      StatusCode::CONFLICT,
      "last_login_method",
      "这是该账号唯一的登录方式，解绑后将无法登录，已阻止；请先让用户设置密码或绑定邮箱",
    );
  }
  let _ = conn.execute(
    "DELETE FROM oauth_identities WHERE user_id = ?1 AND provider = ?2",
    params![user_id, provider],
  );
  audit_admin(&conn, "user_oauth_unbind", &user_id, &provider);
  match load_admin_user(&state, &conn, &user_id) {
    Some(user) => Json(json!({ "ok": true, "user": user })).into_response(),
    None => json_error(StatusCode::NOT_FOUND, "user_not_found", "用户不存在"),
  }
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
      audit_admin(&conn, "order_mark_paid", &order.id, &order.out_trade_no);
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
      audit_admin(&conn, "feedback_read", id.trim(), "");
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
    Ok(_) => {
      audit_admin(&conn, "feedback_delete", id.trim(), "");
      Json(json!({ "ok": true, "id": id.trim() })).into_response()
    }
    Err(_) => json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_write", "操作失败"),
  }
}


// ----- P2 compliance: announcement, audit log, data retention -----

/// Public in-app announcement (incident notice channel). Empty text
/// means no announcement. camelCase only, same rule as app version.
async fn announcement_handler(State(state): State<Arc<AppState>>) -> Response {
  let settings = match state.db.lock() {
    Ok(conn) => load_settings(&conn),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
  };
  Json(json!({
    "announcement": settings.announcement_text.trim(),
    "updatedAtMs": settings.announcement_updated_at_ms,
  }))
  .into_response()
}

/// Best-effort admin audit trail. Detail must never contain secret
/// values (keys/passwords/tokens) — field names and ids only.
fn audit_admin(conn: &Connection, action: &str, target: &str, detail: &str) {
  let _ = conn.execute(
    "INSERT INTO admin_audit_logs (action, target, detail, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
    params![
      action.chars().take(64).collect::<String>(),
      target.chars().take(128).collect::<String>(),
      detail.chars().take(512).collect::<String>(),
      now_ms() as i64
    ],
  );
}

async fn admin_list_audit_logs_handler(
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
  let mut stmt = match conn.prepare(
    "SELECT id, action, target, detail, created_at_ms FROM admin_audit_logs ORDER BY id DESC LIMIT ?1",
  ) {
    Ok(s) => s,
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  let items: Vec<Value> = match stmt.query_map(params![limit], |r| {
    Ok(json!({
      "id": r.get::<_, i64>(0)?,
      "action": r.get::<_, String>(1)?,
      "target": r.get::<_, String>(2)?,
      "detail": r.get::<_, String>(3)?,
      "createdAtMs": r.get::<_, i64>(4)?,
    }))
  }) {
    Ok(mapped) => mapped.flatten().collect(),
    Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_query", "查询失败"),
  };
  Json(json!({ "items": items, "total": items.len() })).into_response()
}

pub struct RetentionReport {
  pub feedback_deleted: usize,
  pub notify_raw_cleared: usize,
  pub devices_deleted: usize,
  pub audit_logs_deleted: usize,
}

/// Data-minimization retention (180 days): feedback bodies, payment
/// notify raw payloads and inactive device tokens are removed;
/// orders themselves stay for accounting. Audit logs keep 365 days.
pub fn run_data_retention_cleanup(conn: &Connection, now: i64) -> RetentionReport {
  let cutoff_180d = now - 180 * 86_400_000;
  let cutoff_365d = now - 365 * 86_400_000;
  RetentionReport {
    feedback_deleted: conn
      .execute("DELETE FROM feedback WHERE created_at_ms < ?1", params![cutoff_180d])
      .unwrap_or(0),
    notify_raw_cleared: conn
      .execute(
        "UPDATE orders SET notify_raw = NULL WHERE notify_raw IS NOT NULL AND created_at_ms < ?1",
        params![cutoff_180d],
      )
      .unwrap_or(0),
    devices_deleted: conn
      .execute("DELETE FROM devices WHERE last_seen_ms < ?1", params![cutoff_180d])
      .unwrap_or(0),
    audit_logs_deleted: conn
      .execute(
        "DELETE FROM admin_audit_logs WHERE created_at_ms < ?1",
        params![cutoff_365d],
      )
      .unwrap_or(0),
  }
}

/// Daily retention sweep, started once from main. First run happens
/// shortly after startup, then every 24h. Failures only log counts.
pub fn spawn_maintenance(state: Arc<AppState>) {
  tokio::spawn(async move {
    loop {
      tokio::time::sleep(Duration::from_secs(60)).await;
      if let Ok(conn) = state.db.lock() {
        let r = run_data_retention_cleanup(&conn, now_ms() as i64);
        if r.feedback_deleted + r.notify_raw_cleared + r.devices_deleted + r.audit_logs_deleted > 0 {
          eprintln!(
            "[diehao-sync-server] retention cleanup: feedback={} notify_raw={} devices={} audit={}",
            r.feedback_deleted, r.notify_raw_cleared, r.devices_deleted, r.audit_logs_deleted
          );
        }
      }
      tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    }
  });
}

const ADMIN_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="apple-touch-icon" href="/favicon.svg">
<title>管理后台</title>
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
  .tag.buyout,.tag.paid{background:#14351f;color:#7ee2a0}.tag.trial{background:#17304f;color:#8ec1ff}
  .tag.trial_expired,.tag.service_expired,.tag.disabled{background:#4a1f28;color:#ffb3bc}.tag.paid{background:#14351f;color:#7ee2a0}
  .actions{display:flex;gap:6px;flex-wrap:wrap}
  .actions button{padding:5px 9px;font-size:12px}
  button:disabled{opacity:.45;cursor:not-allowed}
  .sub{color:#7c8698;font-size:12px;margin-top:3px;line-height:1.7}
  .pager{display:flex;gap:10px;align-items:center;margin-top:12px;font-size:13px;color:#9aa3b2}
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
  .subtabs{display:flex;gap:6px;overflow-x:auto;padding-bottom:8px;margin-bottom:12px;-webkit-overflow-scrolling:touch;scrollbar-width:none}
  .subtabs::-webkit-scrollbar{display:none}
  .subtab{flex:0 0 auto;background:#0b0e14;border:1px solid #2a3347;color:#9aa3b2;border-radius:8px;padding:6px 14px;font-size:13px;white-space:nowrap}
  .subtab.active{background:#1c2434;color:#fff;border-color:#2f6fed}
  .guide{background:#0b0e14;border:1px solid #1e2533;border-radius:8px;padding:12px 14px;font-size:13px;color:#9aa3b2;line-height:1.8;margin-bottom:6px}
  .guide ol{margin:4px 0;padding-left:20px}
  .guide code{background:#1c2434;color:#8ec1ff;border-radius:4px;padding:1px 6px;font-size:12px;word-break:break-all}
  .guide a{color:#8ec1ff}
  .badge{display:inline-block;min-width:18px;text-align:center;background:#e5484d;color:#fff;border-radius:99px;font-size:11px;padding:1px 5px;margin-left:5px;vertical-align:1px}
  .instance-badge{display:inline-block;background:#17304f;color:#8ec1ff;border-radius:99px;font-size:12px;padding:2px 10px;vertical-align:2px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:16px}
  .stat{background:#0b0e14;border:1px solid #1e2533;border-radius:10px;padding:14px}
  .stat .num{font-size:24px;font-weight:600;line-height:1.2}
  .stat .lbl{color:#9aa3b2;font-size:12px;margin-top:4px}
  .stat .sub{color:#7c8698;font-size:12px;margin-top:2px}
  .secret-box{background:#0b0e14;border:1px solid #2a3347;border-radius:8px;padding:12px 14px;font-size:13px;line-height:1.9;word-break:break-all;margin-top:10px}
  .secret-box code{background:#1c2434;color:#8ec1ff;border-radius:4px;padding:1px 6px;font-size:12px}
</style>
</head>
<body>
<header><h1 id="adminTitle">管理后台</h1><span class="instance-badge hidden" id="instanceBadge">个人版</span><div class="sp"></div>
<button class="ghost hidden" id="logoutBtn" onclick="logout()">退出</button></header>
<main>
  <div id="loginCard" class="card">
    <h2>管理员登录</h2>
    <label>管理员密码（首次登录用初始令牌 ADMIN_TOKEN）</label>
    <input type="password" id="tokenInput" autocomplete="current-password" placeholder="输入管理员密码">
    <div style="margin-top:14px"><button onclick="login()">登录</button></div>
    <p class="hint">密码仅保存在本页 sessionStorage，请求以 Bearer 方式发送。登录后可在「安全」Tab 改为自己的密码，修改密码后初始令牌失效。账号安全使用邮箱验证码与 GitHub / 谷歌 / 微软授权登录。</p>
  </div>
  <div id="panel" class="hidden">
    <div id="msg"></div>
    <nav class="tabs">
      <button class="tab active" data-tab="overview" onclick="switchTab('overview')">概览</button>
      <button class="tab" data-tab="settings" data-commercial="1" onclick="switchTab('settings')">运营服务设置</button>
      <button class="tab" data-tab="payment" data-commercial="1" onclick="switchTab('payment')">支付配置</button>
      <button class="tab" data-tab="auth" onclick="switchTab('auth')">授权登录</button>
      <button class="tab" data-tab="users" onclick="switchTab('users')">用户管理</button>
      <button class="tab" data-tab="orders" data-commercial="1" onclick="switchTab('orders')">订单</button>
      <button class="tab" data-tab="feedback" onclick="switchTab('feedback')">意见反馈<span class="badge hidden" id="feedbackTabBadge"></span></button>
      <button class="tab" data-tab="audit" onclick="switchTab('audit')">审计日志</button>
      <button class="tab" data-tab="password" onclick="switchTab('password')">安全</button>
    </nav>
    <section class="card tab-panel" data-panel="overview">
      <h2>概览 <span class="hint" id="overviewMeta"></span></h2>
      <div class="stats">
        <div class="stat"><div class="num" id="ovUserCount">—</div><div class="lbl">用户数</div><div class="sub" id="ovUserSub"></div></div>
        <div class="stat"><div class="num" id="ovDeviceCount">—</div><div class="lbl">设备数</div></div>
        <div class="stat"><div class="num" id="ovSnapshotCount">—</div><div class="lbl">快照</div><div class="sub" id="ovSnapshotSub"></div></div>
        <div class="stat"><div class="num" id="ovEventCount">—</div><div class="lbl">同步事件</div><div class="sub" id="ovEventSub"></div></div>
        <div class="stat"><div class="num" id="ovBlobCount">—</div><div class="lbl">Blobs</div><div class="sub" id="ovBlobSub"></div></div>
        <div class="stat"><div class="num" id="ovDbSize">—</div><div class="lbl">数据库大小</div><div class="sub" id="ovDbSub"></div></div>
        <div class="stat"><div class="num" id="ovLastSync" style="font-size:16px;padding-top:5px">—</div><div class="lbl">最近同步</div></div>
        <div class="stat"><div class="num" id="ovUnreadFeedback">—</div><div class="lbl">未读反馈</div></div>
      </div>
      <h2>设备列表</h2>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>设备名</th><th>平台</th><th>账号</th><th>最后活跃</th><th>创建时间</th></tr></thead>
        <tbody id="ovDevicesBody"></tbody>
      </table></div>
      <div style="margin-top:14px"><button class="ghost" onclick="loadOverview()">刷新概览</button></div>
    </section>
    <section class="card tab-panel hidden" data-panel="settings" data-commercial="1">
      <h2>运营服务设置</h2>
      <p class="muted">软件本身开源免费；此处价格为自建账号与数据管理运营服务的服务费（服务器、存储、加密同步、数据安全管理与日常运营维护），不是软件售价。</p>
      <div class="row">
        <div><label>试用天数（新注册）</label><input type="number" id="trialDays" min="0" max="3650" step="1"></div>
        <div><label>服务费特惠价（元）</label><input type="number" id="priceYuan" min="0.01" step="0.01"></div>
        <div><label>服务费原价（元）</label><input type="number" id="originalPriceYuan" min="0.01" step="0.01"></div>
        <div><label>服务年限（年）</label><input type="number" id="serviceYears" min="1" max="50" step="1"></div>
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
      <label>站内公告（announcement，落地页横幅 + 公开接口展示；留空不显示。泄露/故障通知用）</label>
      <textarea id="announcement" rows="3" maxlength="1000" placeholder="公告内容，留空不显示"></textarea>
      <label>更新日志（changelog，客户端设置页显示）</label>
      <textarea id="changelog" rows="4" maxlength="4000" placeholder="本次更新内容，每行一条"></textarea>
      <div style="margin-top:14px;display:flex;gap:10px">
        <button onclick="saveSettings()">保存设置</button>
        <button class="ghost" onclick="loadAll()">刷新</button>
      </div>
    </section>
    <section class="card tab-panel hidden" data-panel="payment" data-commercial="1">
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
    <section class="card tab-panel hidden" data-panel="audit">
      <h2>管理员操作审计日志</h2>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>时间</th><th>操作</th><th>对象</th><th>详情</th></tr></thead>
        <tbody id="auditBody"></tbody>
      </table></div>
      <p class="hint">记录设置修改、用户权益、补单、反馈处理与改密等管理员操作（不记录密钥/密码值），保留 365 天。</p>
    </section>

    <section class="card tab-panel hidden" data-panel="auth">
      <h2>授权登录</h2>
      <p class="hint" style="margin:0 0 12px">配置 GitHub / 谷歌 / 微软授权登录与邮箱 SMTP。未启用或未填 Client ID / Secret 的方式不会出现在客户端登录页。密钥加密存储，留空表示不修改。</p>
      <nav class="subtabs">
        <button class="subtab active" data-subtab="github" onclick="switchSubTab('github')">GitHub</button>
        <button class="subtab" data-subtab="google" onclick="switchSubTab('google')">谷歌</button>
        <button class="subtab" data-subtab="microsoft" onclick="switchSubTab('microsoft')">微软</button>
        <button class="subtab" data-subtab="smtp" onclick="switchSubTab('smtp')">邮箱 SMTP</button>
      </nav>
      <div class="subpanel" data-subpanel="github">
        <div class="guide"><b>GitHub 操作指引</b>
          <ol>
            <li>打开 <a href="https://github.com/settings/developers" target="_blank" rel="noopener">github.com/settings/developers</a> → OAuth Apps → New OAuth App。</li>
            <li>Application name 填「智能组织引擎」，Homepage URL 填 <code class="site-origin"></code>。</li>
            <li>Authorization callback URL 填 <code class="cb-url" data-provider="github"></code>（必须一字不差）。</li>
            <li>创建后复制 Client ID，再点 Generate a new client secret 生成 Client Secret，填到下方并启用。</li>
          </ol>
        </div>
        <label style="display:flex;gap:8px;align-items:center;color:#e6e9f0;font-size:14px"><input type="checkbox" id="oauth_github_enabled"> 启用 GitHub 授权登录</label>
        <div class="row">
          <div><label>Client ID</label><input type="text" id="oauth_github_clientId" autocomplete="off"></div>
          <div><label>Client Secret（留空不修改）</label><input type="password" id="oauth_github_clientSecret" autocomplete="new-password"></div>
        </div>
        <p class="hint" id="oauth_github_state"></p>
      </div>
      <div class="subpanel hidden" data-subpanel="google">
        <div class="guide"><b>谷歌操作指引</b>
          <ol>
            <li>打开 <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener">Google Cloud Console → API 和服务 → 凭据</a>，先在「OAuth 同意屏幕」填应用名「智能组织引擎」与支持邮箱并发布。</li>
            <li>创建凭据 → OAuth 客户端 ID → 应用类型选「Web 应用」。</li>
            <li>已获授权的重定向 URI 填 <code class="cb-url" data-provider="google"></code>（必须一字不差）。</li>
            <li>复制生成的 Client ID 与 Client Secret 填到下方并启用。</li>
          </ol>
        </div>
        <label style="display:flex;gap:8px;align-items:center;color:#e6e9f0;font-size:14px"><input type="checkbox" id="oauth_google_enabled"> 启用谷歌授权登录</label>
        <div class="row">
          <div><label>Client ID</label><input type="text" id="oauth_google_clientId" autocomplete="off"></div>
          <div><label>Client Secret（留空不修改）</label><input type="password" id="oauth_google_clientSecret" autocomplete="new-password"></div>
        </div>
        <p class="hint" id="oauth_google_state"></p>
      </div>
      <div class="subpanel hidden" data-subpanel="microsoft">
        <div class="guide"><b>微软操作指引</b>
          <ol>
            <li>打开 <a href="https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade" target="_blank" rel="noopener">Azure 门户 → Microsoft Entra ID → 应用注册</a> → 新注册。</li>
            <li>名称填「智能组织引擎」，受支持的账户类型选「任何组织目录中的帐户和个人 Microsoft 帐户」。</li>
            <li>重定向 URI 平台选 Web，填 <code class="cb-url" data-provider="microsoft"></code>（必须一字不差）。</li>
            <li>注册后在「概述」复制应用程序(客户端) ID；到「证书和密码」新建客户端密码，复制其「值」填到下方并启用。</li>
          </ol>
        </div>
        <label style="display:flex;gap:8px;align-items:center;color:#e6e9f0;font-size:14px"><input type="checkbox" id="oauth_microsoft_enabled"> 启用微软授权登录</label>
        <div class="row">
          <div><label>Client ID（应用程序 ID）</label><input type="text" id="oauth_microsoft_clientId" autocomplete="off"></div>
          <div><label>Client Secret（客户端密码的值，留空不修改）</label><input type="password" id="oauth_microsoft_clientSecret" autocomplete="new-password"></div>
        </div>
        <p class="hint" id="oauth_microsoft_state"></p>
      </div>
      <div class="subpanel hidden" data-subpanel="smtp">
        <div class="guide"><b>QQ 邮箱 SMTP 操作指引</b>（邮箱验证码注册/登录发信，已预填 QQ 参数，你只需填邮箱和授权码）
          <ol>
            <li>登录 QQ 邮箱网页版 → 设置 → 账号 → POP3/IMAP/SMTP/Exchange/CardDAV/CalDAV 服务 → 开启「POP3/SMTP 服务」。</li>
            <li>按提示用手机短信验证，生成 16 位授权码（授权码不是 QQ 登录密码）。</li>
            <li>下方只填两项：用户名填你的 QQ 邮箱完整地址，密码填刚生成的授权码；服务器 smtp.qq.com、端口 465、SSL 已自动填好，发件人会随邮箱自动带出。</li>
            <li>勾选「启用邮箱 SMTP」后点保存设置即可。</li>
          </ol>
        </div>
        <label style="display:flex;gap:8px;align-items:center;color:#e6e9f0;font-size:14px"><input type="checkbox" id="smtp_enabled"> 启用邮箱 SMTP</label>
        <div class="row">
          <div><label>SMTP 服务器（host）</label><input type="text" id="smtp_host" placeholder="smtp.qq.com" autocomplete="off"></div>
          <div><label>端口（port，SSL 常用 465，STARTTLS 常用 587）</label><input type="number" id="smtp_port" min="1" max="65535" step="1"></div>
          <div><label>QQ 邮箱（完整地址，只需填这一项和授权码）</label><input type="text" id="smtp_username" placeholder="例如 123456@qq.com" oninput="syncSmtpFrom()" autocomplete="off"></div>
          <div><label>QQ 邮箱授权码（16 位，留空不修改）</label><input type="password" id="smtp_password" autocomplete="new-password"></div>
          <div><label>发件人（from）</label><input type="text" id="smtp_from" placeholder="随 QQ 邮箱自动带出" autocomplete="off"></div>
          <div><label>加密方式</label><select id="smtp_secure" style="width:100%;background:#0b0e14;border:1px solid #2a3347;border-radius:8px;color:#e6e9f0;padding:9px 11px;font-size:14px"><option value="ssl">SSL</option><option value="starttls">STARTTLS</option><option value="none">无加密（不推荐）</option></select></div>
        </div>
        <p class="hint" id="smtp_state"></p>
        <div style="margin-top:10px"><button class="ghost" type="button" onclick="testSmtp()">发送测试邮件</button></div>
      </div>
      <div style="margin-top:14px;display:flex;gap:10px">
        <button onclick="saveSettings()">保存设置</button>
        <button class="ghost" onclick="loadAll()">刷新</button>
      </div>
    </section>
    <section class="card tab-panel hidden" data-panel="password">
      <h2>安全</h2>
      <h2 style="font-size:14px">修改管理员密码</h2>
      <div class="row">
        <div><label>新密码（至少 8 个字符）</label><input type="password" id="newAdminPassword" autocomplete="new-password" placeholder="输入新密码"></div>
        <div><label>确认新密码</label><input type="password" id="confirmAdminPassword" autocomplete="new-password" placeholder="再次输入新密码"></div>
      </div>
      <div style="margin-top:14px"><button onclick="changeAdminPassword()">修改密码</button></div>
      <p class="hint" id="adminPasswordState"></p>
    </section>
    <section class="card tab-panel hidden" data-panel="users">
      <h2>用户管理</h2>
      <div style="display:flex;gap:10px;margin-bottom:12px;flex-wrap:wrap">
        <input type="text" id="userSearch" placeholder="搜索用户名 / 昵称 / 绑定邮箱 / 授权邮箱" style="flex:1;min-width:220px" onkeydown="if(event.key==='Enter')searchUsers()">
        <button class="ghost" onclick="searchUsers()">搜索</button>
        <button class="ghost" onclick="clearUserSearch()">清空</button>
      </div>
      <div style="overflow-x:auto"><table>
        <thead><tr><th>用户</th><th>账号状态</th><th>权益</th><th>设备</th><th>注册</th><th>操作</th></tr></thead>
        <tbody id="usersBody"></tbody>
      </table></div>
      <div class="pager">
        <button class="ghost" id="usersPrev" onclick="usersGoPage(-1)">上一页</button>
        <span id="usersPageInfo"></span>
        <button class="ghost" id="usersNext" onclick="usersGoPage(1)">下一页</button>
      </div>
      <div id="usersSecret"></div>
      <p class="hint">绑定邮箱仅指用户亲自验证码确认过的邮箱；授权邮箱是第三方账号带过来的邮箱，不算绑定。重置密码会生成一次性显示的临时密码，并撤销该用户全部设备会话。</p>
    </section>
    <section class="card tab-panel hidden" data-panel="orders" data-commercial="1">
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
let instanceMode="open";
function isPersonal(){return instanceMode==="first_only"}
function applyInstanceMode(mode){
  if(mode)instanceMode=mode;
  const personal=isPersonal();
  const title=personal?"个人版管理后台":"管理后台";
  document.title=title;$("adminTitle").textContent=title;
  $("instanceBadge").classList.toggle("hidden",!personal);
  document.querySelectorAll('.tab[data-commercial="1"]').forEach(b=>b.classList.toggle("hidden",personal));
  if(personal){
    document.querySelectorAll('.tab-panel[data-commercial="1"]').forEach(pn=>pn.classList.add("hidden"));
    const active=document.querySelector(".tab.active");
    if(active&&active.dataset.commercial==="1")switchTab("overview");
  }
}
function fmtBytes(n){
  n=Number(n)||0;
  if(n<1024)return n+" B";
  const units=["KB","MB","GB","TB"];let v=n;
  for(const u of units){v/=1024;if(v<1024)return v.toFixed(v>=100?0:1)+" "+u}
  return v.toFixed(1)+" PB";
}
async function api(path,opts,retried){
  opts=opts||{};
  const headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"};
  opts.headers=Object.assign(headers,opts.headers||{});
  const r=await fetch(path,opts);const data=await r.json().catch(()=>({}));
  if(!r.ok){
    const err=new Error(data.message||data.error||("HTTP "+r.status));err.code=data.error;throw err;
  }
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
function switchSubTab(name){
  document.querySelectorAll(".subtab").forEach(b=>b.classList.toggle("active",b.dataset.subtab===name));
  document.querySelectorAll(".subpanel").forEach(pn=>pn.classList.toggle("hidden",pn.dataset.subpanel!==name));
}
document.querySelectorAll(".cb-url").forEach(el=>{el.textContent=location.origin+"/v1/auth/oauth/"+el.dataset.provider+"/callback"});
document.querySelectorAll(".site-origin").forEach(el=>{el.textContent=location.origin});
fetch("/health").then(r=>r.json()).then(d=>applyInstanceMode(d.instanceMode)).catch(()=>{});
function show(){$("loginCard").classList.add("hidden");$("panel").classList.remove("hidden");$("logoutBtn").classList.remove("hidden")}
async function loadAll(){
  try{
    const tasks=[loadOverview(),loadSettings(),loadUsers(),loadFeedback(),loadAudit()];
    if(!isPersonal())tasks.push(loadOrders());
    await Promise.all(tasks);
    msg("已刷新 "+new Date().toLocaleTimeString("zh-CN",{hour12:false}));
  }catch(e){msg("加载失败："+e.message)}
}
async function loadOverview(){
  const d=await api("/v1/admin/overview");
  applyInstanceMode(d.instanceMode);
  const sync=d.sync||{},db=d.database||{};
  $("overviewMeta").textContent=(isPersonal()?"个人版（first_only）":"运营服务版（open）")+(d.version?" · v"+d.version:"");
  $("ovUserCount").textContent=d.userCount==null?"—":d.userCount;
  $("ovUserSub").textContent=d.disabledUserCount?("其中禁用 "+d.disabledUserCount):"";
  $("ovDeviceCount").textContent=d.deviceCount==null?"—":d.deviceCount;
  $("ovSnapshotCount").textContent=sync.snapshotCount==null?"—":sync.snapshotCount;
  $("ovSnapshotSub").textContent=fmtBytes(sync.snapshotBytes)+(sync.snapshotLatestAtMs?" · "+fmt(sync.snapshotLatestAtMs):"");
  $("ovEventCount").textContent=sync.eventCount==null?"—":sync.eventCount;
  $("ovEventSub").textContent=sync.eventLatestAtMs?fmt(sync.eventLatestAtMs):"";
  $("ovBlobCount").textContent=sync.blobCount==null?"—":sync.blobCount;
  $("ovBlobSub").textContent=fmtBytes(sync.blobBytes)+(sync.blobLatestAtMs?" · "+fmt(sync.blobLatestAtMs):"");
  $("ovDbSize").textContent=fmtBytes(d.databaseSizeBytes!=null?d.databaseSizeBytes:db.sizeBytes);
  $("ovDbSub").textContent="sync.db "+fmtBytes(db.dbSizeBytes)+(db.walSizeBytes?" · WAL "+fmtBytes(db.walSizeBytes):"");
  $("ovLastSync").textContent=sync.lastSyncAtMs?fmt(sync.lastSyncAtMs):"—";
  $("ovUnreadFeedback").textContent=d.unreadFeedbackCount==null?"—":d.unreadFeedbackCount;
  $("ovDevicesBody").innerHTML=(d.devices||[]).map(dev=>
    "<tr><td>"+esc(dev.name||"—")+"</td><td>"+esc(dev.platform||"—")+"</td><td>"+esc(dev.username||"")+"</td>"+
    "<td>"+fmt(dev.lastActiveMs||dev.lastSeenMs)+"</td><td>"+fmt(dev.createdAtMs)+"</td></tr>"
  ).join("")||'<tr><td colspan="5">暂无设备</td></tr>';
}
async function loadSettings(){
  const s=await api("/v1/admin/settings");
  applyInstanceMode(s.instanceMode);
  $("trialDays").value=s.trialDays;$("priceYuan").value=(s.priceCents/100).toFixed(2);$("originalPriceYuan").value=((s.originalPriceCents||28000)/100).toFixed(2);$("serviceYears").value=s.serviceYears||3;
  $("epayApiUrl").value=s.epayApiUrl||"";$("epayPid").value=s.epayPid||"";
  $("downloadUrlAndroid").value=s.downloadUrlAndroid||s.downloadUrl||"";
  $("downloadUrlWindows").value=s.downloadUrlWindows||s.downloadUrl||"";
  $("downloadUrlMacos").value=s.downloadUrlMacos||"";
  $("latestVersion").value=s.latestVersion||"";
  $("changelog").value=s.changelog||"";
  $("announcement").value=s.announcement||"";
  $("epayKey").value="";$("epayKey").placeholder=s.epayKeySet?"已设置（********），留空不修改":"尚未设置";
  $("methods").innerHTML=METHODS.map(([m,label])=>{
    const cfg=(s.payMethods||{})[m]||{};
    return '<div class="method"><label><input type="checkbox" id="m_'+m+'_enabled" '+(cfg.enabled?"checked":"")+'> '+label+'</label>'+
      '<input type="text" id="m_'+m+'_type" placeholder="type，如 '+m+'" value="'+esc(cfg.type||"")+'"></div>';
  }).join("");
  $("adminPasswordState").textContent=s.adminPasswordSet?"当前使用后台设置的管理员密码（初始令牌已失效）。":"当前使用初始令牌登录，建议立即改为自己的密码。";
  for(const p of ["github","google","microsoft"]){
    const cfg=(s.oauthProviders||{})[p]||{};
    $("oauth_"+p+"_enabled").checked=!!cfg.enabled;
    $("oauth_"+p+"_clientId").value=cfg.clientId||"";
    $("oauth_"+p+"_clientSecret").value="";
    $("oauth_"+p+"_clientSecret").placeholder=cfg.clientSecretSet?"已设置（********），留空不修改":"尚未设置";
    $("oauth_"+p+"_state").textContent=cfg.configured?"已配置完整，客户端登录页会显示该授权按钮。":"尚未配置完整（启用 + Client ID + Client Secret 缺一不可），客户端不显示该按钮。";
  }
  const callbacks=s.oauthCallbackUrls||{};
  document.querySelectorAll(".cb-url").forEach(el=>{
    const cfg=(s.oauthProviders||{})[el.dataset.provider]||{};
    el.textContent=cfg.callbackUrl||callbacks[el.dataset.provider]||(location.origin+"/v1/auth/oauth/"+el.dataset.provider+"/callback");
  });
  document.querySelectorAll(".site-origin").forEach(el=>{el.textContent=s.publicBaseUrl||location.origin});
  const smtp=s.smtp||{};
  $("smtp_enabled").checked=!!smtp.enabled;
  $("smtp_host").value=smtp.host||"smtp.qq.com";$("smtp_port").value=smtp.port||465;
  $("smtp_username").value=smtp.username||"";$("smtp_from").value=smtp.from||smtp.username||"";
  $("smtp_secure").value=smtp.secure||"ssl";
  $("smtp_password").value="";$("smtp_password").placeholder=smtp.passwordSet?"已设置（********），留空不修改":"尚未设置";
  $("smtp_state").textContent=s.smtpConfigured?"SMTP 已配置完整，邮箱验证码可发送；开放注册将强制邮箱验证。":(s.smtpConfigError?("SMTP 配置有误："+s.smtpConfigError):"SMTP 尚未配置完整，填 QQ 邮箱+授权码并勾选启用后保存。")+(s.settingsEncryptionKeySet?"":" 服务端未设置 SETTINGS_ENCRYPTION_KEY，暂不能保存授权码。")+(s.emailDevEchoCode?" 警告：EMAIL_DEV_ECHO_CODE 开发回显已开启！":"");
  $("payState").textContent=s.epayConfigured?"易支付已配置完整。":"易支付尚未配置完整（接口地址/商户ID/密钥缺一不可），用户暂不能下单。";
}
function syncSmtpFrom(){const u=$("smtp_username").value.trim(),f=$("smtp_from");if(!f.value.trim()||f.dataset.auto==="1"){f.value=u;f.dataset.auto="1";}}
async function saveSettings(){
  const body={};
  if(!isPersonal()){
    const payMethods={};
    for(const [m] of METHODS)payMethods[m]={enabled:$("m_"+m+"_enabled").checked,type:$("m_"+m+"_type").value.trim()};
    Object.assign(body,{trialDays:parseInt($("trialDays").value,10),priceCents:Math.round(parseFloat($("priceYuan").value)*100),originalPriceCents:Math.round(parseFloat($("originalPriceYuan").value)*100),serviceYears:parseInt($("serviceYears").value,10),
      epayApiUrl:$("epayApiUrl").value.trim(),epayPid:$("epayPid").value.trim(),
      downloadUrlAndroid:$("downloadUrlAndroid").value.trim(),
      downloadUrlWindows:$("downloadUrlWindows").value.trim(),
      downloadUrlMacos:$("downloadUrlMacos").value.trim(),
      downloadUrl:$("downloadUrlAndroid").value.trim()||$("downloadUrlWindows").value.trim(),
      latestVersion:$("latestVersion").value.trim(),
      changelog:$("changelog").value.trim(),
      announcement:$("announcement").value.trim(),
      payMethods});
    const key=$("epayKey").value.trim();if(key)body.epayKey=key;
  }
  body.oauthProviders={};
  for(const p of ["github","google","microsoft"]){
    body.oauthProviders[p]={enabled:$("oauth_"+p+"_enabled").checked,clientId:$("oauth_"+p+"_clientId").value.trim()};
    const sec=$("oauth_"+p+"_clientSecret").value.trim();if(sec)body.oauthProviders[p].clientSecret=sec;
  }
  body.smtp={enabled:$("smtp_enabled").checked,host:$("smtp_host").value.trim()||"smtp.qq.com",port:parseInt($("smtp_port").value,10)||465,username:$("smtp_username").value.trim(),from:$("smtp_from").value.trim(),secure:$("smtp_secure").value};
  const smtpPw=$("smtp_password").value.trim();if(smtpPw)body.smtp.password=smtpPw;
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
const STATUS_LABEL={buyout:"长期权益",paid:"服务有效",service_expired:"服务到期",trial:"试用中",trial_expired:"试用到期",disabled:"已禁用"};
const USERS_PAGE_SIZE=50;
let usersPage=0,usersQuery="",usersTotal=0,serviceYears=3;
let usersById={};
const busyUsers=new Set();
function isPermanent(u){return !!(u.exempt||u.plan==="buyout")}
function grantResultMs(u){
  const base=Math.max(Date.now(),u.paidUntilMs||0);
  const d=new Date(base);d.setFullYear(d.getFullYear()+serviceYears);return d.getTime();
}
function searchUsers(){usersQuery=$("userSearch").value.trim();usersPage=0;loadUsers()}
function clearUserSearch(){$("userSearch").value="";usersQuery="";usersPage=0;loadUsers()}
function usersGoPage(delta){
  const pages=Math.max(1,Math.ceil(usersTotal/USERS_PAGE_SIZE));
  usersPage=Math.min(pages-1,Math.max(0,usersPage+delta));loadUsers();
}
async function loadUsers(){
  const q=usersQuery?"&q="+encodeURIComponent(usersQuery):"";
  const d=await api("/v1/admin/users?limit="+USERS_PAGE_SIZE+"&offset="+(usersPage*USERS_PAGE_SIZE)+q);
  usersTotal=d.total||0;
  if(d.serviceYears)serviceYears=d.serviceYears;
  const pages=Math.max(1,Math.ceil(usersTotal/USERS_PAGE_SIZE));
  if(usersPage>pages-1){usersPage=pages-1;return loadUsers()}
  $("usersPageInfo").textContent="共 "+usersTotal+" 位用户 · 第 "+(usersPage+1)+" / "+pages+" 页（每页 "+USERS_PAGE_SIZE+"，最新注册在前）";
  $("usersPrev").disabled=usersPage<=0;
  $("usersNext").disabled=usersPage>=pages-1;
  usersById={};
  (d.users||[]).forEach(u=>{usersById[u.userId]=u});
  $("usersBody").innerHTML=(d.users||[]).map(u=>{
    const st=u.entitlementStatus||u.plan;
    const busy=busyUsers.has(u.userId);
    const dis=busy?" disabled":"";
    const boundIds=(u.oauthIdentities||[]).filter(i=>i.bound);
    const loginMethods=(u.passwordSet?1:0)+(u.emailBound?1:0)+boundIds.length;
    const stateLines=[];
    stateLines.push(u.emailBound
      ?"绑定邮箱："+esc(u.email)
      :'<span class="tag trial_expired">邮箱未绑定</span>');
    if(u.unverifiedEmail)stateLines.push("未验证邮箱："+esc(u.unverifiedEmail)+"（不算绑定）");
    stateLines.push(u.passwordSet?"已设密码":'<span class="tag trial_expired">未设密码</span>');
    boundIds.forEach(i=>{
      const lastMethod=loginMethods<=1;
      stateLines.push(esc(i.label)+"授权"+(i.email?" · 授权邮箱："+esc(i.email):"")+
        ' <button class="ghost" style="padding:2px 8px;font-size:11px"'+(busy||lastMethod?" disabled":"")+
        (lastMethod?' title="唯一登录方式，不能解绑"':"")+
        ' onclick="unbindOauth(\''+u.userId+'\',\''+esc(i.provider)+'\',\''+esc(i.label)+'\')">解绑</button>');
    });
    if(!boundIds.length)stateLines.push("未绑定第三方授权");
    const entLines=['<span class="tag '+esc(st)+'">'+esc(STATUS_LABEL[st]||st)+"</span>"];
    if(isPermanent(u))entLines.push("长期有效，无需续期");
    else{
      if(u.paidUntilMs)entLines.push("服务到期："+fmt(u.paidUntilMs));
      if(u.trialExpiresAtMs)entLines.push("试用到期："+fmt(u.trialExpiresAtMs));
    }
    if(u.disabled)entLines.push('<span class="tag disabled">已禁用</span>');
    return "<tr><td>"+esc(u.username)+(u.nickname?'<div class="sub">昵称：'+esc(u.nickname)+"</div>":"")+
      (u.exempt?' <span class="tag">首用户豁免</span>':"")+"</td>"+
      '<td><div class="sub" style="margin-top:0;color:#c7cedb">'+stateLines.join("<br>")+"</div></td>"+
      '<td><div class="sub" style="margin-top:0;color:#c7cedb">'+entLines.join("<br>")+"</div></td>"+
      "<td>"+esc(u.deviceCount)+"</td><td>"+fmt(u.createdAtMs)+"</td>"+
      '<td><div class="actions">'+
      (isPersonal()?"":
        (isPermanent(u)?"":'<button class="ghost"'+dis+' onclick="grantService(\''+u.userId+'\')">开通/续期服务</button>')+
        '<button class="ghost"'+dis+' onclick="extendTrial(\''+u.userId+'\')">延长试用</button>'+
        '<button class="ghost"'+dis+' onclick="userAction(\''+u.userId+'\',\'revoke\')">撤销权益</button>')+
      '<button class="ghost"'+dis+' onclick="resetUserPassword(\''+u.userId+'\')">重置密码</button>'+
      (u.disabled
        ?'<button class="ghost"'+dis+' onclick="userAction(\''+u.userId+'\',\'enable\')">启用</button>'
        :'<button class="danger"'+dis+' onclick="userAction(\''+u.userId+'\',\'disable\')">禁用</button>')+
      "</div></td></tr>";
  }).join("")||'<tr><td colspan="6">暂无符合条件的用户</td></tr>';
}
async function withUserBusy(id,fn){
  if(busyUsers.has(id))return;
  busyUsers.add(id);
  document.querySelectorAll("#usersBody button").forEach(b=>{b.disabled=true});
  try{await fn()}finally{busyUsers.delete(id);loadUsers().catch(()=>{})}
}
async function grantService(id){
  const u=usersById[id];if(!u)return;
  if(isPermanent(u)){msg("该用户为长期权益，无需开通/续期");return}
  const result=grantResultMs(u);
  let text="为用户 "+u.username+" 开通/续期 "+serviceYears+" 年服务？\n"+
    "当前服务到期："+(u.paidUntilMs?fmt(u.paidUntilMs):"无")+"\n"+
    "开通后服务到期："+fmt(result);
  if(u.disabled)text+="\n\n注意：该用户当前处于禁用状态，开通后仍不能使用，需再点「启用」。";
  if(!confirm(text))return;
  await withUserBusy(id,async()=>{
    try{
      const d=await api("/v1/admin/users/"+id+"/grant-buyout",{method:"POST",
        body:JSON.stringify({expectedPaidUntilMs:u.paidUntilMs||null})});
      const nu=d.user||{};
      msg("已开通/续期，服务到期："+fmt(nu.paidUntilMs)+
        (nu.disabled?"。注意：该用户仍处于禁用状态，需点「启用」后才能使用。":""));
    }catch(e){msg("开通/续期失败："+e.message)}
  });
}
async function userAction(id,action){
  const u=usersById[id]||{};
  if(action==="revoke"&&!confirm("撤销用户 "+(u.username||"")+" 的服务权益并置为试用到期？"))return;
  if(action==="disable"&&!confirm("禁用用户 "+(u.username||"")+"？其现有令牌将立即失效。"))return;
  await withUserBusy(id,async()=>{
    try{await api("/v1/admin/users/"+id+"/"+action,{method:"POST",body:"{}"});msg("操作成功")}
    catch(e){msg("操作失败："+e.message)}
  });
}
async function extendTrial(id){
  const v=prompt("延长试用天数（可为负数）","7");if(v===null)return;
  const days=parseInt(v,10);if(!days){msg("天数无效");return}
  await withUserBusy(id,async()=>{
    try{await api("/v1/admin/users/"+id+"/extend-trial",{method:"POST",body:JSON.stringify({days})});msg("已延长试用")}
    catch(e){msg("操作失败："+e.message)}
  });
}
async function resetUserPassword(id){
  const u=usersById[id]||{};
  if(!confirm("重置用户 "+(u.username||"")+" 的密码？\n将生成一次性显示的临时密码，并撤销其全部设备会话、清除其两步验证。"))return;
  await withUserBusy(id,async()=>{
    try{
      const d=await api("/v1/admin/users/"+id+"/reset-password",{method:"POST",body:"{}"});
      $("usersSecret").innerHTML='<div class="secret-box">用户 '+esc(u.username||"")+
        ' 的临时密码（仅显示这一次，请转交用户并提醒登录后立即修改）：<code>'+esc(d.temporaryPassword)+"</code></div>";
      msg("密码已重置，全部会话已撤销");
    }catch(e){msg("重置失败："+e.message)}
  });
}
async function unbindOauth(id,provider,label){
  const u=usersById[id]||{};
  if(!confirm("解绑用户 "+(u.username||"")+" 的"+label+"授权？解绑后不能再用该方式登录。"))return;
  await withUserBusy(id,async()=>{
    try{
      await api("/v1/admin/users/"+id+"/unbind-oauth",{method:"POST",body:JSON.stringify({provider})});
      msg("已解绑"+label+"授权");
    }catch(e){msg("解绑失败："+e.message)}
  });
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
  if(!confirm("确认手动补单并为该用户开通/续期服务？"))return;
  try{await api("/v1/admin/orders/"+id+"/mark-paid",{method:"POST",body:"{}"});msg("补单成功");loadAll();}
  catch(e){msg("补单失败："+e.message)}
}
async function loadAudit(){
  const d=await api("/v1/admin/audit-logs?limit=200");
  $("auditBody").innerHTML=(d.items||[]).map(a=>
    "<tr><td>"+fmt(a.createdAtMs)+"</td><td>"+esc(a.action)+"</td><td>"+esc(a.target||"—")+'</td><td class="fb-content">'+esc(a.detail||"—")+"</td></tr>"
  ).join("")||'<tr><td colspan="4">暂无审计记录</td></tr>';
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
// Customer-facing mail failure: never leak SMTP host/port/field names or
// raw server errors; details go to the server log for the admin.
const EMAIL_SEND_FAILED_MESSAGE: &str = "验证码暂时发不出去，是我们这边的问题，请稍后再试";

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
    "reset_password" | "reset-password" | "password_reset" => Ok("reset_password"),
    "delete_account" | "delete-account" => Ok("delete_account"),
    _ => Err(json_error(
      StatusCode::BAD_REQUEST,
      "invalid_purpose",
      "验证码用途需为 register / login / bind / reset_password / delete_account",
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
      "SELECT email, nickname, email_verified FROM users WHERE id =?1",
      params![user_id],
      |r| {
        Ok((
          r.get::<_, Option<String>>(0)?,
          r.get::<_, Option<String>>(1)?,
          r.get::<_, i64>(2)?,
        ))
      },
    )
    .optional()
    .ok()
    .flatten()
    .map(|(email, nickname, verified)| {
      (
        if verified != 0 {
          email.filter(|v| !v.trim().is_empty())
        } else {
          None
        },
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
  let bind_user_id = if purpose == "bind" || purpose == "delete_account" {
    match authenticate_request(&state, &headers, None) {
      Ok(authed) => Some(authed.user_id),
      Err(resp) => return resp,
    }
  } else {
    None
  };
  // reset_password: logged-in callers (user center) may only get a code
  // for their own bound email; anonymous callers (forgot password) only
  // for a registered email. A presented-but-invalid token is an error,
  // not silently downgraded to anonymous.
  let reset_user_id = if purpose == "reset_password"
    && extract_bearer_token(&headers, None).is_some()
  {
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
  let (smtp, owner_password_set) = {
    let conn = match state.db.lock() {
      Ok(c) => c,
      Err(_) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, "db_lock", "服务繁忙"),
    };
    // Purpose-specific account checks (explicit errors over silent drops:
    // this product's clients need to tell the user what to fix).
    let owner: Option<(String, i64, i64)> = conn
      .query_row(
        "SELECT id, password_set, email_verified FROM users WHERE email =?1",
        params![email],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
      )
      .optional()
      .ok()
      .flatten();
    // Only a code-confirmed (verified) email counts as bound; provider
    // emails live in oauth_identities and never reach users.email.
    let verified_owner = owner
      .as_ref()
      .filter(|(_, _, verified)| *verified != 0)
      .map(|(id, _, _)| id.clone());
    match purpose {
      "register" => {
        if let Some((_, owner_password_set, _)) = &owner {
          let message = if *owner_password_set == 0 {
            "该邮箱已通过授权登录注册，请使用授权登录，或登录后在用户中心绑定邮箱"
          } else {
            "该邮箱已注册，请直接登录"
          };
          return json_error(StatusCode::CONFLICT, "email_taken", message);
        }
      }
      "login" if verified_owner.is_none() => {
        return json_error(
          StatusCode::NOT_FOUND,
          "email_not_registered",
          "该邮箱尚未注册或未绑定账号",
        );
      }
      "bind" => {
        if let Some((owner_id, _, owner_verified)) = &owner {
          if Some(owner_id.as_str()) != bind_user_id.as_deref() {
            return json_error(
              StatusCode::CONFLICT,
              "email_taken",
              "该邮箱已被其他账号绑定",
            );
          }
          if *owner_verified != 0 {
            return json_error(
              StatusCode::CONFLICT,
              "email_already_bound",
              "该邮箱已绑定当前账号",
            );
          }
        }
      }
      "delete_account" => {
        if verified_owner.as_deref() != bind_user_id.as_deref() {
          return json_error(
            StatusCode::BAD_REQUEST,
            "email_not_bound",
            "该邮箱未绑定当前账号",
          );
        }
      }
      "reset_password" => match (&verified_owner, &reset_user_id) {
        (Some(owner_id), Some(uid)) if owner_id == uid => {}
        (Some(_), None) => {}
        (None, None) => {
          return json_error(
            StatusCode::NOT_FOUND,
            "email_not_registered",
            "该邮箱尚未注册或未绑定账号",
          );
        }
        _ => {
          return json_error(
            StatusCode::BAD_REQUEST,
            "email_not_bound",
            "该邮箱未绑定当前账号",
          );
        }
      },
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
          eprintln!("email code not sent: SMTP not configured (purpose={purpose})");
          return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "smtp_not_configured",
            EMAIL_SEND_FAILED_MESSAGE,
          );
        }
        Err(reason) => {
          eprintln!("email code not sent: SMTP misconfigured (purpose={purpose}): {reason}");
          return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "smtp_misconfigured",
            EMAIL_SEND_FAILED_MESSAGE,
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
    (smtp, owner.as_ref().map(|(_, password_set, _)| *password_set))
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
    eprintln!("email code not sent: SMTP not configured (purpose={purpose})");
    return json_error(
      StatusCode::SERVICE_UNAVAILABLE,
      "smtp_not_configured",
      EMAIL_SEND_FAILED_MESSAGE,
    );
  };
  // reset_password doubles as set-first-password for OAuth accounts that
  // never set one; word the email by the account's actual state.
  let (purpose_label, purpose_label_en) = match purpose {
    "register" => ("注册", "registration"),
    "login" => ("登录", "sign-in"),
    "bind" => ("绑定邮箱", "email binding"),
    "delete_account" => ("注销账号", "account deletion"),
    "reset_password" if owner_password_set == Some(0) => ("设置密码", "password setup"),
    "reset_password" => ("重置密码", "password reset"),
    _ => ("账号验证", "account verification"),
  };
  let base_url = public_base_url(&state, &headers);
  let domain = base_url
    .split("://")
    .nth(1)
    .unwrap_or(&base_url)
    .split('/')
    .next()
    .unwrap_or("")
    .trim()
    .to_string();
  let show_domain = !domain.is_empty()
    && !domain.starts_with("localhost")
    && !domain.starts_with("127.");
  let subject = if show_domain {
    format!("【智能组织引擎】{purpose_label}验证码（{domain}）")
  } else {
    format!("【智能组织引擎】{purpose_label}验证码")
  };
  let (warning_zh, warning_en) = if purpose == "delete_account" {
    (
      "\n警告：注销账号不可恢复，账号与同步数据将被永久删除。如非本人操作，请勿填写此验证码。\n",
      "\nWarning: account deletion is irreversible. Your account and synced data will be permanently deleted. If you did not request this, do not enter this code.\n",
    )
  } else {
    ("", "")
  };
  let domain_line = if show_domain {
    format!("\n{domain}")
  } else {
    String::new()
  };
  let body = format!(
    "您好，\n\n您正在进行{purpose_label}操作，验证码为：\n\n    {code}\n\n验证码 10 分钟内有效，请勿泄露给他人。重新获取验证码后，旧验证码将失效。{warning_zh}\n如非本人操作，请忽略本邮件。\n\n——\n\nHello,\n\nYou are performing {purpose_label_en}. Your verification code is:\n\n    {code}\n\nThe code is valid for 10 minutes. Do not share it with anyone. Requesting a new code invalidates the previous one.{warning_en}\nIf you did not request this, please ignore this email.\n\n智能组织引擎 Smart Organization Engine{domain_line}\n"
  );
  if let Err(reason) = send_email(&smtp, &email, &subject, &body).await {
    // Delivery failed: drop the row so the user can retry immediately
    // instead of waiting out the resend cooldown for a code never sent.
    if let Ok(conn) = state.db.lock() {
      let _ = conn.execute("DELETE FROM email_codes WHERE id =?1", params![code_id]);
    }
    eprintln!("email code send failed (purpose={purpose}): {reason}");
    return json_error(
      StatusCode::BAD_GATEWAY,
      "smtp_send_failed",
      EMAIL_SEND_FAILED_MESSAGE,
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
    Option<i64>,
    i64,
    i64,
  )> = conn
    .query_row(
      r#"
SELECT id, username, nickname, plan, trial_expires_at_ms, paid_at_ms, paid_until_ms, disabled,
(id = (SELECT id FROM users ORDER BY created_at_ms ASC, id ASC LIMIT 1))
FROM users WHERE email =?1 AND email_verified != 0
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
          r.get(8)?,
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
    paid_until_ms,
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
    paid_until_ms,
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
  if let Some(obj) = body.as_object_mut() {
    let pwd_set = oauth::password_set(&conn, &user_id);
    obj.insert("passwordSet".to_string(), json!(pwd_set));
    obj.insert("hasPassword".to_string(), json!(pwd_set));
    obj.insert("emailVerified".to_string(), json!(true));
    obj.insert(
      "oauthIdentities".to_string(),
      oauth::identities_json(&conn, &user_id),
    );
  }
  add_entitlement_fields(&mut body, &entitlement);
  if entitlement.trial_expired() {
    if let Some(obj) = body.as_object_mut() {
      obj.insert("error".to_string(), json!("trial_expired"));
      obj.insert(
        "message".to_string(),
        json!("试用已到期，开通服务后可继续同步；当前仅可查看账号与完成支付"),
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
  let owner: Option<(String, i64)> = conn
    .query_row(
      "SELECT id, email_verified FROM users WHERE email =?1",
      params![email],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .ok()
    .flatten();
  if let Some((owner_id, owner_verified)) = &owner {
    if owner_id != &authed.user_id {
      return json_error(
        StatusCode::CONFLICT,
        "email_taken",
        "该邮箱已被其他账号绑定",
      );
    }
    if *owner_verified != 0 {
      return json_error(
        StatusCode::CONFLICT,
        "email_already_bound",
        "该邮箱已绑定当前账号",
      );
    }
    // Own unverified placeholder: fall through so the code confirms it.
  }
  if let Err(resp) = verify_email_code(&conn, &email, "bind", &req.code) {
    return resp;
  }
  let updated = match &nickname {
    Some(nick) => conn.execute(
      "UPDATE users SET email =?1, nickname =?2, email_verified = 1 WHERE id =?3",
      params![email, nick, authed.user_id],
    ),
    None => conn.execute(
      "UPDATE users SET email =?1, email_verified = 1 WHERE id =?2",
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
  if let Err(resp) = require_client_scope(&authed) {
    return resp;
  }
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
      let pwd_set = oauth::password_set(&conn, &authed.user_id);
      let mut body = json!({
      "userId": authed.user_id,
      "username": authed.username,
      "avatarUrl": user_avatar_url(&conn, &authed.user_id),
      "oauthIdentities": oauth::identities_json(&conn, &authed.user_id),
      "passwordSet": pwd_set,
      "hasPassword": pwd_set,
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
// (smtp_password, unified with the 授权登录 admin tab). The key is derived with PBKDF2-HMAC-SHA256 from the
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

fn smtp_encryption_key(config: &ServerConfig) -> Option<[u8; 32]> {
  let raw = config.settings_encryption_key.as_deref()?.trim();
  if raw.is_empty() {
    return None;
  }
  if let Ok(bytes) = BASE64_STANDARD.decode(raw) {
    if bytes.len() == 32 { let mut k=[0u8;32]; k.copy_from_slice(&bytes); return Some(k); }
  }
  if raw.len()==64 { let mut k=[0u8;32]; let mut ok=true;
    for i in 0..32 { match u8::from_str_radix(&raw[i*2..i*2+2],16){Ok(v)=>k[i]=v,Err(_)=>{ok=false;break;}} }
    if ok { return Some(k); } }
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
  let key = smtp_encryption_key(config).ok_or_else(|| {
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
  let key = smtp_encryption_key(config)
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
  if matches!(get_setting(conn, "smtp_enabled").as_deref().map(str::trim), Some("0") | Some("false")) {
    return Ok(None);
  }
  let host = get_setting(conn, "smtp_host").unwrap_or_default();
  let host = host.trim().to_string();
  let username0 = get_setting(conn, "smtp_username").unwrap_or_default();
  let from = get_setting(conn, "smtp_from").unwrap_or_default();
  let from = if from.trim().is_empty() { username0.trim().to_ascii_lowercase() } else { from.trim().to_ascii_lowercase() };
  if username0.trim().is_empty() && get_setting(conn, "smtp_password").unwrap_or_default().trim().is_empty()
      && get_setting(conn, "smtp_password_enc").unwrap_or_default().trim().is_empty() {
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
  let security_raw = get_setting(conn, "smtp_secure").filter(|v|!v.trim().is_empty()).or_else(|| get_setting(conn, "smtp_security")).unwrap_or_default();
  let security = match security_raw.trim() {
    "" => SmtpSecurity::Ssl,
    raw => SmtpSecurity::parse(raw)
      .ok_or_else(|| format!("SMTP 加密方式无效：{raw}（应为 ssl / starttls / none）"))?,
  };
  let username = get_setting(conn, "smtp_username")
    .unwrap_or_default()
    .trim()
    .to_string();
  let password_enc = get_setting(conn, "smtp_password").filter(|v|!v.trim().is_empty())
    .or_else(|| get_setting(conn, "smtp_password_enc")).unwrap_or_default();
  let password = if password_enc.trim().is_empty() {
    String::new()
  } else if password_enc.trim().starts_with(ENC_PREFIX) {
    decrypt_setting_value(password_enc.trim())
  } else if password_enc.trim().starts_with("v1:") {
    decrypt_setting(config, password_enc.trim())?
  } else {
    password_enc.trim().to_string()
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
  let password_set = get_setting(conn, "smtp_password").filter(|v|!v.trim().is_empty()).or_else(|| get_setting(conn, "smtp_password_enc"))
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
  "smtpSecurity": get_setting(conn, "smtp_secure").filter(|v|!v.trim().is_empty()).or_else(|| get_setting(conn, "smtp_security"))
  .map(|v| v.trim().to_ascii_lowercase())
  .filter(|v|!v.is_empty())
  .unwrap_or_else(|| "ssl".to_string()),
  "smtpConfigured": configured,
  "smtpConfigError": config_error,
  "settingsEncryptionKeySet": smtp_encryption_key(config).is_some(),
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
"【智能组织引擎】SMTP 测试邮件",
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
  fn paid_service_expiry_and_trial_grace() {
    let now = now_ms() as i64;
    let active = Entitlement {
      plan: "paid".to_string(),
      trial_expires_at_ms: Some(now - 1),
      paid_at_ms: Some(now - 86_400_000),
      paid_until_ms: Some(now + 86_400_000),
      disabled: false,
      exempt: false,
    };
    assert!(active.paid_active());
    assert!(!active.trial_expired());
    assert_eq!(active.status(), "paid");
    assert_eq!(active.effective_plan(), "buyout");

    let expired = Entitlement {
      paid_until_ms: Some(now - 1),
      ..active.clone()
    };
    assert!(expired.service_expired());
    assert!(expired.trial_expired());
    assert_eq!(expired.status(), "service_expired");
    assert_eq!(expired.effective_plan(), "trial");

    let grace = Entitlement {
      trial_expires_at_ms: Some(now + 86_400_000),
      ..expired
    };
    assert!(!grace.trial_expired());
    assert_eq!(grace.status(), "trial");
  }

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
      ("name", "账号与数据管理服务 3 年"),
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

  #[test]
  fn setting_encryption_passthrough_without_key() {
    // No SETTINGS_ENCRYPTION_KEY in test env: plaintext passes through,
    // encrypted-looking values decrypt to empty rather than leaking.
    if std::env::var("SETTINGS_ENCRYPTION_KEY").is_err() {
      assert_eq!(encrypt_setting_value("secret"), "secret");
      assert_eq!(decrypt_setting_value("secret"), "secret");
      assert_eq!(decrypt_setting_value("enc:v1:AAAA"), "");
      assert_eq!(encrypt_setting_value(""), "");
    }
  }
  #[test]
  fn sha1_known_vectors() {
    let hex = |d: [u8; 20]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(sha1_digest(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
      hex(sha1_digest(b"")),
      "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
      hex(sha1_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
      "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
  }

  #[test]
  fn totp_rfc6238_vectors() {
    // RFC 6238 Appendix B, SHA-1, secret ASCII "12345678901234567890".
    let secret = b"12345678901234567890";
    for (secs, expected8) in [
      (59u64, "94287082"),
      (1111111109, "07081804"),
      (1111111111, "14050471"),
      (1234567890, "89005924"),
      (2000000000, "69279037"),
      (20000000000, "65353130"),
    ] {
      assert_eq!(hotp_code(secret, secs / 30, 8), expected8, "t={secs}");
    }
    // 6-digit truncation used by this server.
    assert_eq!(totp_code_at(secret, 59), "287082");
    // Base32 form of the same secret (as in otpauth URLs).
    let b32 = base32_encode(secret);
    assert_eq!(b32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(base32_decode(&b32).unwrap(), secret.to_vec());
    assert_eq!(base32_decode("gezd gnbv-gy3tqojq").unwrap(), b"1234567890".to_vec());
    assert!(base32_decode("not!base32").is_none());
  }

  #[test]
  fn recovery_codes_are_one_time() {
    let codes = generate_recovery_codes();
    assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
    let hashes = parse_recovery_hashes(Some(&recovery_hashes_json(&codes)));
    assert_eq!(hashes.len(), RECOVERY_CODE_COUNT);
    // Stored form never contains the plaintext code.
    assert!(!recovery_hashes_json(&codes).contains(&codes[0]));
    let secret = generate_totp_secret();
    let remaining = match verify_totp_or_recovery(&secret, &hashes, &codes[0].to_lowercase()) {
      Some(Some(r)) => r,
      other => panic!("recovery code should match: {other:?}"),
    };
    assert_eq!(remaining.len(), RECOVERY_CODE_COUNT - 1);
    assert!(verify_totp_or_recovery(&secret, &remaining, &codes[0]).is_none());
    // Live dynamic code verifies (with separators tolerated).
    let live = totp_current_code(&secret).unwrap();
    assert!(verify_totp_code(&secret, &live));
    assert!(verify_totp_code(
      &secret,
      &format!("{} {}", &live[..3], &live[3..])
    ));
    assert!(!verify_totp_code(&secret, "12345"));
    assert!(!verify_totp_code(&secret, "abcdef"));
  }

}
