use diehao_sync_server::{build_router, AppState, RegisterMode, ServerConfig};
use futures_util::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use uuid::Uuid;

fn temp_data_dir(tag: &str) -> PathBuf {
  std::env::temp_dir().join(format!("diehao-sync-test-{tag}-{}", Uuid::new_v4().simple()))
}

async fn spawn_test_server(mode: RegisterMode) -> (String, PathBuf) {
  let dir = temp_data_dir("large");
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: mode,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: None,
    settings_encryption_key: None,
    email_dev_echo_code: false,
    public_base_url: None,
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

fn sha256_hex(data: &[u8]) -> String {
  format!("{:x}", Sha256::digest(data))
}

async fn register(http: &reqwest::Client, base: &str, username: &str) -> String {
  let resp = http
    .post(format!("{base}/v1/auth/register"))
    .json(&json!({ "username": username, "password": "secret123" }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200, "register {username}");
  let body: Value = resp.json().await.unwrap();
  body["accessToken"].as_str().unwrap().to_string()
}

async fn put_blob(
  http: &reqwest::Client,
  base: &str,
  token: &str,
  data: &[u8],
  kind: Option<&str>,
) -> (u16, Value, String) {
  let hash = sha256_hex(data);
  let mut req = http
    .put(format!("{base}/v1/blobs/{hash}"))
    .bearer_auth(token)
    .body(data.to_vec());
  if let Some(kind) = kind {
    req = req.header("X-Blob-Kind", kind);
  }
  let resp = req.send().await.unwrap();
  let status = resp.status().as_u16();
  let body: Value = resp.json().await.unwrap_or(Value::Null);
  (status, body, hash)
}

fn backdate_blob(dir: &PathBuf, hash: &str, age_ms: i64) {
  let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
  conn
    .execute(
      "UPDATE blobs SET created_at_ms = created_at_ms - ?1 WHERE sha256 = ?2",
      rusqlite::params![age_ms, hash],
    )
    .unwrap();
}

#[tokio::test]
async fn large_snapshot_manifest_lifecycle_and_gc() {
  let (base, dir) = spawn_test_server(RegisterMode::FirstOnly).await;
  let http = reqwest::Client::new();

  // Health advertises the feature and its limits.
  let health: Value = http
    .get(format!("{base}/health"))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(health["features"]["snapshotLargeV1"], json!(true));
  assert_eq!(health["snapshotLarge"]["maxChunks"], json!(256));
  assert_eq!(
    health["snapshotLarge"]["maxTotalBytes"],
    json!(1024 * 1024 * 1024)
  );

  let tok1 = register(&http, &base, "alice").await;
  let login: Value = http
    .post(format!("{base}/v1/auth/login"))
    .json(&json!({ "username": "alice", "password": "secret123", "deviceName": "Phone", "platform": "android" }))
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  let tok2 = login["accessToken"].as_str().unwrap().to_string();

  // Empty manifest reads as exists=false revision=0.
  let empty: Value = http
    .get(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(empty["exists"], json!(false));
  assert_eq!(empty["revision"], json!(0));
  assert_eq!(empty["chunkSha256s"], json!([]));

  // WS on device 2 observes kind=large / kind=core notifications.
  let ws_url = format!("{}/v1/ws", base.replacen("http://", "ws://", 1));
  let mut req = ws_url.into_client_request().unwrap();
  req.headers_mut().insert(
    "Authorization",
    HeaderValue::from_str(&format!("Bearer {tok2}")).unwrap(),
  );
  let (mut ws2, _) = tokio_tungstenite::connect_async(req).await.unwrap();
  let welcome: Value =
    serde_json::from_str(&ws2.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
  assert_eq!(welcome["snapshotLargeRevision"], json!(0));

  // Upload two chunks + one legacy media blob (no header).
  let chunk_a = b"large-chunk-a".to_vec();
  let chunk_b = b"large-chunk-b-longer".to_vec();
  let media = b"legacy-media-bytes".to_vec();
  let (st, body, hash_a) = put_blob(&http, &base, &tok1, &chunk_a, Some("snapshot-chunk")).await;
  assert_eq!(st, 200);
  assert_eq!(body["kind"], json!("snapshot-chunk"));
  let (st, _, hash_b) = put_blob(&http, &base, &tok1, &chunk_b, Some("snapshot-chunk")).await;
  assert_eq!(st, 200);
  let (st, body, hash_media) = put_blob(&http, &base, &tok1, &media, None).await;
  assert_eq!(st, 200);
  assert_eq!(body["kind"], json!("media"));

  // Invalid kind is rejected; HEAD reports the stored kind.
  let (st, body, _) = put_blob(&http, &base, &tok1, b"whatever", Some("bogus")).await;
  assert_eq!(st, 400);
  assert_eq!(body["error"], json!("invalid_blob_kind"));
  let head = http
    .head(format!("{base}/v1/blobs/{hash_a}"))
    .bearer_auth(&tok1)
    .send()
    .await
    .unwrap();
  assert_eq!(head.status().as_u16(), 200);
  assert_eq!(head.headers()["x-blob-kind"], "snapshot-chunk");

  // Commit rev1 (nested shape).
  let total1 = (chunk_a.len() + chunk_b.len()) as i64;
  let whole1 = sha256_hex(b"whole-snapshot-v1");
  let commit = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "manifest": {
        "chunkSha256s": [hash_a, hash_b],
        "totalBytes": total1,
        "sha256": whole1,
        "exportedAtMs": 1700000000000i64
      },
      "expectedRevision": 0
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(commit.status().as_u16(), 200);
  let commit_body: Value = commit.json().await.unwrap();
  assert_eq!(commit_body["revision"], json!(1));
  assert_eq!(commit_body["manifest"]["totalBytes"], json!(total1));

  let notify: Value =
    serde_json::from_str(&ws2.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
  assert_eq!(notify["type"], json!("snapshot_updated"));
  assert_eq!(notify["kind"], json!("large"));
  assert_eq!(notify["revision"], json!(1));

  // GET round-trips both flat and nested fields.
  let got: Value = http
    .get(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok2)
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
  assert_eq!(got["exists"], json!(true));
  assert_eq!(got["revision"], json!(1));
  assert_eq!(got["chunkSha256s"], json!([hash_a, hash_b]));
  assert_eq!(got["manifest"]["sha256"], json!(whole1));
  assert_eq!(got["exportedAtMs"], json!(1700000000000i64));

  // Core snapshot path unchanged, and its notify carries kind=core.
  let core = http
    .put(format!("{base}/v1/snapshot"))
    .bearer_auth(&tok1)
    .json(&json!({ "payload": "enc-core", "expectedRevision": 0 }))
    .send()
    .await
    .unwrap();
  assert_eq!(core.status().as_u16(), 200);
  let notify: Value =
    serde_json::from_str(&ws2.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
  assert_eq!(notify["kind"], json!("core"));
  assert_eq!(notify["revision"], json!(1));

  // Stale expectedRevision -> 409 with currentRevision.
  let stale = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok2)
    .json(&json!({
      "chunkSha256s": [hash_a],
      "totalBytes": chunk_a.len(),
      "sha256": whole1,
      "exportedAtMs": 1700000001000i64,
      "expectedRevision": 0
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(stale.status().as_u16(), 409);
  let stale_body: Value = stale.json().await.unwrap();
  assert_eq!(stale_body["error"], json!("revision_conflict"));
  assert_eq!(stale_body["currentRevision"], json!(1));

  // Missing chunk, total mismatch, chunk-count and total-size caps.
  let ghost = sha256_hex(b"never-uploaded");
  let missing = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": [ghost],
      "totalBytes": 14,
      "sha256": whole1,
      "exportedAtMs": 1,
      "expectedRevision": 1
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(missing.status().as_u16(), 400);
  let missing_body: Value = missing.json().await.unwrap();
  assert_eq!(missing_body["error"], json!("chunk_missing"));
  assert_eq!(missing_body["missingChunkSha256s"], json!([ghost]));

  let mismatch = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": [hash_a],
      "totalBytes": 999,
      "sha256": whole1,
      "exportedAtMs": 1,
      "expectedRevision": 1
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(mismatch.status().as_u16(), 400);
  assert_eq!(
    mismatch.json::<Value>().await.unwrap()["error"],
    json!("total_bytes_mismatch")
  );

  let too_many: Vec<String> = (0..257).map(|i| sha256_hex(format!("c{i}").as_bytes())).collect();
  let too_many_resp = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": too_many,
      "totalBytes": 257,
      "sha256": whole1,
      "exportedAtMs": 1,
      "expectedRevision": 1
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(too_many_resp.status().as_u16(), 400);
  assert_eq!(
    too_many_resp.json::<Value>().await.unwrap()["error"],
    json!("too_many_chunks")
  );

  let too_big = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": [hash_a],
      "totalBytes": 1024i64 * 1024 * 1024 + 1,
      "sha256": whole1,
      "exportedAtMs": 1,
      "expectedRevision": 1
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(too_big.status().as_u16(), 413);

  // Rev2 (flat shape, duplicated chunk counts twice) supersedes chunk A.
  let commit2 = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": [hash_b, hash_b],
      "totalBytes": (chunk_b.len() * 2) as i64,
      "sha256": sha256_hex(b"whole-snapshot-v2"),
      "exportedAtMs": 1700000002000i64,
      "expectedRevision": 1
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(commit2.status().as_u16(), 200);
  assert_eq!(commit2.json::<Value>().await.unwrap()["revision"], json!(2));
  let _ = ws2.next().await; // drain kind=large rev2 notify

  // Chunk A was superseded at rev2, which restarted its grace clock,
  // so it must survive rev3. An orphan chunk (in neither manifest)
  // backdated past the grace window must be GC'd at rev3, and a
  // backdated media blob must never be.
  let orphan = b"orphan-chunk".to_vec();
  let (st, _, hash_orphan) = put_blob(&http, &base, &tok1, &orphan, Some("snapshot-chunk")).await;
  assert_eq!(st, 200);
  backdate_blob(&dir, &hash_orphan, 2 * 3600 * 1000);
  backdate_blob(&dir, &hash_media, 2 * 3600 * 1000);

  let commit3 = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": [hash_b],
      "totalBytes": chunk_b.len(),
      "sha256": sha256_hex(b"whole-snapshot-v3"),
      "exportedAtMs": 1700000003000i64,
      "expectedRevision": 2
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(commit3.status().as_u16(), 200);
  let commit3_body: Value = commit3.json().await.unwrap();
  assert_eq!(commit3_body["gcDeletedChunks"], json!(1));
  let _ = ws2.next().await;

  // Orphan chunk gone, media and superseded-but-in-grace chunk A remain.
  for (hash, want) in [(&hash_orphan, 404), (&hash_media, 200), (&hash_a, 200)] {
    let resp = http
      .get(format!("{base}/v1/blobs/{hash}"))
      .bearer_auth(&tok1)
      .send()
      .await
      .unwrap();
    assert_eq!(resp.status().as_u16(), want, "blob {hash}");
  }

  // Once chunk A's grace has also run (>1h since supersede), the next
  // commit collects it; media still survives.
  backdate_blob(&dir, &hash_a, 2 * 3600 * 1000);
  let commit4 = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok1)
    .json(&json!({
      "chunkSha256s": [hash_b],
      "totalBytes": chunk_b.len(),
      "sha256": sha256_hex(b"whole-snapshot-v4"),
      "exportedAtMs": 1700000004000i64,
      "expectedRevision": 3
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(commit4.status().as_u16(), 200);
  assert_eq!(
    commit4.json::<Value>().await.unwrap()["gcDeletedChunks"],
    json!(1)
  );
  let resp = http
    .get(format!("{base}/v1/blobs/{hash_a}"))
    .bearer_auth(&tok1)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 404);
  let resp = http
    .get(format!("{base}/v1/blobs/{hash_media}"))
    .bearer_auth(&tok1)
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);

  // Media stickiness: re-uploading media content as a chunk keeps it
  // media, and a manifest may reference it without GC risk.
  let (st, body, _) = put_blob(&http, &base, &tok1, &media, Some("snapshot-chunk")).await;
  assert_eq!(st, 200);
  assert_eq!(body["kind"], json!("media"));

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn large_manifest_rejects_other_users_chunks() {
  let (base, dir) = spawn_test_server(RegisterMode::True).await;
  let http = reqwest::Client::new();
  let tok_a = register(&http, &base, "alice").await;
  let tok_b = register(&http, &base, "bob").await;

  let chunk = b"bob-chunk".to_vec();
  let (st, _, hash) = put_blob(&http, &base, &tok_b, &chunk, Some("snapshot-chunk")).await;
  assert_eq!(st, 200);

  let resp = http
    .put(format!("{base}/v1/snapshot/large"))
    .bearer_auth(&tok_a)
    .json(&json!({
      "chunkSha256s": [hash],
      "totalBytes": chunk.len(),
      "sha256": sha256_hex(b"alice-whole"),
      "exportedAtMs": 1,
      "expectedRevision": 0
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status().as_u16(), 400);
  assert_eq!(resp.json::<Value>().await.unwrap()["error"], json!("chunk_missing"));

  // Unauthenticated access is rejected on both verbs.
  for resp in [
    http.get(format!("{base}/v1/snapshot/large")).send().await.unwrap(),
    http
      .put(format!("{base}/v1/snapshot/large"))
      .json(&json!({ "chunkSha256s": [], "totalBytes": 0, "sha256": sha256_hex(b""), "exportedAtMs": 0, "expectedRevision": 0 }))
      .send()
      .await
      .unwrap(),
  ] {
    assert_eq!(resp.status().as_u16(), 401);
  }

  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn legacy_blobs_table_migrates_kind_default_media() {
  // Pre-feature database: blobs without kind, one legacy row.
  let dir = temp_data_dir("legacy");
  std::fs::create_dir_all(&dir).unwrap();
  {
    let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
    conn
      .execute_batch(
        "CREATE TABLE blobs (
           user_id TEXT NOT NULL,
           sha256 TEXT NOT NULL,
           size_bytes INTEGER NOT NULL,
           created_at_ms INTEGER NOT NULL,
           PRIMARY KEY(user_id, sha256)
         );
         INSERT INTO blobs VALUES ('legacy-user', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 3, 1000);",
      )
      .unwrap();
  }
  let cfg = ServerConfig {
    data_dir: dir.clone(),
    allow_register: RegisterMode::FirstOnly,
    invite_code: None,
    max_snapshot_bytes: 2 * 1024 * 1024,
    max_blob_bytes: 2 * 1024 * 1024,
    admin_token: None,
    settings_encryption_key: None,
    email_dev_echo_code: false,
    public_base_url: None,
  };
  let _state = AppState::new(cfg).expect("init state on legacy db");
  let conn = rusqlite::Connection::open(dir.join("sync.db")).unwrap();
  let kind: String = conn
    .query_row("SELECT kind FROM blobs WHERE user_id = 'legacy-user'", [], |r| {
      r.get(0)
    })
    .unwrap();
  assert_eq!(kind, "media");
  let manifest_table: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_manifests'",
      [],
      |r| r.get(0),
    )
    .unwrap();
  assert_eq!(manifest_table, 1);
  let _ = std::fs::remove_dir_all(&dir);
}
