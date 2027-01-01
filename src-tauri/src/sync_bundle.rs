use crate::platform::ImportedCookieSpec;
use crate::storage::{
  now_ms, AccountKey, AccountRecord, BrowserBridgeConfig, CloudSyncProvider, ComputerUseSettings,
  CueDirectChatRecord, CustomProviderRecord, ExternalAgentRecord, GroupChatMessage,
  GroupChatRecord, GroupMediaAttachment,
  ImChannelConfig, LocalGatewayConfig, LocalMcpServerConfig, McpServerConfig, NoteRecord,
  PromptTemplate, ProxyPool, RelayProxyConfig, WebDavConfig,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use qrcode::render::svg as qr_svg;
use qrcode::QrCode;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

pub const SYNC_BUNDLE_MAGIC: &str = "MAAM_SYNC";
pub const SYNC_BUNDLE_VERSION: u32 = 1;
pub const PBKDF2_ITERATIONS: u32 = 120_000;
/// Hard cap for an encrypted sync envelope on the wire / on disk.
/// Raised 16 -> 32 MiB: snapshots outgrew 16 MiB (message window +
/// inline media), and v2 gzip envelopes (below) keep typical
/// payloads far under this. Servers must allow it too
/// (MAX_SNAPSHOT_BYTES=33554432, nginx client_max_body_size 40m).
pub const MAX_SYNC_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Envelope size old (pre-v2) clients can still read. Writers keep
/// emitting v1 while the envelope fits here, so mixed-version
/// devices keep syncing; only oversize payloads switch to v2,
/// which old devices could not have pulled anyway (>16 MiB cap).
pub const LEGACY_SYNC_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Zip-bomb guard for gzip-decompressed plaintext.
pub const MAX_SYNC_PLAINTEXT_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_RELAY_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Dual-bundle split (self-hosted servers advertising the
/// feature): the account/login-state "core" bundle travels the
/// snapshot channel and must land first; the message-history
/// "large" bundle travels as encrypted 4 MiB chunks over the
/// blob channel plus a manifest commit. `None` bundleKind is
/// the legacy single full bundle (old snapshots, export files,
/// LAN/relay, non-self-hosted transports that still fit).
pub const BUNDLE_KIND_CORE: &str = "core";
pub const BUNDLE_KIND_LARGE: &str = "large";
/// Plaintext (gzipped) bytes per large-bundle chunk before the
/// per-chunk encrypted blob envelope wraps it.
pub const LARGE_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Hard cap for the whole large bundle, gzipped and plaintext.
pub const MAX_LARGE_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const OFFICIAL_RELAY_URL: &str = match option_env!("MAAM_RELAY_URL") {
  Some(v) => v,
  None => "",
};
type _HmacCheck = Hmac<Sha256>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncAppPreferences {
  #[serde(default)]
  pub minimize_to_tray: Option<bool>,
  #[serde(default)]
  pub prevent_sleep: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub global_shortcut: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ui_zoom_percent: Option<u16>,
  #[serde(default)]
  pub auto_approve: Option<bool>,
  #[serde(default)]
  pub isolate_same_proxy_keep_alive: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_warm_desktop_views: Option<u8>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub idle_reclaim_mins: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub silent_sync_interval_mins: Option<u16>,
  #[serde(default)]
  pub enable_protocol_transport: Option<bool>,
  #[serde(default)]
  pub reply_notification_enabled: Option<bool>,
  #[serde(default)]
  pub reply_sound_enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reply_sound_preset: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reply_sound_volume: Option<u8>,
  #[serde(default)]
  pub notify_only_when_background: Option<bool>,
  #[serde(default)]
  pub ai_note_access_enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub translation_engine: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub translation_target_lang: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub translation_secondary_lang: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub translation_muse_uuids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncAppConfigBundle {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub computer_use: Option<ComputerUseSettings>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub mcp_servers: Vec<McpServerConfig>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub local_mcp: Option<LocalMcpServerConfig>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub local_gateway: Option<LocalGatewayConfig>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub im_channels: Vec<ImChannelConfig>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub browser_bridge: Option<BrowserBridgeConfig>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub relay_proxy: Option<RelayProxyConfig>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub preferences: Option<SyncAppPreferences>,
}

/// A group member omitted from a subset export only because its
/// account was not selected — NOT because the sender deleted it.
/// Receivers refill these from their existing group instead of
/// letting whole-metadata LWW delete them (and the commander).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilteredGroupMember {
  pub group_id: String,
  pub member: AccountKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncBundlePayload {
  pub schema_version: u32,
  pub exported_at_ms: u64,
  pub source_platform: String,
  pub accounts: Vec<AccountRecord>,
  #[serde(default)]
  pub account_cookies: BTreeMap<String, Vec<ImportedCookieSpec>>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub dot_oauth_credentials: BTreeMap<String, crate::protocol_dot::DotOAuthCredentials>,
  #[serde(default)]
  pub group_chats: Vec<GroupChatRecord>,
  /// Group-chat deletion tombstones. `serde(default)` keeps old bundles
  /// (written before tombstones existed) importable.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deleted_group_chats: Vec<crate::storage::GroupChatTombstone>,
  /// Account deletion tombstones. `serde(default)` keeps old bundles
  /// importable; old clients ignore the unknown field (no
  /// `deny_unknown_fields` on this struct).
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deleted_accounts: Vec<crate::storage::DeletedAccountTombstone>,
  #[serde(default)]
  pub external_agents: Vec<ExternalAgentRecord>,
  #[serde(default)]
  pub cue_direct_chats: Vec<CueDirectChatRecord>,
  #[serde(default)]
  pub custom_providers: Vec<CustomProviderRecord>,
  #[serde(default)]
  pub prompt_templates: Vec<PromptTemplate>,
  /// Whole-list LWW clock for `prompt_templates` (deletions).
  /// Old bundles default to 0 = legacy union merge.
  #[serde(default, skip_serializing_if = "crate::storage::is_zero_u64")]
  pub prompt_templates_updated_at_ms: u64,
  /// Members filtered out of `group_chats` by a subset export.
  /// Absent in old bundles (legacy: absent = sender-deleted).
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub filtered_group_members: Vec<FilteredGroupMember>,
  #[serde(default)]
  pub notes: Vec<NoteRecord>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub proxy_pools: Vec<ProxyPool>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub provider_order: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub app_config: Option<SyncAppConfigBundle>,
  /// "core" | "large" for the dual-bundle split; absent in
  /// legacy full bundles. Apply enforces the split: a large
  /// bundle never carries accounts/cookies, a core bundle
  /// never carries messages, whatever a sender put in it.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bundle_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedSyncEnvelope {
  pub magic: String,
  pub version: u32,
  pub kdf: String,
  pub iterations: u32,
  pub cipher: String,
  pub salt_b64: String,
  pub nonce_b64: String,
  pub ciphertext_b64: String,
  /// v2 only: "gzip" when the plaintext was gzipped before
  /// encryption. Absent in v1 (and in v2 raw fallback), so old
  /// envelopes parse unchanged.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub compression: Option<String>,
  pub created_at_ms: u64,
  pub source_platform: String,
  pub account_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSyncBundleResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub download_id: Option<u64>,
  pub bundle_json: String,
  pub account_count: usize,
  pub cookie_account_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncImportSummary {
  pub added_accounts: usize,
  pub updated_accounts: usize,
  pub imported_cookie_accounts: usize,
  pub skipped_cookie_accounts: usize,
  pub merged_groups: usize,
  pub merged_external_agents: usize,
  #[serde(default)]
  pub merged_proxy_pools: usize,
  #[serde(default)]
  pub merged_mcp_servers: usize,
  #[serde(default)]
  pub restored_app_config: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LanSyncShareInfo {
  pub mode: String,
  pub relay_url: Option<String>,
  pub address: String,
  pub passphrase: String,
  pub sync_uri: String,
  pub qr_svg: String,
  pub expires_at_ms: u64,
  pub max_downloads: usize,
  pub account_count: usize,
  pub cookie_account_count: usize,
}

#[derive(Debug, Clone)]
pub struct ActiveRelayDrop {
  pub relay_url: String,
  pub channel_id: String,
  pub delete_token: String,
}

pub struct PreparedRelayDrop {
  pub channel_id: String,
  pub delete_token: String,
  pub upload_json: String,
  pub sync_uri: String,
  pub qr_svg: String,
  pub expires_at_ms: u64,
  pub max_downloads: usize,
}

#[derive(Debug)]
pub struct ParsedRelayTarget {
  pub relay_base_url: String,
  pub channel_id: String,
  pub key: [u8; 32],
  pub claim_token: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RelayDropUploadBody {
  id: String,
  nonce: String,
  ciphertext: String,
  token_hash: String,
  delete_token_hash: String,
  ttl_secs: u64,
  max_downloads: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayDropDownloadBody {
  nonce: String,
  ciphertext: String,
}

pub struct LanServerStarted {
  pub address: String,
  pub sync_uri: String,
  pub qr_svg: String,
  pub expires_at_ms: u64,
  pub max_downloads: usize,
  pub cancel_tx: oneshot::Sender<()>,
}

pub fn validate_sync_passphrase(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.chars().count() < 4 {
    return Err("同步口令至少需要 4 个字符".to_string());
  }
  if trimmed.len() > 256 {
    return Err("同步口令长度不能超过 256 字节".to_string());
  }
  Ok(trimmed.to_string())
}


fn gzip_compress(data: &[u8]) -> Result<Vec<u8>, String> {
  use std::io::Write;
  let mut enc =
    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
  enc
    .write_all(data)
    .map_err(|_| "压缩同步数据失败".to_string())?;
  enc.finish().map_err(|_| "压缩同步数据失败".to_string())
}

fn gzip_decompress_limited(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
  use std::io::Read;
  let mut dec = flate2::read::GzDecoder::new(data);
  let mut out = Vec::new();
  let mut buf = [0u8; 64 * 1024];
  loop {
    let n = dec
      .read(&mut buf)
      .map_err(|_| "同步数据解压失败，备份可能已损坏".to_string())?;
    if n == 0 {
      break;
    }
    if out.len() + n > max_out {
      return Err("同步数据解压后体积超出限制".to_string());
    }
    out.extend_from_slice(&buf[..n]);
  }
  Ok(out)
}

/// Upper-bound estimate of the v1 envelope JSON length for a
/// plaintext of `plaintext_len` bytes (base64 ciphertext + fields).
fn estimated_v1_envelope_len(plaintext_len: usize) -> usize {
  let cipher_len = plaintext_len + 16; // AES-GCM tag
  let b64_len = cipher_len.div_ceil(3) * 4;
  b64_len + 1024
}

/// Human warning when a snapshot envelope exceeds what old-version
/// devices can pull; None when it fits the legacy cap.
pub fn sync_snapshot_size_warning(envelope_len: usize) -> Option<String> {
  if envelope_len > LEGACY_SYNC_BODY_BYTES {
    Some(format!(
      "同步快照约 {:.1} MB，已超过旧版设备的 16 MB 上限：旧版设备将无法拉取，请先把所有设备升级到最新版",
      envelope_len as f64 / (1024.0 * 1024.0)
    ))
  } else {
    None
  }
}

/// Pre-push size gate shared by every snapshot transport.
pub fn validate_sync_snapshot_size(envelope_len: usize) -> Result<(), String> {
  if envelope_len > MAX_SYNC_BODY_BYTES {
    return Err(format!(
      "同步快照约 {:.1} MB，超过 32 MB 上限，已停止上传以免覆盖云端快照。请清理群聊历史消息或大附件后重试，或分批选择账号同步",
      envelope_len as f64 / (1024.0 * 1024.0)
    ));
  }
  Ok(())
}

pub fn encrypt_sync_bundle(payload: &SyncBundlePayload, passphrase: &str) -> Result<String, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let plaintext = serde_json::to_vec(payload).map_err(|e| format!("序列化同步数据失败: {e}"))?;

  let mut salt = [0u8; 16];
  let mut nonce_bytes = [0u8; 12];
  OsRng.fill_bytes(&mut salt);
  OsRng.fill_bytes(&mut nonce_bytes);

  let mut key = [0u8; 32];
  pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);

  // Write policy: v1 while the envelope fits the legacy 16 MiB
  // cap (old devices keep reading); only oversize payloads become
  // v2 with gzip-before-encrypt. JSON snapshots compress well
  // (repeated task prompts / message text), so a >20 MB plaintext
  // typically lands far under the cap. Incompressible payloads
  // fall back to v2 raw rather than growing through gzip.
  let (version, compression, to_encrypt): (u32, Option<String>, Vec<u8>) =
    if estimated_v1_envelope_len(plaintext.len()) <= LEGACY_SYNC_BODY_BYTES {
      (SYNC_BUNDLE_VERSION, None, plaintext)
    } else {
      match gzip_compress(&plaintext) {
        Ok(gz) if gz.len() < plaintext.len() => {
          drop(plaintext);
          (2, Some("gzip".to_string()), gz)
        }
        _ => (2, None, plaintext),
      }
    };
  let plaintext_len = to_encrypt.len();

  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化加密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(nonce, to_encrypt.as_ref())
    .map_err(|_| "加密同步数据失败".to_string())?;

  let env = EncryptedSyncEnvelope {
    magic: SYNC_BUNDLE_MAGIC.to_string(),
    version,
    kdf: "pbkdf2-sha256".to_string(),
    iterations: PBKDF2_ITERATIONS,
    cipher: "aes-256-gcm".to_string(),
    salt_b64: B64.encode(salt),
    nonce_b64: B64.encode(nonce_bytes),
    ciphertext_b64: B64.encode(ciphertext),
    compression,
    created_at_ms: payload.exported_at_ms,
    source_platform: payload.source_platform.clone(),
    account_count: payload.accounts.len(),
  };

  let out = serde_json::to_string(&env).map_err(|e| format!("生成加密包失败: {e}"))?;
  // Lengths only, never content or credentials.
  eprintln!(
    "[sync-size] snapshot envelope v{} compression={} encrypted_plain_len={} envelope_len={}",
    env.version,
    env.compression.as_deref().unwrap_or("none"),
    plaintext_len,
    out.len()
  );
  Ok(out)
}

pub fn decrypt_sync_bundle(bundle_json: &str, passphrase: &str) -> Result<SyncBundlePayload, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let trimmed = bundle_json.trim();
  if trimmed.is_empty() {
    return Err("同步备份内容不能为空".to_string());
  }
  if trimmed.len() > MAX_SYNC_BODY_BYTES {
    return Err("同步备份文件过大".to_string());
  }
  let env: EncryptedSyncEnvelope =
    serde_json::from_str(trimmed).map_err(|_| "同步备份格式无效，请确认使用 .maam 加密文件".to_string())?;
  if env.magic != SYNC_BUNDLE_MAGIC || !matches!(env.version, 1 | 2) {
    return Err("不支持的同步备份版本".to_string());
  }
  if env.version == 1 && env.compression.is_some() {
    return Err("不支持的同步备份版本".to_string());
  }
  if env.cipher != "aes-256-gcm" || env.kdf != "pbkdf2-sha256" {
    return Err("不支持的加密算法".to_string());
  }
  if !(10_000..=1_000_000).contains(&env.iterations) {
    return Err("同步备份加密参数无效".to_string());
  }

  let salt = B64
    .decode(env.salt_b64.trim())
    .map_err(|_| "同步备份数据损坏（salt）".to_string())?;
  let nonce_bytes = B64
    .decode(env.nonce_b64.trim())
    .map_err(|_| "同步备份数据损坏（nonce）".to_string())?;
  let ciphertext = B64
    .decode(env.ciphertext_b64.trim())
    .map_err(|_| "同步备份数据损坏（ciphertext）".to_string())?;
  if nonce_bytes.len() != 12 {
    return Err("同步备份 nonce 长度无效".to_string());
  }

  let mut key = [0u8; 32];
  pbkdf2_hmac::<Sha256>(pass.as_bytes(), &salt, env.iterations, &mut key);
  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化解密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let decrypted = cipher
    .decrypt(nonce, ciphertext.as_ref())
    .map_err(|_| "同步口令错误或备份文件已损坏".to_string())?;
  let plaintext = match env.compression.as_deref() {
    None => {
      if decrypted.len() > MAX_SYNC_PLAINTEXT_BYTES {
        return Err("同步备份内容体积超出限制".to_string());
      }
      decrypted
    }
    Some("gzip") => gzip_decompress_limited(&decrypted, MAX_SYNC_PLAINTEXT_BYTES)?,
    Some(_) => return Err("不支持的同步备份压缩方式".to_string()),
  };

  serde_json::from_slice::<SyncBundlePayload>(&plaintext)
    .map_err(|_| "同步备份内容解析失败".to_string())
}

// ---------------------------------------------------------------------------
// Dual-bundle split + text-only media stripping + large chunk files
// ---------------------------------------------------------------------------

/// Strip one media attachment's embedded bytes for sync: the
/// `data:` URL goes, placeholder metadata (name / mime / size /
/// content sha, plus any pre-existing sync-blob sha and local
/// path) stays so receivers render a placeholder card instead
/// of a broken image. Remote http(s) URLs are text and stay.
/// Returns stripped byte count (0 = untouched).
pub fn strip_media_attachment_for_sync(m: &mut GroupMediaAttachment) -> usize {
  if !m.url.starts_with("data:") {
    return 0;
  }
  let stripped = m.url.len();
  if let Some(rest) = m.url.strip_prefix("data:") {
    if let Some((meta, b64)) = rest.split_once(',') {
      let mime = meta.split(';').next().unwrap_or("").trim();
      if m.mime_type.as_deref().is_none_or(|v| v.trim().is_empty())
        && !mime.is_empty()
      {
        m.mime_type = Some(mime.to_string());
      }
      if meta.to_ascii_lowercase().contains(";base64") {
        if let Ok(bytes) = B64.decode(b64.trim()) {
          if m.size_bytes.is_none() {
            m.size_bytes = Some(bytes.len() as u64);
          }
          if m.content_sha256.is_none() {
            m.content_sha256 = Some(sha256_hex_bytes(&bytes));
          }
        } else if m.size_bytes.is_none() {
          // Undecodable payload: estimate from the b64 length.
          m.size_bytes = Some((b64.trim().len() as u64 * 3) / 4);
        }
      } else if m.size_bytes.is_none() {
        m.size_bytes = Some(b64.len() as u64);
      }
    }
  }
  if m.name.as_deref().is_none_or(|v| v.trim().is_empty()) {
    let ext = m
      .mime_type
      .as_deref()
      .and_then(|mime| mime.rsplit('/').next())
      .map(|sub| {
        sub.split('+')
          .next()
          .unwrap_or(sub)
          .chars()
          .filter(|c| c.is_ascii_alphanumeric())
          .collect::<String>()
      })
      .filter(|e| !e.is_empty() && e.len() <= 8);
    m.name = Some(match ext {
      Some(ext) => format!("attachment.{ext}"),
      None => "attachment".to_string(),
    });
  }
  m.url.clear();
  stripped
}

/// Replace embedded base64 `data:` URLs inside a text field
/// with a placeholder note. Only the sync copy is rewritten;
/// the local original is untouched. Returns (count, bytes).
pub fn strip_data_urls_in_text(text: &mut String) -> (usize, usize) {
  if !text.contains("data:") {
    return (0, 0);
  }
  let mut out = String::with_capacity(text.len());
  let mut rest = text.as_str();
  let (mut count, mut bytes) = (0usize, 0usize);
  while let Some(idx) = rest.find("data:") {
    let tail = &rest[idx..];
    // A data URL runs until whitespace or a markup delimiter.
    let end = tail
      .find(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | '<' | '>' | '`')
      })
      .unwrap_or(tail.len());
    let candidate = &tail[..end];
    let is_embedded = candidate
      .split_once(',')
      .is_some_and(|(meta, _)| meta.to_ascii_lowercase().contains(";base64"));
    if is_embedded {
      out.push_str(&rest[..idx]);
      out.push_str("[附件保存在原设备，未同步]");
      count += 1;
      bytes += candidate.len();
      rest = &tail[end..];
    } else {
      out.push_str(&rest[..idx + 5]);
      rest = &rest[idx + 5..];
    }
  }
  if count == 0 {
    return (0, 0);
  }
  out.push_str(rest);
  *text = out;
  (count, bytes)
}

fn strip_data_urls_in_value(value: &mut serde_json::Value) -> (usize, usize) {
  match value {
    serde_json::Value::String(s) => strip_data_urls_in_text(s),
    serde_json::Value::Array(items) => items
      .iter_mut()
      .map(strip_data_urls_in_value)
      .fold((0, 0), |(c, b), (ic, ib)| (c + ic, b + ib)),
    serde_json::Value::Object(map) => map
      .values_mut()
      .map(strip_data_urls_in_value)
      .fold((0, 0), |(c, b), (ic, ib)| (c + ic, b + ib)),
    _ => (0, 0),
  }
}

pub fn strip_message_media_for_sync(msg: &mut GroupChatMessage) -> (usize, usize) {
  let (mut count, mut bytes) = (0usize, 0usize);
  for m in &mut msg.media {
    let n = strip_media_attachment_for_sync(m);
    if n > 0 {
      count += 1;
      bytes += n;
    }
  }
  let (c, b) = strip_data_urls_in_text(&mut msg.content);
  count += c;
  bytes += b;
  if let Some(task) = msg.task.as_mut() {
    let (c, b) = strip_data_urls_in_text(&mut task.prompt);
    count += c;
    bytes += b;
    // Attachment binary (base64 content of a non-text file)
    // stays local; filename/mime placeholder metadata syncs.
    if let Some(att) = task.attachment.as_mut() {
      let mime = att.mime_type.to_ascii_lowercase();
      let is_text = mime.starts_with("text/")
        || mime.contains("json")
        || mime.contains("markdown")
        || mime.contains("csv")
        || mime.contains("xml");
      if !is_text && !att.content.is_empty() {
        count += 1;
        bytes += att.content.len();
        att.content.clear();
      }
    }
  }
  for value in msg.extra.values_mut() {
    let (c, b) = strip_data_urls_in_value(value);
    count += c;
    bytes += b;
  }
  (count, bytes)
}

/// Text-only sync (Lb, 2027-01-01): strip every embedded media
/// data URL and attachment binary from a payload about to be
/// uploaded, in BOTH the core and large halves. Message text,
/// account records and login-state cookies sync; images/files
/// stay on the originating device as placeholder metadata.
/// Returns (stripped count, stripped bytes) for logging.
pub fn strip_sync_media(payload: &mut SyncBundlePayload) -> (usize, usize) {
  let (mut count, mut bytes) = (0usize, 0usize);
  for acc in &mut payload.accounts {
    for slot in [&mut acc.custom_avatar_url, &mut acc.avatar_url] {
      if let Some(url) = slot.as_ref() {
        if url.starts_with("data:") {
          count += 1;
          bytes += url.len();
          *slot = None;
        }
      }
    }
  }
  for grp in &mut payload.group_chats {
    let (c, b) = strip_data_urls_in_text(&mut grp.shared_context);
    count += c;
    bytes += b;
    for msg in &mut grp.messages {
      let (c, b) = strip_message_media_for_sync(msg);
      count += c;
      bytes += b;
    }
  }
  for dc in &mut payload.cue_direct_chats {
    for msg in &mut dc.messages {
      let (c, b) = strip_message_media_for_sync(msg);
      count += c;
      bytes += b;
    }
    for topic in &mut dc.archived_topics {
      for msg in &mut topic.messages {
        let (c, b) = strip_message_media_for_sync(msg);
        count += c;
        bytes += b;
      }
    }
  }
  for note in &mut payload.notes {
    let (c, b) = strip_data_urls_in_text(&mut note.content);
    count += c;
    bytes += b;
  }
  for tpl in &mut payload.prompt_templates {
    let (c, b) = strip_data_urls_in_text(&mut tpl.content);
    count += c;
    bytes += b;
  }
  (count, bytes)
}

/// Split a full payload into the account-first core bundle and
/// the message-history large bundle. Media is stripped from
/// both halves first. Small shared fields the large half needs
/// to merge standalone (group tombstones, filtered members)
/// are copied into it; core-owned small fields are NOT copied
/// into large, so a stale large can never regress a newer core.
pub fn split_sync_bundle_payload(
  mut payload: SyncBundlePayload,
) -> (SyncBundlePayload, SyncBundlePayload) {
  strip_sync_media(&mut payload);
  let large = SyncBundlePayload {
    schema_version: payload.schema_version,
    exported_at_ms: payload.exported_at_ms,
    source_platform: payload.source_platform.clone(),
    accounts: Vec::new(),
    account_cookies: BTreeMap::new(),
    dot_oauth_credentials: BTreeMap::new(),
    group_chats: std::mem::take(&mut payload.group_chats),
    deleted_group_chats: payload.deleted_group_chats.clone(),
    deleted_accounts: Vec::new(),
    external_agents: Vec::new(),
    cue_direct_chats: std::mem::take(&mut payload.cue_direct_chats),
    custom_providers: Vec::new(),
    prompt_templates: std::mem::take(&mut payload.prompt_templates),
    prompt_templates_updated_at_ms: payload.prompt_templates_updated_at_ms,
    filtered_group_members: std::mem::take(&mut payload.filtered_group_members),
    notes: std::mem::take(&mut payload.notes),
    proxy_pools: Vec::new(),
    provider_order: Vec::new(),
    app_config: payload.app_config.take(),
    bundle_kind: Some(BUNDLE_KIND_LARGE.to_string()),
  };
  payload.prompt_templates_updated_at_ms = 0;
  payload.bundle_kind = Some(BUNDLE_KIND_CORE.to_string());
  (payload, large)
}

/// Enforce the split on the receiving side, whatever the
/// sender put in the bundle: large never applies accounts or
/// cookies, core never applies messages. `None` is a legacy
/// full bundle and applies everything (old snapshots that
/// still embed media stay readable). Unknown kinds are
/// rejected rather than half-applied.
pub fn enforce_bundle_kind(payload: &mut SyncBundlePayload) -> Result<(), String> {
  match payload.bundle_kind.as_deref() {
    None => Ok(()),
    Some(BUNDLE_KIND_CORE) => {
      payload.group_chats.clear();
      payload.cue_direct_chats.clear();
      payload.notes.clear();
      payload.prompt_templates.clear();
      payload.prompt_templates_updated_at_ms = 0;
      payload.filtered_group_members.clear();
      payload.app_config = None;
      Ok(())
    }
    Some(BUNDLE_KIND_LARGE) => {
      payload.accounts.clear();
      payload.account_cookies.clear();
      payload.dot_oauth_credentials.clear();
      payload.deleted_accounts.clear();
      payload.custom_providers.clear();
      payload.proxy_pools.clear();
      payload.provider_order.clear();
      payload.external_agents.clear();
      Ok(())
    }
    Some(other) => Err(format!("不支持的同步包类型（{other}），请升级应用后重试")),
  }
}

/// Manifest committed after every large chunk is uploaded; the
/// commit is the atomic publish point — a failed large push
/// never overwrites the previous manifest. Wire shape is the
/// server contract (snapshotLargeV1): ordered chunk blob
/// hashes, `totalBytes` = sum of chunk envelope sizes,
/// `sha256` = hash of the whole gzipped stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeSnapshotManifest {
  pub chunk_sha256s: Vec<String>,
  pub total_bytes: u64,
  pub sha256: String,
  pub exported_at_ms: u64,
  /// Server manifest revision from GET; not sent back inside
  /// the manifest (it travels as `expectedRevision`).
  #[serde(default, skip_serializing)]
  pub revision: Option<u64>,
}

/// Server cap on chunk count (256 x 4 MiB = 1 GiB).
pub const MAX_LARGE_CHUNKS: usize = 256;

impl LargeSnapshotManifest {
  pub fn validate(&self) -> Result<(), String> {
    if self.chunk_sha256s.len() > MAX_LARGE_CHUNKS {
      return Err("消息同步分片数量超过上限（最多 256 片）".to_string());
    }
    if self.total_bytes > MAX_LARGE_TOTAL_BYTES {
      return Err("消息同步包超过 1 GB 上限，已停止拉取".to_string());
    }
    if self.sha256.len() != 64
      || !self
        .sha256
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
      return Err("消息同步清单损坏（整体哈希无效）".to_string());
    }
    for sha in &self.chunk_sha256s {
      if sha.len() != 64
        || !sha
          .bytes()
          .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
      {
        return Err("消息同步清单损坏（分片标识无效）".to_string());
      }
    }
    Ok(())
  }
}

/// Temp file removed on drop; large-bundle build/assemble
/// stream through these instead of holding whole-package
/// plaintext + gzip + envelope copies in memory at once.
pub struct LargeTempFile {
  pub path: std::path::PathBuf,
}

impl LargeTempFile {
  pub fn new(tag: &str) -> Result<Self, String> {
    let mut rand = [0u8; 8];
    OsRng.fill_bytes(&mut rand);
    let suffix: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("maam-large-{tag}-{suffix}.tmp"));
    Ok(Self { path })
  }
}

impl Drop for LargeTempFile {
  fn drop(&mut self) {
    let _ = std::fs::remove_file(&self.path);
  }
}

struct CountingWriter<W: std::io::Write> {
  inner: W,
  written: u64,
  cap: u64,
}

impl<W: std::io::Write> std::io::Write for CountingWriter<W> {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    if self.written + buf.len() as u64 > self.cap {
      return Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "large snapshot exceeds cap",
      ));
    }
    let n = self.inner.write(buf)?;
    self.written += n as u64;
    Ok(n)
  }
  fn flush(&mut self) -> std::io::Result<()> {
    self.inner.flush()
  }
}

/// Serialize + gzip the large payload straight into a temp
/// file (streaming; the payload struct is the only whole copy
/// in memory). Returns the file plus (gzip total, gzip sha).
pub fn build_large_gzip_file(
  payload: &SyncBundlePayload,
) -> Result<(LargeTempFile, u64, String), String> {
  use std::io::Write;
  let tmp = LargeTempFile::new("gzip")?;
  let file = std::fs::File::create(&tmp.path)
    .map_err(|e| format!("创建消息同步临时文件失败: {e}"))?;
  let counting = CountingWriter {
    inner: std::io::BufWriter::new(file),
    written: 0,
    cap: MAX_LARGE_TOTAL_BYTES,
  };
  let gz = flate2::write::GzEncoder::new(counting, flate2::Compression::default());
  // Plaintext cap rides the same counter via a wrapping writer
  // on the JSON side: serialize into a capped sink feeding gzip.
  let mut capped = CountingWriter {
    inner: gz,
    written: 0,
    cap: MAX_LARGE_TOTAL_BYTES,
  };
  serde_json::to_writer(&mut capped, payload).map_err(|e| {
    if capped.written >= MAX_LARGE_TOTAL_BYTES {
      "消息同步包超过 1 GB 上限，已停止上传".to_string()
    } else {
      format!("序列化消息同步包失败: {e}")
    }
  })?;
  let gz = capped.inner;
  let mut counting = gz
    .finish()
    .map_err(|_| "压缩消息同步包失败（可能超过 1 GB 上限）".to_string())?;
  counting
    .flush()
    .map_err(|e| format!("写入消息同步临时文件失败: {e}"))?;
  let total = counting.written;
  drop(counting);
  // Hash the finished stream from disk (chunked reads).
  let sha = {
    use std::io::Read;
    let mut f = std::fs::File::open(&tmp.path)
      .map_err(|e| format!("读取消息同步临时文件失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
      let n = f
        .read(&mut buf)
        .map_err(|e| format!("读取消息同步临时文件失败: {e}"))?;
      if n == 0 {
        break;
      }
      hasher.update(&buf[..n]);
    }
    format!("{:x}", hasher.finalize())
  };
  Ok((tmp, total, sha))
}

/// Read back an assembled gzip temp file into a payload,
/// streaming through the gunzip decoder with the 1 GiB cap.
pub fn read_large_gzip_file(
  path: &std::path::Path,
  manifest: &LargeSnapshotManifest,
) -> Result<SyncBundlePayload, String> {
  use std::io::Read;
  manifest.validate()?;
  let file = std::fs::File::open(path).map_err(|e| format!("读取消息同步包失败: {e}"))?;
  let meta_len = file
    .metadata()
    .map_err(|e| format!("读取消息同步包失败: {e}"))?
    .len();
  if meta_len > MAX_LARGE_TOTAL_BYTES {
    return Err("消息同步包超过 1 GB 上限，已停止拉取".to_string());
  }
  let dec = flate2::read::GzDecoder::new(std::io::BufReader::new(file));
  let limited = dec.take(MAX_LARGE_TOTAL_BYTES + 1);
  let payload: SyncBundlePayload = serde_json::from_reader(limited)
    .map_err(|_| "消息同步包解析失败（可能已损坏或超过 1 GB 上限）".to_string())?;
  if payload.bundle_kind.as_deref() != Some(BUNDLE_KIND_LARGE) {
    return Err("消息同步包类型无效".to_string());
  }
  Ok(payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncryptedEventEnvelope {
  v: u8,
  cipher: String,
  salt_b64: String,
  nonce_b64: String,
  ciphertext_b64: String,
  /// v2 only: "gzip" when plaintext was gzipped before encryption.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  compression: Option<String>,
}

fn cached_event_master_key(passphrase: &str, scope: &str) -> [u8; 32] {
  // Cache key is a hash of the passphrase, never the plaintext, so a memory
  // dump does not hand out the sync passphrase. Entries expire after
  // CACHE_TTL and the map is capped, bounding how long derived keys linger.
  const CACHE_TTL: Duration = Duration::from_secs(30 * 60);
  static CACHE: OnceLock<
    StdMutex<HashMap<(String, String), ([u8; 32], std::time::Instant)>>,
  > = OnceLock::new();
  let map = CACHE.get_or_init(|| StdMutex::new(HashMap::new()));
  let pass_hash = {
    let mut hasher = Sha256::new();
    hasher.update(b"maam-ev-cache-key-v1:");
    hasher.update(passphrase.as_bytes());
    format!("{:x}", hasher.finalize())
  };
  let key_id = (pass_hash, scope.to_string());
  if let Ok(guard) = map.lock() {
    if let Some((hit, stored_at)) = guard.get(&key_id) {
      if stored_at.elapsed() < CACHE_TTL {
        return *hit;
      }
    }
  }
  let mut master = [0u8; 32];
  let salt_str = format!("maam-ev-master-v1:{scope}");
  pbkdf2_hmac::<Sha256>(
    passphrase.as_bytes(),
    salt_str.as_bytes(),
    PBKDF2_ITERATIONS,
    &mut master,
  );
  if let Ok(mut guard) = map.lock() {
    guard.retain(|_, (_, stored_at)| stored_at.elapsed() < CACHE_TTL);
    if guard.len() >= 16 {
      guard.clear();
    }
    guard.insert(key_id, (master, std::time::Instant::now()));
  }
  master
}

fn derive_event_subkey(master: &[u8; 32], salt: &[u8]) -> Result<[u8; 32], String> {
  let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(master)
    .map_err(|_| "初始化事件密钥派生失败".to_string())?;
  mac.update(salt);
  let bytes = mac.finalize().into_bytes();
  let mut out = [0u8; 32];
  out.copy_from_slice(&bytes[..32]);
  Ok(out)
}

pub fn encrypt_sync_event_json<T: Serialize>(
  value: &T,
  passphrase: &str,
  scope: &str,
) -> Result<String, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let plaintext =
    serde_json::to_vec(value).map_err(|e| format!("序列化增量事件失败: {e}"))?;
  let master = cached_event_master_key(&pass, scope);
  let mut salt = [0u8; 16];
  OsRng.fill_bytes(&mut salt);
  let mut nonce_bytes = [0u8; 12];
  OsRng.fill_bytes(&mut nonce_bytes);
  let subkey = derive_event_subkey(&master, &salt)?;
  let cipher = Aes256Gcm::new_from_slice(&subkey)
    .map_err(|_| "初始化事件加密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(nonce, plaintext.as_ref())
    .map_err(|_| "加密增量事件失败".to_string())?;
  // Event writer deliberately stays v1 (reader accepts v2):
  // servers cap event ciphertext at 2 MiB, so an oversize v1
  // event is rejected and never stored; a stored v2 event would
  // instead poison old devices, whose pull cursor stops at the
  // first undecryptable event and never advances past it.
  let env = EncryptedEventEnvelope {
    v: 1,
    cipher: "aes-256-gcm".to_string(),
    salt_b64: B64.encode(salt),
    nonce_b64: B64.encode(nonce_bytes),
    ciphertext_b64: B64.encode(ciphertext),
    compression: None,
  };
  serde_json::to_string(&env).map_err(|e| format!("编码增量事件失败: {e}"))
}

pub fn decrypt_sync_event_json<T: DeserializeOwned>(
  ciphertext_json: &str,
  passphrase: &str,
  scope: &str,
) -> Result<T, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let env: EncryptedEventEnvelope = serde_json::from_str(ciphertext_json.trim())
    .map_err(|_| "增量事件密文格式无效".to_string())?;
  if !matches!(env.v, 1 | 2) || env.cipher != "aes-256-gcm" {
    return Err("不支持的增量事件加密版本".to_string());
  }
  let salt = B64
    .decode(env.salt_b64.trim())
    .map_err(|_| "增量事件 salt 损坏".to_string())?;
  let nonce_bytes = B64
    .decode(env.nonce_b64.trim())
    .map_err(|_| "增量事件 nonce 损坏".to_string())?;
  let ciphertext = B64
    .decode(env.ciphertext_b64.trim())
    .map_err(|_| "增量事件密文损坏".to_string())?;
  if nonce_bytes.len() != 12 || salt.len() < 8 {
    return Err("增量事件加密参数长度无效".to_string());
  }
  let master = cached_event_master_key(&pass, scope);
  let subkey = derive_event_subkey(&master, &salt)?;
  let cipher = Aes256Gcm::new_from_slice(&subkey)
    .map_err(|_| "初始化事件解密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let decrypted = cipher
    .decrypt(nonce, ciphertext.as_ref())
    .map_err(|_| "同步口令不匹配或增量事件已损坏".to_string())?;
  let plaintext = match env.compression.as_deref() {
    None => decrypted,
    Some("gzip") => gzip_decompress_limited(&decrypted, MAX_SYNC_PLAINTEXT_BYTES)?,
    Some(_) => return Err("不支持的增量事件压缩方式".to_string()),
  };
  serde_json::from_slice::<T>(&plaintext).map_err(|_| "解析增量事件内容失败".to_string())
}

pub const MAX_SYNC_BLOB_RAW_BYTES: usize = 14 * 1024 * 1024;

pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
  let digest = Sha256::digest(bytes);
  digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn encrypt_sync_blob_envelope(
  plaintext: &[u8],
  passphrase: &str,
  scope: &str,
) -> Result<(String, String), String> {
  if plaintext.is_empty() {
    return Err("附件内容为空".to_string());
  }
  if plaintext.len() > MAX_SYNC_BLOB_RAW_BYTES {
    return Err("附件体积超出 14MB 同步上限".to_string());
  }
  let pass = validate_sync_passphrase(passphrase)?;
  let master = cached_event_master_key(&pass, scope);
  let plain_hash = Sha256::digest(plaintext);
  let salt_full = derive_event_subkey(&master, &[b"salt:", plain_hash.as_slice()].concat())?;
  let mut salt = [0u8; 16];
  salt.copy_from_slice(&salt_full[..16]);
  let subkey = derive_event_subkey(&master, &salt)?;
  let nonce_full = derive_event_subkey(&subkey, &[b"nonce:", plain_hash.as_slice()].concat())?;
  let mut nonce_bytes = [0u8; 12];
  nonce_bytes.copy_from_slice(&nonce_full[..12]);
  let cipher = Aes256Gcm::new_from_slice(&subkey)
    .map_err(|_| "初始化附件加密器失败".to_string())?;
  let ciphertext = cipher
    .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
    .map_err(|_| "加密附件失败".to_string())?;
  // Blob writer deliberately stays v1: the envelope is
  // deterministic (salt/nonce from plaintext hash) so its sha256
  // is the content address used for HEAD dedup, and the 14 MiB
  // raw cap keeps envelopes under the 20 MiB server blob cap.
  // Compressing would change every sha and strand old devices.
  // The reader below still accepts v2 for future writers.
  let env = EncryptedEventEnvelope {
    v: 1,
    cipher: "aes-256-gcm".to_string(),
    salt_b64: B64.encode(salt),
    nonce_b64: B64.encode(nonce_bytes),
    ciphertext_b64: B64.encode(ciphertext),
    compression: None,
  };
  let envelope_json =
    serde_json::to_string(&env).map_err(|e| format!("编码加密附件失败: {e}"))?;
  let blob_sha256 = sha256_hex_bytes(envelope_json.as_bytes());
  Ok((blob_sha256, envelope_json))
}

pub fn decrypt_sync_blob_envelope(
  envelope_json: &str,
  passphrase: &str,
  scope: &str,
) -> Result<Vec<u8>, String> {
  let pass = validate_sync_passphrase(passphrase)?;
  let env: EncryptedEventEnvelope = serde_json::from_str(envelope_json.trim())
    .map_err(|_| "同步附件密文格式无效".to_string())?;
  if !matches!(env.v, 1 | 2) || env.cipher != "aes-256-gcm" {
    return Err("不支持的同步附件加密版本".to_string());
  }
  let salt = B64
    .decode(env.salt_b64.trim())
    .map_err(|_| "同步附件 salt 损坏".to_string())?;
  let nonce_bytes = B64
    .decode(env.nonce_b64.trim())
    .map_err(|_| "同步附件 nonce 损坏".to_string())?;
  let ciphertext = B64
    .decode(env.ciphertext_b64.trim())
    .map_err(|_| "同步附件密文损坏".to_string())?;
  if nonce_bytes.len() != 12 || salt.len() < 8 {
    return Err("同步附件加密参数长度无效".to_string());
  }
  let master = cached_event_master_key(&pass, scope);
  let subkey = derive_event_subkey(&master, &salt)?;
  let cipher = Aes256Gcm::new_from_slice(&subkey)
    .map_err(|_| "初始化附件解密器失败".to_string())?;
  let decrypted = cipher
    .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
    .map_err(|_| "同步口令不匹配或附件密文已损坏".to_string())?;
  match env.compression.as_deref() {
    None => Ok(decrypted),
    Some("gzip") => gzip_decompress_limited(&decrypted, MAX_SYNC_BLOB_RAW_BYTES),
    Some(_) => Err("不支持的同步附件压缩方式".to_string()),
  }
}

pub fn generate_lan_pin() -> String {
  let mut buf = [0u8; 4];
  OsRng.fill_bytes(&mut buf);
  let val = 100_000 + (u32::from_le_bytes(buf) % 900_000);
  format!("{val:06}")
}

pub fn derive_lan_token(port: u16, passphrase: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(format!("maam-lan-v1:{port}:{}", passphrase.trim()).as_bytes());
  let digest = hasher.finalize();
  digest[..16]
    .iter()
    .map(|b| format!("{b:02x}"))
    .collect::<String>()
}

pub fn render_qr_svg(content: &str) -> Result<String, String> {
  let code =
    QrCode::new(content.as_bytes()).map_err(|e| format!("生成二维码失败: {e}"))?;
  Ok(
    code
      .render::<qr_svg::Color>()
      .min_dimensions(200, 200)
      .quiet_zone(true)
      .dark_color(qr_svg::Color("#0f172a"))
      .light_color(qr_svg::Color("#ffffff"))
      .build(),
  )
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
  ip.is_private()
    && !ip.is_loopback()
    && !ip.is_link_local()
    && !ip.is_unspecified()
    && !ip.is_broadcast()
    && !ip.is_multicast()
}

fn is_virtual_iface_name(name: &str) -> bool {
  let lower = name.trim().to_ascii_lowercase();
  if lower == "lo"
    || (lower.starts_with("lo")
      && lower
        .as_bytes()
        .get(2)
        .is_some_and(|b| b.is_ascii_digit()))
    || (lower.starts_with("ap")
      && lower
        .as_bytes()
        .get(2)
        .is_some_and(|b| b.is_ascii_digit()))
  {
    return true;
  }

  const VIRTUAL_PREFIXES: &[&str] = &[
    "utun", "tun", "tap", "wg", "zt", "br-", "veth", "bridge", "awdl", "llw", "anpi", "pdp_ip",
    "vmnet", "vbox", "ppp", "gif", "stf", "ipsec", "virbr", "feth", "rmnet", "ccmni",
  ];
  if VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
    return true;
  }

  const VIRTUAL_SUBSTRINGS: &[&str] = &[
    "tailscale",
    "zerotier",
    "docker",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "wsl",
    "clash",
    "mihomo",
    "surge",
    "sing-box",
    "shadowrocket",
    "wintun",
    "wireguard",
    "openvpn",
    "vpn",
    "loopback",
    "pseudo",
    "teredo",
    "isatap",
    "bluetooth",
  ];
  VIRTUAL_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn score_lan_candidate(iface_name: &str, ip: Ipv4Addr) -> i32 {
  let lower = iface_name.trim().to_ascii_lowercase();
  let mut score = if matches!(
    lower.as_str(),
    "en0" | "wlan0" | "wi-fi" | "wifi" | "wlan"
  ) {
    110
  } else if (lower.starts_with("en")
    && lower
      .as_bytes()
      .get(2)
      .is_some_and(|b| b.is_ascii_digit()))
    || lower.starts_with("wlan")
    || lower.starts_with("eth")
    || lower.contains("wi-fi")
    || lower.contains("wifi")
    || lower.contains("ethernet")
    || iface_name.contains("以太网")
    || iface_name.contains("本地连接")
  {
    100
  } else {
    20
  };

  let octets = ip.octets();
  score += if octets[0] == 192 && octets[1] == 168 {
    30
  } else if octets[0] == 10 {
    20
  } else if octets[0] == 172 && (16..=31).contains(&octets[1]) {
    10
  } else {
    0
  };
  score
}

fn select_best_lan_ipv4(candidates: &[(&str, Ipv4Addr)]) -> Option<Ipv4Addr> {
  candidates
    .iter()
    .copied()
    .filter(|(name, ip)| !is_virtual_iface_name(name) && is_usable_lan_ipv4(*ip))
    .max_by_key(|(name, ip)| score_lan_candidate(name, *ip))
    .map(|(_, ip)| ip)
}

pub fn detect_lan_ipv4() -> Option<Ipv4Addr> {
  if let Ok(ifaces) = if_addrs::get_if_addrs() {
    let candidates: Vec<(&str, Ipv4Addr)> = ifaces
      .iter()
      .filter(|iface| !iface.is_loopback())
      .filter_map(|iface| match iface.ip() {
        IpAddr::V4(ip) => Some((iface.name.as_str(), ip)),
        IpAddr::V6(_) => None,
      })
      .collect();
    if let Some(ip) = select_best_lan_ipv4(&candidates) {
      return Some(ip);
    }
  }

  for probe in [
    "192.168.1.1:80",
    "192.168.0.1:80",
    "10.0.0.1:80",
    "172.16.0.1:80",
  ] {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
      if sock.connect(probe).is_ok() {
        if let Ok(SocketAddr::V4(addr)) = sock.local_addr() {
          let ip = *addr.ip();
          if is_usable_lan_ipv4(ip) {
            return Some(ip);
          }
        }
      }
    }
  }
  None
}

fn percent_encode_component(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for &b in raw.as_bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

fn percent_decode_component(raw: &str) -> String {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let (Some(h), Some(l)) = (
        (bytes[i + 1] as char).to_digit(16),
        (bytes[i + 2] as char).to_digit(16),
      ) {
        out.push(((h << 4) | l) as u8);
        i += 3;
        continue;
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

pub fn parse_lan_target(
  raw_address: &str,
  raw_passphrase: &str,
) -> Result<(Ipv4Addr, u16, String), String> {
  let mut addr_str = raw_address.trim().to_string();
  let mut pass_str = raw_passphrase.trim().to_string();

  if let Some((before_hash, frag)) = addr_str.split_once('#') {
    if pass_str.is_empty() && !frag.trim().is_empty() {
      pass_str = percent_decode_component(frag.trim());
    }
    addr_str = before_hash.trim().to_string();
  }

  for prefix in ["maam-sync://", "http://", "https://"] {
    if let Some(rest) = addr_str.strip_prefix(prefix) {
      addr_str = rest.to_string();
      break;
    }
  }
  if let Some((host_port, _)) = addr_str.split_once('/') {
    addr_str = host_port.to_string();
  }
  let (host_str, port_str) = addr_str
    .trim()
    .rsplit_once(':')
    .ok_or_else(|| "请输入有效的局域网同步地址（如 192.168.1.10:52345）".to_string())?;

  let ip: Ipv4Addr = host_str
    .trim()
    .parse()
    .map_err(|_| "仅支持局域网 IPv4 地址".to_string())?;
  if !(ip.is_private() || ip.is_loopback() || ip.is_link_local()) {
    return Err("出于安全考虑，局域网同步仅允许内网或本机 IPv4 地址".to_string());
  }
  let port: u16 = port_str
    .trim()
    .parse()
    .map_err(|_| "同步端口号无效".to_string())?;
  if port == 0 {
    return Err("同步端口号无效".to_string());
  }

  let pass = validate_sync_passphrase(&pass_str)?;
  Ok((ip, port, pass))
}

pub async fn spawn_lan_sync_server(
  encrypted_json: String,
  passphrase: String,
  max_downloads: usize,
  ttl_secs: u64,
) -> Result<LanServerStarted, String> {
  let listener = TcpListener::bind("0.0.0.0:0")
    .await
    .map_err(|e| format!("启动局域网同步服务失败: {e}"))?;
  let port = listener
    .local_addr()
    .map_err(|e| format!("获取同步端口失败: {e}"))?
    .port();
  let ip = detect_lan_ipv4()
    .ok_or_else(|| "未检测到可用的局域网 IPv4 地址，请确认设备已连接 Wi-Fi 或局域网".to_string())?;
  let address = format!("{ip}:{port}");
  let sync_uri = format!("maam-sync://{address}#{}", percent_encode_component(&passphrase));
  let qr_svg = render_qr_svg(&sync_uri)?;
  let expected_token = derive_lan_token(port, &passphrase);
  let expires_at_ms = now_ms() + ttl_secs.saturating_mul(1000);
  let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

  let body_bytes = encrypted_json.into_bytes();
  tokio::spawn(async move {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(ttl_secs);
    let mut remaining = max_downloads.max(1);
    let mut bad_attempts = 0usize;

    loop {
      if remaining == 0 || bad_attempts >= 5 {
        break;
      }
      tokio::select! {
        _ = &mut cancel_rx => {
          break;
        }
        _ = tokio::time::sleep_until(deadline) => {
          break;
        }
        accepted = listener.accept() => {
          let Ok((mut stream, _)) = accepted else {
            break;
          };
          let mut buf = [0u8; 4096];
          let read_res = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
          let Ok(Ok(n)) = read_res else {
            continue;
          };
          if n == 0 {
            continue;
          }
          let req_text = String::from_utf8_lossy(&buf[..n]);
          let mut lines = req_text.lines();
          let first_line = lines.next().unwrap_or("");
          let is_get_sync = first_line.starts_with("GET /sync ") || first_line.starts_with("GET /sync?");
          if !is_get_sync {
            let _ = stream
              .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
              .await;
            continue;
          }
          let mut got_token = String::new();
          for line in lines {
            if let Some((k, v)) = line.split_once(':') {
              if k.trim().eq_ignore_ascii_case("x-sync-token") {
                got_token = v.trim().to_string();
              }
            }
          }
          if got_token != expected_token {
            bad_attempts += 1;
            let _ = stream
              .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
              .await;
            continue;
          }

          let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body_bytes.len()
          );
          if stream.write_all(header.as_bytes()).await.is_ok()
            && stream.write_all(&body_bytes).await.is_ok()
          {
            let _ = stream.flush().await;
            remaining = remaining.saturating_sub(1);
          }
        }
      }
    }
  });

  Ok(LanServerStarted {
    address,
    sync_uri,
    qr_svg,
    expires_at_ms,
    max_downloads: max_downloads.max(1),
    cancel_tx,
  })
}

pub async fn fetch_lan_sync_bundle(
  ip: Ipv4Addr,
  port: u16,
  passphrase: &str,
) -> Result<String, String> {
  let token = derive_lan_token(port, passphrase);
  let mut stream = tokio::time::timeout(
    Duration::from_secs(10),
    tokio::net::TcpStream::connect((ip, port)),
  )
  .await
  .map_err(|_| {
    if cfg!(target_os = "android") {
      "连接发送端超时，请确认两台设备在同一局域网且未关闭共享弹窗，并在系统设置中授予智能组织引擎“本地网络”权限".to_string()
    } else {
      "连接发送端超时，请确认两台设备在同一局域网且未关闭共享弹窗".to_string()
    }
  })?
  .map_err(|e| {
    if cfg!(target_os = "android") && e.kind() == std::io::ErrorKind::PermissionDenied {
      format!("无法连接到 {ip}:{port}：{e}（请在系统设置中授予智能组织引擎“本地网络”权限）")
    } else {
      format!("无法连接到 {ip}:{port}：{e}")
    }
  })?;

  let req = format!(
    "GET /sync HTTP/1.1\r\nHost: {ip}:{port}\r\nX-Sync-Token: {token}\r\nConnection: close\r\n\r\n"
  );
  stream
    .write_all(req.as_bytes())
    .await
    .map_err(|e| format!("发送同步请求失败: {e}"))?;

  let mut raw = Vec::new();
  let mut chunk = [0u8; 8192];
  loop {
    let n = tokio::time::timeout(Duration::from_secs(20), stream.read(&mut chunk))
      .await
      .map_err(|_| "接收同步数据超时".to_string())?
      .map_err(|e| format!("读取同步数据失败: {e}"))?;
    if n == 0 {
      break;
    }
    if raw.len() + n > MAX_SYNC_BODY_BYTES + 16384 {
      return Err("同步数据体积超出限制".to_string());
    }
    raw.extend_from_slice(&chunk[..n]);
  }

  let sep = raw
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .ok_or_else(|| "收到无效的局域网同步响应".to_string())?;
  let head = String::from_utf8_lossy(&raw[..sep]);
  let status_line = head.lines().next().unwrap_or("");
  if status_line.contains(" 403 ") {
    return Err("同步口令不正确，请核对后重试".to_string());
  }
  if !status_line.contains(" 200 ") {
    return Err(format!("发送端拒绝或已停止共享（{status_line}）"));
  }
  let body = std::str::from_utf8(&raw[sep + 4..])
    .map_err(|_| "同步响应编码无效".to_string())?
    .trim()
    .to_string();
  if body.is_empty() {
    return Err("同步响应为空".to_string());
  }
  Ok(body)
}

pub fn official_relay_url() -> Option<String> {
  let trimmed = OFFICIAL_RELAY_URL.trim();
  if trimmed.is_empty() {
    None
  } else {
    Some(trimmed.trim_end_matches('/').to_string())
  }
}

pub fn normalize_relay_base_url(raw: &str) -> Result<String, String> {
  let candidate = raw.trim();
  let effective = if candidate.is_empty() {
    OFFICIAL_RELAY_URL.trim()
  } else {
    candidate
  };
  if effective.is_empty() {
    return Err("请先填写 Cloudflare Worker 中转地址（https://...）".to_string());
  }
  let parsed = Url::parse(effective).map_err(|_| "中转服务地址格式无效".to_string())?;
  if parsed.scheme() != "https" {
    return Err("出于安全考虑，加密中转通道仅支持 HTTPS 地址".to_string());
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("中转服务地址不能包含认证凭据".to_string());
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return Err("中转服务地址不应包含查询参数或片段".to_string());
  }
  let host = parsed
    .host_str()
    .map(str::trim)
    .filter(|h| !h.is_empty())
    .ok_or_else(|| "中转服务地址缺少域名".to_string())?;
  let lower_host = host.to_ascii_lowercase();
  if lower_host == "localhost" || lower_host.ends_with(".local") {
    return Err("中转服务地址必须是公网 HTTPS 域名".to_string());
  }
  if let Ok(ip) = host.parse::<IpAddr>() {
    match ip {
      IpAddr::V4(v4) => {
        if v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified() {
          return Err("中转服务地址必须是公网 HTTPS 域名".to_string());
        }
      }
      IpAddr::V6(v6) => {
        if v6.is_loopback() || v6.is_unspecified() {
          return Err("中转服务地址必须是公网 HTTPS 域名".to_string());
        }
      }
    }
  }
  Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn sha256_hex(input: &[u8]) -> String {
  let mut hasher = Sha256::new();
  hasher.update(input);
  let digest = hasher.finalize();
  digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
}

fn random_hex(len_bytes: usize) -> String {
  let mut buf = vec![0u8; len_bytes];
  OsRng.fill_bytes(&mut buf);
  buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
}

fn random_b64url(len_bytes: usize) -> String {
  let mut buf = vec![0u8; len_bytes];
  OsRng.fill_bytes(&mut buf);
  URL_SAFE_NO_PAD.encode(&buf)
}

pub fn prepare_relay_drop(
  payload: &SyncBundlePayload,
  relay_base_url: &str,
  max_downloads: usize,
  ttl_secs: u64,
) -> Result<PreparedRelayDrop, String> {
  let base_url = normalize_relay_base_url(relay_base_url)?;
  let plaintext = serde_json::to_vec(payload).map_err(|e| format!("序列化同步数据失败: {e}"))?;

  let mut key = [0u8; 32];
  let mut nonce_bytes = [0u8; 12];
  OsRng.fill_bytes(&mut key);
  OsRng.fill_bytes(&mut nonce_bytes);

  let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "初始化加密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_bytes);
  let ciphertext = cipher
    .encrypt(nonce, plaintext.as_ref())
    .map_err(|_| "端到端加密同步数据失败".to_string())?;

  let channel_id = random_hex(16);
  let claim_token = random_b64url(16);
  let delete_token = random_b64url(16);
  let ttl = ttl_secs.clamp(30, 300);
  let max_dl = max_downloads.clamp(1, 3);

  let upload = RelayDropUploadBody {
    id: channel_id.clone(),
    nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
    ciphertext: B64.encode(ciphertext),
    token_hash: sha256_hex(claim_token.as_bytes()),
    delete_token_hash: sha256_hex(delete_token.as_bytes()),
    ttl_secs: ttl,
    max_downloads: max_dl,
  };
  let upload_json =
    serde_json::to_string(&upload).map_err(|e| format!("生成加密中转负载失败: {e}"))?;
  if upload_json.len() > MAX_RELAY_BODY_BYTES {
    return Err("同步数据加密后超过 2 MB 中转限制，请改用「加密备份文件」导出同步".to_string());
  }

  let key_b64 = URL_SAFE_NO_PAD.encode(key);
  let sync_uri = format!(
    "maam-sync://relay/{channel_id}?u={}#{key_b64}.{claim_token}",
    percent_encode_component(&base_url)
  );
  let qr_svg = render_qr_svg(&sync_uri)?;
  let expires_at_ms = now_ms() + ttl.saturating_mul(1000);

  Ok(PreparedRelayDrop {
    channel_id,
    delete_token,
    upload_json,
    sync_uri,
    qr_svg,
    expires_at_ms,
    max_downloads: max_dl,
  })
}

pub fn is_relay_sync_uri(raw: &str) -> bool {
  raw.trim().starts_with("maam-sync://relay/")
}

pub fn parse_relay_target(
  raw_address: &str,
  raw_fragment: &str,
) -> Result<ParsedRelayTarget, String> {
  let mut addr_str = raw_address.trim().to_string();
  let mut frag_str = raw_fragment.trim().to_string();

  if let Some((before_hash, hash_part)) = addr_str.split_once('#') {
    if frag_str.is_empty() && !hash_part.trim().is_empty() {
      frag_str = percent_decode_component(hash_part.trim());
    }
    addr_str = before_hash.trim().to_string();
  }

  let rest = addr_str
    .strip_prefix("maam-sync://relay/")
    .ok_or_else(|| "中转同步串格式无效".to_string())?;
  let (id_part, query_part) = match rest.split_once('?') {
    Some((id, q)) => (id.trim(), Some(q.trim())),
    None => (rest.trim(), None),
  };

  if !(24..=64).contains(&id_part.len())
    || !id_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
  {
    return Err("中转通道 ID 无效".to_string());
  }

  let mut raw_u = String::new();
  if let Some(q) = query_part {
    for pair in q.split('&') {
      if let Some((k, v)) = pair.split_once('=') {
        if k.trim() == "u" {
          raw_u = percent_decode_component(v.trim());
          break;
        }
      }
    }
  }
  let relay_base_url = normalize_relay_base_url(&raw_u)?;

  let (key_b64, claim_token) = frag_str
    .trim()
    .split_once('.')
    .ok_or_else(|| "中转密钥片段无效或缺失，无法端到端解密".to_string())?;
  let key_vec = URL_SAFE_NO_PAD
    .decode(key_b64.trim())
    .map_err(|_| "端到端加密密钥损坏".to_string())?;
  let key: [u8; 32] = key_vec
    .try_into()
    .map_err(|_| "端到端加密密钥长度无效".to_string())?;
  let token = claim_token.trim();
  if token.is_empty() || token.len() > 256 {
    return Err("中转取件令牌无效".to_string());
  }

  Ok(ParsedRelayTarget {
    relay_base_url,
    channel_id: id_part.to_string(),
    key,
    claim_token: token.to_string(),
  })
}

pub fn decrypt_relay_drop(response_json: &str, key: &[u8; 32]) -> Result<SyncBundlePayload, String> {
  let drop: RelayDropDownloadBody =
    serde_json::from_str(response_json.trim()).map_err(|_| "中转响应格式无效".to_string())?;
  let nonce_vec = URL_SAFE_NO_PAD
    .decode(drop.nonce.trim())
    .map_err(|_| "中转密文 nonce 损坏".to_string())?;
  if nonce_vec.len() != 12 {
    return Err("中转密文 nonce 长度无效".to_string());
  }
  let ciphertext = B64
    .decode(drop.ciphertext.trim())
    .map_err(|_| "中转密文数据损坏".to_string())?;

  let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "初始化解密器失败".to_string())?;
  let nonce = Nonce::from_slice(&nonce_vec);
  let plaintext = cipher
    .decrypt(nonce, ciphertext.as_ref())
    .map_err(|_| "端到端解密失败：密钥不匹配或密文已被篡改".to_string())?;

  serde_json::from_slice::<SyncBundlePayload>(&plaintext)
    .map_err(|_| "解密后同步数据解析失败".to_string())
}

async fn relay_http_request(
  app: &tauri::AppHandle,
  method: &str,
  url: &str,
  headers: HashMap<String, String>,
  body: Option<String>,
) -> Result<(u16, String), String> {
  #[cfg(desktop)]
  {
    let _ = app;
    let client = crate::platform::new_reqwest_client_builder()
      .user_agent("MultiAgentAccountManager/0.2")
      .https_only(true)
      .redirect(reqwest::redirect::Policy::none())
      .connect_timeout(Duration::from_secs(15))
      .timeout(Duration::from_secs(25))
      .build()
      .map_err(|e| format!("初始化中转请求失败: {e}"))?;
    let mut req = match method {
      "POST" => client.post(url),
      "DELETE" => client.delete(url),
      _ => client.get(url),
    };
    for (k, v) in headers {
      req = req.header(&k, v);
    }
    if let Some(payload) = body {
      req = req.body(payload);
    }
    let resp = req
      .send()
      .await
      .map_err(|e| format!("连接加密中转通道失败: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
      .text()
      .await
      .map_err(|e| format!("读取中转响应失败: {e}"))?;
    Ok((status, text))
  }
  #[cfg(mobile)]
  {
    let resp = crate::platform::mobile::http_request(app, method, url, headers, body).await?;
    Ok((resp.status, resp.body))
  }
}

pub async fn upload_relay_drop(
  app: &tauri::AppHandle,
  relay_base_url: &str,
  upload_json: String,
) -> Result<(), String> {
  let url = format!("{relay_base_url}/v1/drop");
  let mut headers = HashMap::new();
  headers.insert("Content-Type".to_string(), "application/json".to_string());
  let (status, body) = relay_http_request(app, "POST", &url, headers, Some(upload_json)).await?;
  if !(200..300).contains(&status) {
    return Err(format!("上传加密中转通道失败（HTTP {status}）：{body}"));
  }
  Ok(())
}

pub async fn fetch_relay_drop(
  app: &tauri::AppHandle,
  target: &ParsedRelayTarget,
) -> Result<String, String> {
  let url = format!("{}/v1/drop/{}", target.relay_base_url, target.channel_id);
  let mut headers = HashMap::new();
  headers.insert("X-Relay-Token".to_string(), target.claim_token.clone());
  let (status, body) = relay_http_request(app, "GET", &url, headers, None).await?;
  match status {
    200..=299 => Ok(body),
    404 => Err("该中转同步码已过期、已被拉取销毁或不存在".to_string()),
    403 => Err("中转取件凭证无效或已超过尝试次数上限".to_string()),
    _ => Err(format!("中转服务异常（HTTP {status}）")),
  }
}

pub async fn delete_relay_drop(
  app: &tauri::AppHandle,
  active: &ActiveRelayDrop,
) -> Result<(), String> {
  let url = format!("{}/v1/drop/{}", active.relay_url, active.channel_id);
  let mut headers = HashMap::new();
  headers.insert("X-Relay-Token".to_string(), active.delete_token.clone());
  let (status, _) = relay_http_request(app, "DELETE", &url, headers, None).await?;
  if status == 404 || (200..300).contains(&status) {
    Ok(())
  } else {
    Err(format!("销毁中转暂存失败（HTTP {status}）"))
  }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncRequestConfig {
  #[serde(default)]
  pub provider: CloudSyncProvider,
  #[serde(default)]
  pub url: String,
  #[serde(default)]
  pub username: String,
  #[serde(default)]
  pub password: String,
  #[serde(default)]
  pub filename: Option<String>,
  #[serde(default)]
  pub auth_header_name: String,
  #[serde(default)]
  pub auth_token: String,
  #[serde(default)]
  pub gist_id: String,
  #[serde(default)]
  pub slot_id: String,
  #[serde(default = "default_true_flag")]
  pub sync_realtime_enabled: bool,
}

impl CloudSyncRequestConfig {
  pub fn from_webdav_config(cfg: &WebDavConfig) -> Self {
    Self {
      provider: cfg.provider,
      url: cfg.url.clone(),
      username: cfg.username.clone(),
      password: cfg.password.clone(),
      filename: Some(cfg.filename.clone()),
      auth_header_name: cfg.auth_header_name.clone(),
      auth_token: cfg.auth_token.clone(),
      gist_id: cfg.gist_id.clone(),
      slot_id: cfg.slot_id.clone(),
      sync_realtime_enabled: cfg.sync_realtime_enabled,
    }
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncTestResult {
  pub ok: bool,
  pub remote_url: String,
  pub file_exists: bool,
  pub resolved_gist_id: Option<String>,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncPushResult {
  pub remote_url: String,
  pub resolved_gist_id: Option<String>,
  pub account_count: usize,
  pub cookie_account_count: usize,
  pub size_bytes: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncConfigQrResult {
  pub config_uri: String,
  pub qr_svg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSyncSharePayload {
  pub v: u8,
  pub provider: CloudSyncProvider,
  #[serde(default)]
  pub url: String,
  #[serde(default)]
  pub username: String,
  #[serde(default)]
  pub password: String,
  #[serde(default)]
  pub filename: String,
  #[serde(default)]
  pub auth_header_name: String,
  #[serde(default)]
  pub auth_token: String,
  #[serde(default)]
  pub gist_id: String,
  #[serde(default)]
  pub slot_id: String,
  pub sync_passphrase: String,
  #[serde(default = "default_true_flag")]
  pub auto_sync_enabled: bool,
  #[serde(default = "default_true_flag")]
  pub auto_pull_on_startup: bool,
  #[serde(default = "default_true_flag")]
  pub auto_push_on_auth: bool,
  #[serde(default = "default_true_flag")]
  pub auto_pull_on_resume: bool,
  #[serde(default = "default_interval_flag")]
  pub auto_push_interval_mins: u16,
  #[serde(default)]
  pub auto_include_proxy: bool,
  #[serde(default = "default_true_flag")]
  pub sync_realtime_enabled: bool,
}

fn default_true_flag() -> bool {
  true
}

fn default_interval_flag() -> u16 {
  10
}

pub const CLOUD_SYNC_CFG_PREFIX: &str = "maam-cloud-cfg://v1/";

#[allow(dead_code)]
pub fn is_cloud_sync_config_uri(raw: &str) -> bool {
  raw.trim().starts_with(CLOUD_SYNC_CFG_PREFIX)
}

pub fn normalize_cloud_filename(raw: Option<&str>) -> String {
  let clean = raw.unwrap_or("").trim().trim_matches('/');
  if clean.is_empty() {
    "maam-sync.maam".to_string()
  } else {
    clean.to_string()
  }
}

pub fn normalize_cloud_slot_id(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  let slot = if trimmed.is_empty() { "default" } else { trimmed };
  if slot.len() > 64
    || !slot
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  {
    return Err("Cloudflare 槽位名仅支持 1~64 位字母、数字、下划线或连字符".to_string());
  }
  Ok(slot.to_string())
}

pub fn normalize_http_sync_url(raw_url: &str, label: &str) -> Result<String, String> {
  let trimmed = raw_url.trim();
  if trimmed.is_empty() {
    return Err(format!("请填写 {label} 地址"));
  }
  let parsed = Url::parse(trimmed).map_err(|_| format!("{label} 地址格式无效"))?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  let host = parsed
    .host_str()
    .map(str::trim)
    .filter(|h| !h.is_empty())
    .ok_or_else(|| format!("{label} 地址缺少域名或主机"))?;
  let allow_http = scheme == "http" && is_local_or_private_host(host);
  if scheme != "https" && !allow_http {
    return Err(format!("公网 {label} 仅允许使用 HTTPS 地址"));
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err(format!("请将鉴权凭据填写在下方令牌栏，不要写在 {label} URL 中"));
  }
  Ok(parsed.as_str().to_string())
}

fn normalize_auth_header_pair(
  raw_header_name: &str,
  raw_token: &str,
) -> Result<Option<(String, String)>, String> {
  let tok = raw_token.trim();
  if tok.is_empty() {
    return Ok(None);
  }
  if tok.contains('\r') || tok.contains('\n') {
    return Err("认证令牌包含非法换行符".to_string());
  }
  let header_name = {
    let trimmed = raw_header_name.trim();
    if trimmed.is_empty() {
      "Authorization".to_string()
    } else {
      if trimmed
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
      {
        return Err("自定义认证头名称仅支持字母、数字、- 和 _".to_string());
      }
      trimmed.to_string()
    }
  };
  let value = if header_name.eq_ignore_ascii_case("Authorization") && !tok.contains(' ') {
    format!("Bearer {tok}")
  } else {
    tok.to_string()
  };
  Ok(Some((header_name, value)))
}

pub fn normalize_cloudflare_slot_target(
  raw_url: &str,
  raw_slot: &str,
  raw_token: &str,
) -> Result<(String, String, String), String> {
  let clean_url = normalize_http_sync_url(raw_url, "Cloudflare Worker")?;
  let mut parsed =
    Url::parse(&clean_url).map_err(|_| "Cloudflare Worker 地址格式无效".to_string())?;
  parsed.set_query(None);
  parsed.set_fragment(None);
  let base = parsed.as_str().trim_end_matches('/').to_string();
  let slot = normalize_cloud_slot_id(raw_slot)?;
  let tok = raw_token.trim();
  if tok.chars().count() < 8 || tok.len() > 256 {
    return Err("Cloudflare 同步槽位访问口令至少需要 8 个字符".to_string());
  }
  if tok.contains('\r') || tok.contains('\n') {
    return Err("Cloudflare 访问口令包含非法换行符".to_string());
  }
  Ok((base.clone(), slot.clone(), format!("{base}/v1/cloud/{slot}")))
}

pub fn normalize_github_gist_filename(raw: Option<&str>) -> Result<String, String> {
  let name = normalize_cloud_filename(raw);
  if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
    return Err("GitHub Gist 文件名只能为单级文件名（如 maam-sync.maam）".to_string());
  }
  Ok(name)
}

pub fn normalize_github_gist_id(raw: &str) -> Result<Option<String>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Ok(None);
  }
  let clean = if let Some(rest) = trimmed.strip_prefix("https://gist.github.com/") {
    rest
      .split('/')
      .filter(|s| !s.is_empty())
      .last()
      .unwrap_or("")
      .trim()
  } else {
    trimmed
  };
  if !(8..=64).contains(&clean.len()) || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
    return Err("GitHub Gist ID 格式无效（应为十六进制 ID，留空将在首次上传时自动创建）".to_string());
  }
  Ok(Some(clean.to_string()))
}

pub fn validate_cloud_sync_request_config(
  cfg: &CloudSyncRequestConfig,
  require_existing_gist_id: bool,
) -> Result<(), String> {
  match cfg.provider {
    CloudSyncProvider::Webdav => {
      let _ = normalize_webdav_target(&cfg.url, cfg.filename.as_deref())?;
      Ok(())
    }
    CloudSyncProvider::Http => {
      let _ = normalize_http_sync_url(&cfg.url, "HTTP 同步端点")?;
      let _ = normalize_auth_header_pair(&cfg.auth_header_name, &cfg.auth_token)?;
      Ok(())
    }
    CloudSyncProvider::Cloudflare => {
      let _ = normalize_cloudflare_slot_target(&cfg.url, &cfg.slot_id, &cfg.auth_token)?;
      Ok(())
    }
    CloudSyncProvider::GithubGist => {
      let tok = cfg.auth_token.trim();
      if tok.is_empty() || tok.contains('\r') || tok.contains('\n') {
        return Err("请填写有效的 GitHub Token（需包含 gist 权限）".to_string());
      }
      let _ = normalize_github_gist_filename(cfg.filename.as_deref())?;
      let gist_id = normalize_github_gist_id(&cfg.gist_id)?;
      if require_existing_gist_id && gist_id.is_none() {
        return Err("尚未绑定 GitHub Gist ID，请先从源设备上传或填写已有 Gist ID".to_string());
      }
      Ok(())
    }
    CloudSyncProvider::SelfHosted => {
      let _ = crate::self_hosted_sync::normalize_self_hosted_url(&cfg.url)?;
      if require_existing_gist_id && cfg.auth_token.trim().is_empty() {
        return Err("请先登录或注册自建同步账号".to_string());
      }
      Ok(())
    }
  }
}

pub fn encode_cloud_sync_config_uri(
  payload: &CloudSyncSharePayload,
) -> Result<CloudSyncConfigQrResult, String> {
  let req_cfg = CloudSyncRequestConfig {
    provider: payload.provider,
    url: payload.url.clone(),
    username: payload.username.clone(),
    password: payload.password.clone(),
    filename: Some(payload.filename.clone()),
    auth_header_name: payload.auth_header_name.clone(),
    auth_token: payload.auth_token.clone(),
    gist_id: payload.gist_id.clone(),
    slot_id: payload.slot_id.clone(),
    sync_realtime_enabled: payload.sync_realtime_enabled,
  };
  validate_cloud_sync_request_config(&req_cfg, true)?;
  let _ = validate_sync_passphrase(&payload.sync_passphrase)?;
  let json = serde_json::to_vec(payload).map_err(|e| format!("序列化云同步配置失败: {e}"))?;
  let encoded = URL_SAFE_NO_PAD.encode(json);
  let config_uri = format!("{CLOUD_SYNC_CFG_PREFIX}{encoded}");
  let qr_svg = render_qr_svg(&config_uri)?;
  Ok(CloudSyncConfigQrResult { config_uri, qr_svg })
}

pub fn decode_cloud_sync_config_uri(raw: &str) -> Result<CloudSyncSharePayload, String> {
  let trimmed = raw.trim();
  let encoded = trimmed
    .strip_prefix(CLOUD_SYNC_CFG_PREFIX)
    .ok_or_else(|| "云同步配置码格式无效（应以 maam-cloud-cfg://v1/ 开头）".to_string())?;
  let bytes = URL_SAFE_NO_PAD
    .decode(encoded.trim())
    .map_err(|_| "云同步配置码编码损坏".to_string())?;
  if bytes.len() > 64 * 1024 {
    return Err("云同步配置码内容过长".to_string());
  }
  let mut payload: CloudSyncSharePayload =
    serde_json::from_slice(&bytes).map_err(|_| "云同步配置码解析失败".to_string())?;
  if payload.v != 1 {
    return Err("不支持的云同步配置码版本".to_string());
  }
  payload.auto_push_interval_mins = payload.auto_push_interval_mins.clamp(1, 1440);
  if payload.filename.trim().is_empty() {
    payload.filename = "maam-sync.maam".to_string();
  }
  let req_cfg = CloudSyncRequestConfig {
    provider: payload.provider,
    url: payload.url.clone(),
    username: payload.username.clone(),
    password: payload.password.clone(),
    filename: Some(payload.filename.clone()),
    auth_header_name: payload.auth_header_name.clone(),
    auth_token: payload.auth_token.clone(),
    gist_id: payload.gist_id.clone(),
    slot_id: payload.slot_id.clone(),
    sync_realtime_enabled: payload.sync_realtime_enabled,
  };
  validate_cloud_sync_request_config(&req_cfg, true)?;
  let _ = validate_sync_passphrase(&payload.sync_passphrase)?;
  Ok(payload)
}

fn build_github_headers(token: &str) -> HashMap<String, String> {
  let mut headers = HashMap::new();
  headers.insert(
    "Authorization".to_string(),
    format!("Bearer {}", token.trim()),
  );
  headers.insert(
    "Accept".to_string(),
    "application/vnd.github+json".to_string(),
  );
  headers.insert(
    "X-GitHub-Api-Version".to_string(),
    "2022-11-28".to_string(),
  );
  headers.insert(
    "User-Agent".to_string(),
    "MultiAgentAccountManager/0.5".to_string(),
  );
  headers
}

#[derive(Debug, Deserialize)]
struct GithubGistFileEntry {
  #[serde(default)]
  content: Option<String>,
  #[serde(default)]
  truncated: bool,
  #[serde(default)]
  raw_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubGistApiResp {
  #[serde(default)]
  id: String,
  #[serde(default)]
  html_url: Option<String>,
  #[serde(default)]
  files: BTreeMap<String, Option<GithubGistFileEntry>>,
}

pub(crate) async fn cloud_http_request(
  app: &tauri::AppHandle,
  method: &str,
  url: &str,
  headers: HashMap<String, String>,
  body: Option<String>,
  allow_redirect: bool,
) -> Result<(u16, String), String> {
  #[cfg(desktop)]
  {
    let _ = app;
    let policy = if allow_redirect {
      reqwest::redirect::Policy::limited(3)
    } else {
      reqwest::redirect::Policy::none()
    };
    let client = crate::platform::new_reqwest_client_builder()
      .user_agent("MultiAgentAccountManager/0.5")
      .redirect(policy)
      .connect_timeout(Duration::from_secs(15))
      .timeout(Duration::from_secs(180))
      .build()
      .map_err(|e| format!("初始化云同步请求失败: {e}"))?;
    let http_method = reqwest::Method::from_bytes(method.as_bytes())
      .map_err(|_| "不支持的 HTTP 方法".to_string())?;
    let mut req = client.request(http_method, url);
    for (k, v) in headers {
      req = req.header(&k, v);
    }
    if let Some(payload) = body {
      req = req.body(payload);
    }
    let resp = req
      .send()
      .await
      .map_err(|e| format!("连接云同步服务失败: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
      .text()
      .await
      .map_err(|e| format!("读取云同步响应失败: {e}"))?;
    Ok((status, text))
  }
  #[cfg(mobile)]
  {
    let _ = allow_redirect;
    let resp = crate::platform::mobile::http_request(app, method, url, headers, body).await?;
    Ok((resp.status, resp.body))
  }
}

pub async fn test_cloud_sync_connection(
  app: &tauri::AppHandle,
  cfg: &CloudSyncRequestConfig,
) -> Result<CloudSyncTestResult, String> {
  match cfg.provider {
    CloudSyncProvider::Webdav => {
      let res = test_webdav_connection(
        app,
        &cfg.url,
        &cfg.username,
        &cfg.password,
        cfg.filename.as_deref(),
      )
      .await?;
      Ok(CloudSyncTestResult {
        ok: res.ok,
        remote_url: res.remote_url,
        file_exists: res.file_exists,
        resolved_gist_id: None,
        message: res.message,
      })
    }
    CloudSyncProvider::Http => {
      let clean_url = normalize_http_sync_url(&cfg.url, "HTTP 同步端点")?;
      let mut headers = HashMap::new();
      if let Some((k, v)) = normalize_auth_header_pair(&cfg.auth_header_name, &cfg.auth_token)? {
        headers.insert(k, v);
      }
      let (mut status, _) =
        cloud_http_request(app, "HEAD", &clean_url, headers.clone(), None, false).await?;
      if status == 405 || status == 501 {
        status = cloud_http_request(app, "GET", &clean_url, headers, None, false)
          .await?
          .0;
      }
      match status {
        200..=299 => Ok(CloudSyncTestResult {
          ok: true,
          remote_url: clean_url,
          file_exists: true,
          resolved_gist_id: None,
          message: "HTTP 同步端点连接成功，已检测到远端加密备份".to_string(),
        }),
        404 => Ok(CloudSyncTestResult {
          ok: true,
          remote_url: clean_url,
          file_exists: false,
          resolved_gist_id: None,
          message: "HTTP 同步端点连通（远端尚无备份，可点击上传创建）".to_string(),
        }),
        401 | 403 => Err("HTTP 端点认证失败（401/403），请检查认证头与令牌".to_string()),
        _ => Err(format!("HTTP 端点测试异常（HTTP {status}）")),
      }
    }
    CloudSyncProvider::Cloudflare => {
      let (_, slot, slot_url) =
        normalize_cloudflare_slot_target(&cfg.url, &cfg.slot_id, &cfg.auth_token)?;
      let mut headers = HashMap::new();
      headers.insert("X-Sync-Token".to_string(), cfg.auth_token.trim().to_string());
      let (status, _) = cloud_http_request(app, "HEAD", &slot_url, headers, None, false).await?;
      match status {
        200..=299 => Ok(CloudSyncTestResult {
          ok: true,
          remote_url: slot_url,
          file_exists: true,
          resolved_gist_id: None,
          message: format!("Cloudflare 槽位 [{slot}] 连接成功，已检测到云端备份"),
        }),
        404 => Ok(CloudSyncTestResult {
          ok: true,
          remote_url: slot_url,
          file_exists: false,
          resolved_gist_id: None,
          message: format!("Cloudflare 槽位 [{slot}] 可用（尚无数据，上传后将自动绑定此口令）"),
        }),
        401 | 403 => Err("Cloudflare 槽位访问口令不匹配（401/403）".to_string()),
        _ => Err(format!(
          "Cloudflare Worker 响应异常（HTTP {status}），请确认已部署最新版 relay-worker"
        )),
      }
    }
    CloudSyncProvider::GithubGist => {
      let tok = cfg.auth_token.trim();
      if tok.is_empty() {
        return Err("请填写 GitHub Token（需具备 gist 权限）".to_string());
      }
      let filename = normalize_github_gist_filename(cfg.filename.as_deref())?;
      let headers = build_github_headers(tok);
      if let Some(gid) = normalize_github_gist_id(&cfg.gist_id)? {
        let api_url = format!("https://api.github.com/gists/{gid}");
        let (status, body) = cloud_http_request(app, "GET", &api_url, headers, None, false).await?;
        match status {
          200..=299 => {
            let parsed: GithubGistApiResp =
              serde_json::from_str(&body).map_err(|_| "解析 GitHub Gist 信息失败".to_string())?;
            let exists = parsed
              .files
              .get(&filename)
              .and_then(|v| v.as_ref())
              .is_some();
            Ok(CloudSyncTestResult {
              ok: true,
              remote_url: parsed.html_url.unwrap_or(api_url),
              file_exists: exists,
              resolved_gist_id: Some(parsed.id),
              message: if exists {
                format!("GitHub Gist 连接成功，已检测到文件 {filename}")
              } else {
                format!("GitHub Gist 连接成功（尚未包含 {filename}，上传后将写入）")
              },
            })
          }
          401 | 403 => Err("GitHub Token 无效或缺少 gist 权限".to_string()),
          404 => Err("找不到指定的 Gist ID（404），可留空以便上传时自动创建私有 Gist".to_string()),
          _ => Err(format!("GitHub API 响应异常（HTTP {status}）")),
        }
      } else {
        let (status, body) = cloud_http_request(
          app,
          "GET",
          "https://api.github.com/user",
          headers,
          None,
          false,
        )
        .await?;
        match status {
          200..=299 => {
            let login = serde_json::from_str::<serde_json::Value>(&body)
              .ok()
              .and_then(|v| v.get("login").and_then(|l| l.as_str()).map(ToString::to_string))
              .unwrap_or_else(|| "GitHub".to_string());
            Ok(CloudSyncTestResult {
              ok: true,
              remote_url: "https://gist.github.com".to_string(),
              file_exists: false,
              resolved_gist_id: None,
              message: format!("GitHub Token 验证通过（{login}），首次上传将自动创建私有 Gist"),
            })
          }
          401 | 403 => Err("GitHub Token 无效或已过期".to_string()),
          _ => Err(format!("验证 GitHub Token 失败（HTTP {status}）")),
        }
      }
    }
    CloudSyncProvider::SelfHosted => {
      crate::self_hosted_sync::test_connection(app, &cfg.url, &cfg.auth_token).await
    }
  }
}

pub async fn upload_cloud_sync_bundle(
  app: &tauri::AppHandle,
  cfg: &CloudSyncRequestConfig,
  encrypted_json: String,
  // Self-hosted optimistic lock: revision observed on the
  // immediately preceding GET. None = unconditional (manual push
  // and non-self-hosted providers, which have no revision).
  expected_revision: Option<u64>,
) -> Result<(String, Option<String>), String> {
  validate_sync_snapshot_size(encrypted_json.len())?;
  if let Some(warning) = sync_snapshot_size_warning(encrypted_json.len()) {
    eprintln!("[sync-size] {warning}");
  }
  match cfg.provider {
    CloudSyncProvider::Webdav => {
      let url = upload_webdav_bundle(
        app,
        &cfg.url,
        &cfg.username,
        &cfg.password,
        cfg.filename.as_deref(),
        encrypted_json,
      )
      .await?;
      Ok((url, None))
    }
    CloudSyncProvider::Http => {
      let clean_url = normalize_http_sync_url(&cfg.url, "HTTP 同步端点")?;
      let mut headers = HashMap::new();
      headers.insert(
        "Content-Type".to_string(),
        "application/json; charset=utf-8".to_string(),
      );
      if let Some((k, v)) = normalize_auth_header_pair(&cfg.auth_header_name, &cfg.auth_token)? {
        headers.insert(k, v);
      }
      let (status, _) =
        cloud_http_request(app, "PUT", &clean_url, headers, Some(encrypted_json), false).await?;
      match status {
        200..=299 => Ok((clean_url, None)),
        401 | 403 => Err("HTTP 端点认证失败（401/403），请检查认证头与令牌".to_string()),
        _ => Err(format!("上传到 HTTP 端点失败（HTTP {status}）")),
      }
    }
    CloudSyncProvider::Cloudflare => {
      let (_, _, slot_url) =
        normalize_cloudflare_slot_target(&cfg.url, &cfg.slot_id, &cfg.auth_token)?;
      let mut headers = HashMap::new();
      headers.insert(
        "Content-Type".to_string(),
        "application/json; charset=utf-8".to_string(),
      );
      headers.insert("X-Sync-Token".to_string(), cfg.auth_token.trim().to_string());
      let (status, body) =
        cloud_http_request(app, "PUT", &slot_url, headers, Some(encrypted_json), false).await?;
      match status {
        200..=299 => Ok((slot_url, None)),
        401 | 403 => Err("Cloudflare 槽位访问口令不匹配（401/403）".to_string()),
        413 => Err("同步包超过 Cloudflare Worker 大小上限".to_string()),
        _ => Err(format!("上传到 Cloudflare 槽位失败（HTTP {status}）：{body}")),
      }
    }
    CloudSyncProvider::GithubGist => {
      let tok = cfg.auth_token.trim();
      if tok.is_empty() {
        return Err("请填写 GitHub Token（需具备 gist 权限）".to_string());
      }
      let filename = normalize_github_gist_filename(cfg.filename.as_deref())?;
      let mut headers = build_github_headers(tok);
      headers.insert(
        "Content-Type".to_string(),
        "application/json; charset=utf-8".to_string(),
      );
      let gist_id_opt = normalize_github_gist_id(&cfg.gist_id)?;
      // Direct JSON build: a Value tree would copy the envelope.
      let files_json = format!(
        "{{{}:{{\"content\":{}}}}}",
        serde_json::to_string(&filename).unwrap_or_else(|_| "\"maam-sync.maam\"".to_string()),
        serde_json::to_string(&encrypted_json)
          .map_err(|e| format!("编码 Gist 请求失败: {e}"))?
      );
      drop(encrypted_json);
      let (method, api_url, body_json) = if let Some(ref gid) = gist_id_opt {
        (
          "PATCH",
          format!("https://api.github.com/gists/{gid}"),
          format!("{{\"files\":{files_json}}}"),
        )
      } else {
        (
          "POST",
          "https://api.github.com/gists".to_string(),
          format!(
            "{{\"description\":\"Smart Organization Engine Encrypted Cloud Sync Vault (AES-256-GCM)\",\"public\":false,\"files\":{files_json}}}"
          ),
        )
      };
      let (status, resp_body) =
        cloud_http_request(app, method, &api_url, headers, Some(body_json), false).await?;
      match status {
        200..=299 => {
          let parsed: GithubGistApiResp = serde_json::from_str(&resp_body)
            .map_err(|_| "解析 GitHub Gist 上传结果失败".to_string())?;
          let remote = parsed
            .html_url
            .unwrap_or_else(|| format!("https://gist.github.com/{}", parsed.id));
          Ok((remote, Some(parsed.id)))
        }
        401 | 403 => Err("GitHub 认证失败或缺少 gist 权限（401/403）".to_string()),
        404 => Err("找不到指定的 Gist ID（404），请清空 Gist ID 以重新自动创建私有 Gist".to_string()),
        _ => Err(format!("上传到 GitHub Gist 失败（HTTP {status}）")),
      }
    }
    CloudSyncProvider::SelfHosted => {
      let clean_base = crate::self_hosted_sync::push_snapshot(
        app,
        &cfg.url,
        &cfg.auth_token,
        &encrypted_json,
        expected_revision,
      )
      .await?;
      Ok((format!("{clean_base}/v1/snapshot"), None))
    }
  }
}

fn extract_github_gist_raw_or_content(
  body: &str,
  filename: &str,
) -> Result<(Option<String>, Option<String>), String> {
  let parsed: GithubGistApiResp =
    serde_json::from_str(body).map_err(|_| "解析 GitHub Gist 响应失败".to_string())?;
  let entry = parsed
    .files
    .get(filename)
    .and_then(|v| v.as_ref())
    .ok_or_else(|| format!("GitHub Gist 中尚无文件 {filename}，请先在源设备上传"))?;
  if !entry.truncated {
    if let Some(ref content) = entry.content {
      let trimmed = content.trim();
      if !trimmed.is_empty() {
        return Ok((Some(trimmed.to_string()), None));
      }
    }
  }
  if let Some(ref raw_url) = entry.raw_url {
    return Ok((None, Some(raw_url.clone())));
  }
  Err("GitHub Gist 同步文件内容为空".to_string())
}

pub fn validate_github_gist_raw_url(raw_url: &str) -> Result<String, String> {
  let trimmed = raw_url.trim();
  let parsed = Url::parse(trimmed).map_err(|_| "GitHub Gist raw_url 格式无效".to_string())?;
  if !parsed.scheme().eq_ignore_ascii_case("https") {
    return Err("GitHub Gist raw_url 仅允许 HTTPS".to_string());
  }
  let host = parsed
    .host_str()
    .map(str::trim)
    .unwrap_or("")
    .to_ascii_lowercase();
  if host != "gist.githubusercontent.com" && host != "raw.githubusercontent.com" {
    return Err("GitHub Gist raw_url 域名不在白名单内".to_string());
  }
  Ok(parsed.as_str().to_string())
}

/// Returns (encrypted bundle, self-hosted snapshot revision if the
/// provider reports one).
pub async fn download_cloud_sync_bundle(
  app: &tauri::AppHandle,
  cfg: &CloudSyncRequestConfig,
) -> Result<(String, Option<u64>), String> {
  match cfg.provider {
    CloudSyncProvider::Webdav => Ok((
      download_webdav_bundle(
        app,
        &cfg.url,
        &cfg.username,
        &cfg.password,
        cfg.filename.as_deref(),
      )
      .await?,
      None,
    )),
    CloudSyncProvider::Http => {
      let clean_url = normalize_http_sync_url(&cfg.url, "HTTP 同步端点")?;
      let mut headers = HashMap::new();
      if let Some((k, v)) = normalize_auth_header_pair(&cfg.auth_header_name, &cfg.auth_token)? {
        headers.insert(k, v);
      }
      let (status, body) = cloud_http_request(app, "GET", &clean_url, headers, None, false).await?;
      match status {
        200..=299 => {
          let trimmed = body.trim().to_string();
          if trimmed.is_empty() {
            return Err("远端 HTTP 备份内容为空".to_string());
          }
          if trimmed.len() > MAX_SYNC_BODY_BYTES {
            return Err("远端 HTTP 备份体积超出限制".to_string());
          }
          Ok((trimmed, None))
        }
        401 | 403 => Err("HTTP 端点认证失败（401/403）".to_string()),
        404 => Err("远端尚无备份文件（404）".to_string()),
        _ => Err(format!("从 HTTP 端点拉取失败（HTTP {status}）")),
      }
    }
    CloudSyncProvider::Cloudflare => {
      let (_, _, slot_url) =
        normalize_cloudflare_slot_target(&cfg.url, &cfg.slot_id, &cfg.auth_token)?;
      let mut headers = HashMap::new();
      headers.insert("X-Sync-Token".to_string(), cfg.auth_token.trim().to_string());
      let (status, body) = cloud_http_request(app, "GET", &slot_url, headers, None, false).await?;
      match status {
        200..=299 => {
          let trimmed = body.trim().to_string();
          if trimmed.is_empty() {
            return Err("Cloudflare 槽位内容为空".to_string());
          }
          if trimmed.len() > MAX_SYNC_BODY_BYTES {
            return Err("Cloudflare 槽位体积超出限制".to_string());
          }
          Ok((trimmed, None))
        }
        401 | 403 => Err("Cloudflare 槽位访问口令不匹配（401/403）".to_string()),
        404 => Err("Cloudflare 槽位尚无备份文件（404）".to_string()),
        _ => Err(format!("从 Cloudflare 槽位拉取失败（HTTP {status}）")),
      }
    }
    CloudSyncProvider::GithubGist => {
      let tok = cfg.auth_token.trim();
      if tok.is_empty() {
        return Err("请填写 GitHub Token".to_string());
      }
      let filename = normalize_github_gist_filename(cfg.filename.as_deref())?;
      let gid = normalize_github_gist_id(&cfg.gist_id)?
        .ok_or_else(|| "尚未绑定 GitHub Gist ID，请先在源设备上传或填写 Gist ID".to_string())?;
      let api_url = format!("https://api.github.com/gists/{gid}");
      let headers = build_github_headers(tok);
      let (status, body) = cloud_http_request(app, "GET", &api_url, headers, None, false).await?;
      match status {
        200..=299 => {
          let (content_opt, raw_url_opt) = extract_github_gist_raw_or_content(&body, &filename)?;
          let text = if let Some(c) = content_opt {
            c
          } else if let Some(raw_url) = raw_url_opt {
            let safe_raw_url = validate_github_gist_raw_url(&raw_url)?;
            let mut raw_headers = HashMap::new();
            raw_headers.insert(
              "User-Agent".to_string(),
              "MultiAgentAccountManager/0.5".to_string(),
            );
            let (raw_st, raw_body) =
              cloud_http_request(app, "GET", &safe_raw_url, raw_headers, None, true).await?;
            if !(200..300).contains(&raw_st) {
              return Err(format!("读取 GitHub Gist 原文失败（HTTP {raw_st}）"));
            }
            raw_body.trim().to_string()
          } else {
            return Err("GitHub Gist 文件内容不可用".to_string());
          };
          if text.is_empty() {
            return Err("GitHub Gist 备份文件为空".to_string());
          }
          if text.len() > MAX_SYNC_BODY_BYTES {
            return Err("GitHub Gist 备份体积超出限制".to_string());
          }
          Ok((text, None))
        }
        401 | 403 => Err("GitHub Token 无效或无权读取该 Gist（401/403）".to_string()),
        404 => Err("找不到指定的 GitHub Gist（404）".to_string()),
        _ => Err(format!("从 GitHub Gist 拉取失败（HTTP {status}）")),
      }
    }
    CloudSyncProvider::SelfHosted => {
      crate::self_hosted_sync::pull_snapshot(app, &cfg.url, &cfg.auth_token).await
    }
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavTestResult {
  pub ok: bool,
  pub remote_url: String,
  pub file_exists: bool,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavPushResult {
  pub remote_url: String,
  pub account_count: usize,
  pub cookie_account_count: usize,
  pub size_bytes: usize,
}

fn is_local_or_private_host(host: &str) -> bool {
  let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
  let lower = clean.to_ascii_lowercase();
  if lower == "localhost" || lower.ends_with(".local") {
    return true;
  }
  if let Ok(ip) = lower.parse::<IpAddr>() {
    return match ip {
      IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
      IpAddr::V6(v6) => v6.is_loopback(),
    };
  }
  false
}

pub fn normalize_webdav_target(
  raw_url: &str,
  raw_filename: Option<&str>,
) -> Result<(String, String, String), String> {
  let trimmed_url = raw_url.trim();
  if trimmed_url.is_empty() {
    return Err("请填写 WebDAV 服务地址（如 https://dav.jianguoyun.com/dav/）".to_string());
  }
  let mut parsed = Url::parse(trimmed_url).map_err(|_| "WebDAV 服务地址格式无效".to_string())?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  let host = parsed
    .host_str()
    .map(str::trim)
    .filter(|h| !h.is_empty())
    .ok_or_else(|| "WebDAV 服务地址缺少域名或主机".to_string())?
    .to_string();
  let allow_http = scheme == "http" && is_local_or_private_host(&host);
  if scheme != "https" && !allow_http {
    return Err("公网 WebDAV 仅允许使用 HTTPS 地址".to_string());
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("请将 WebDAV 用户名和密码填写到下方专用输入框，不要写在 URL 中".to_string());
  }
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return Err("WebDAV 地址不应包含查询参数或片段".to_string());
  }

  let raw_file = raw_filename.unwrap_or("").trim();
  let mut clean_filename = if raw_file.is_empty() {
    "maam-sync.maam".to_string()
  } else {
    raw_file.trim_matches('/').to_string()
  };
  let parts: Vec<&str> = clean_filename.split('/').collect();
  if parts.is_empty() || parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
    return Err("WebDAV 同步文件名格式无效".to_string());
  }
  clean_filename = parts.join("/");

  let path_str = parsed.path().trim_end_matches('/').to_string();
  if path_str.to_ascii_lowercase().ends_with(".maam")
    && (raw_file.is_empty() || raw_file.eq_ignore_ascii_case("maam-sync.maam"))
  {
    if let Some((parent, leaf)) = path_str.rsplit_once('/') {
      parsed.set_path(&format!("{}/", parent));
      clean_filename = leaf.to_string();
    }
  } else {
    let dir_path = if path_str.is_empty() {
      "/".to_string()
    } else {
      format!("{path_str}/")
    };
    parsed.set_path(&dir_path);
  }

  let base_dir_url = parsed.as_str().to_string();
  let full_url = parsed
    .join(&clean_filename)
    .map_err(|_| "拼接 WebDAV 文件地址失败".to_string())?
    .to_string();
  Ok((base_dir_url, clean_filename, full_url))
}

fn build_webdav_headers(
  username: &str,
  password: &str,
  content_type: Option<&str>,
) -> HashMap<String, String> {
  let mut headers = HashMap::new();
  if !username.trim().is_empty() || !password.is_empty() {
    let creds = format!("{}:{}", username.trim(), password);
    headers.insert("Authorization".to_string(), format!("Basic {}", B64.encode(creds)));
  }
  if let Some(ct) = content_type {
    headers.insert("Content-Type".to_string(), ct.to_string());
  }
  headers
}

async fn webdav_http_request(
  app: &tauri::AppHandle,
  method: &str,
  url: &str,
  headers: HashMap<String, String>,
  body: Option<String>,
) -> Result<(u16, String), String> {
  #[cfg(desktop)]
  {
    let _ = app;
    let client = crate::platform::new_reqwest_client_builder()
      .user_agent("MultiAgentAccountManager/0.2")
      .redirect(reqwest::redirect::Policy::none())
      .connect_timeout(Duration::from_secs(15))
      .timeout(Duration::from_secs(180))
      .build()
      .map_err(|e| format!("初始化 WebDAV 请求失败: {e}"))?;
    let http_method = reqwest::Method::from_bytes(method.as_bytes())
      .map_err(|_| "不支持的 HTTP 方法".to_string())?;
    let mut req = client.request(http_method, url);
    for (k, v) in headers {
      req = req.header(&k, v);
    }
    if let Some(payload) = body {
      req = req.body(payload);
    }
    let resp = req
      .send()
      .await
      .map_err(|e| format!("连接 WebDAV 服务失败: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
      .text()
      .await
      .map_err(|e| format!("读取 WebDAV 响应失败: {e}"))?;
    Ok((status, text))
  }
  #[cfg(mobile)]
  {
    let resp = crate::platform::mobile::http_request(app, method, url, headers, body).await?;
    Ok((resp.status, resp.body))
  }
}

pub async fn test_webdav_connection(
  app: &tauri::AppHandle,
  raw_url: &str,
  username: &str,
  password: &str,
  raw_filename: Option<&str>,
) -> Result<WebDavTestResult, String> {
  let (base_dir_url, _, full_url) = normalize_webdav_target(raw_url, raw_filename)?;
  let headers = build_webdav_headers(username, password, None);
  #[cfg(not(target_os = "android"))]
  let status = {
    let mut propfind_headers = headers.clone();
    propfind_headers.insert("Depth".to_string(), "0".to_string());
    let (st, _) =
      webdav_http_request(app, "PROPFIND", &base_dir_url, propfind_headers, None).await?;
    if st == 405 || st == 501 {
      let (opt_st, _) =
        webdav_http_request(app, "OPTIONS", &base_dir_url, headers.clone(), None).await?;
      if opt_st == 405 {
        webdav_http_request(app, "HEAD", &base_dir_url, headers.clone(), None).await?.0
      } else {
        opt_st
      }
    } else {
      st
    }
  };
  #[cfg(target_os = "android")]
  let status = {
    let (opt_st, _) =
      webdav_http_request(app, "OPTIONS", &base_dir_url, headers.clone(), None).await?;
    if opt_st == 405 {
      webdav_http_request(app, "HEAD", &base_dir_url, headers.clone(), None).await?.0
    } else {
      opt_st
    }
  };
  if status == 401 || status == 403 {
    return Err("WebDAV 认证失败，请检查账号或应用密码".to_string());
  }
  if status == 404 {
    return Err("WebDAV 目录不存在（HTTP 404），请确认路径已在网盘中创建".to_string());
  }
  if !(200..300).contains(&status) {
    return Err(format!("WebDAV 服务异常（HTTP {status}）"));
  }
  let (head_status, _) = webdav_http_request(app, "HEAD", &full_url, headers, None).await?;
  if head_status == 401 {
    return Err("WebDAV 认证失败，请检查账号或应用密码".to_string());
  }
  if head_status == 403 {
    return Err("WebDAV 目标目录无访问权限（HTTP 403），如使用坚果云请指定子目录（例如 /dav/smart-organization-engine/）".to_string());
  }
  let file_exists = (200..300).contains(&head_status);
  let message = if file_exists {
    "WebDAV 连接成功，已检测到远端同步备份文件".to_string()
  } else {
    "WebDAV 连接成功（远端尚无备份文件，可点击上传创建）".to_string()
  };
  Ok(WebDavTestResult {
    ok: true,
    remote_url: full_url,
    file_exists,
    message,
  })
}

pub async fn upload_webdav_bundle(
  app: &tauri::AppHandle,
  raw_url: &str,
  username: &str,
  password: &str,
  raw_filename: Option<&str>,
  encrypted_json: String,
) -> Result<String, String> {
  let (base_dir_url, clean_filename, full_url) = normalize_webdav_target(raw_url, raw_filename)?;
  let headers = build_webdav_headers(username, password, Some("application/json; charset=utf-8"));
  #[cfg_attr(target_os = "android", allow(unused_mut))]
  let (mut status, _) =
    webdav_http_request(app, "PUT", &full_url, headers.clone(), Some(encrypted_json.clone())).await?;
  #[cfg(not(target_os = "android"))]
  if status == 409 || status == 404 {
    let mkcol_headers = build_webdav_headers(username, password, None);
    let _ = webdav_http_request(app, "MKCOL", &base_dir_url, mkcol_headers.clone(), None).await;
    if let Some((sub_parent, _)) = clean_filename.rsplit_once('/') {
      if let Ok(base_parsed) = Url::parse(&base_dir_url) {
        if let Ok(sub_url) = base_parsed.join(&format!("{sub_parent}/")) {
          let _ = webdav_http_request(app, "MKCOL", sub_url.as_str(), mkcol_headers, None).await;
        }
      }
    }
    (status, _) = webdav_http_request(app, "PUT", &full_url, headers, Some(encrypted_json)).await?;
  }
  #[cfg(target_os = "android")]
  let _ = (base_dir_url, clean_filename);
  match status {
    200..=299 => Ok(full_url),
    401 | 403 => Err("WebDAV 认证失败，请检查账号或应用密码".to_string()),
    404 | 409 => Err(format!(
      "远端目录不存在（HTTP {status}），请先在 WebDAV 网盘中创建对应目录"
    )),
    _ => Err(format!("上传到 WebDAV 失败（HTTP {status}）")),
  }
}

pub async fn download_webdav_bundle(
  app: &tauri::AppHandle,
  raw_url: &str,
  username: &str,
  password: &str,
  raw_filename: Option<&str>,
) -> Result<String, String> {
  let (_, _, full_url) = normalize_webdav_target(raw_url, raw_filename)?;
  let headers = build_webdav_headers(username, password, None);
  let (status, body) = webdav_http_request(app, "GET", &full_url, headers, None).await?;
  match status {
    200..=299 => {
      let trimmed = body.trim().to_string();
      if trimmed.is_empty() {
        return Err("远端 WebDAV 备份文件为空".to_string());
      }
      if trimmed.len() > MAX_SYNC_BODY_BYTES {
        return Err("远端 WebDAV 备份文件体积超出限制".to_string());
      }
      Ok(trimmed)
    }
    401 | 403 => Err("WebDAV 认证失败，请检查账号或应用密码".to_string()),
    404 => Err("远端尚无备份文件，请先在源设备点击「加密上传到 WebDAV」".to_string()),
    _ => Err(format!("从 WebDAV 拉取失败（HTTP {status}）")),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::providers::ProviderId;
  use crate::storage::{AccountRecord, AuthState};

  #[test]
  fn encrypt_decrypt_roundtrip_and_wrong_passphrase() {
    let mut cookies = BTreeMap::new();
    cookies.insert(
      "muse:11111111-1111-4111-8111-111111111111".to_string(),
      vec![ImportedCookieSpec {
        name: "sid".to_string(),
        value: "secret-val".to_string(),
        domain: ".muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("lax".to_string()),
        max_age_secs: Some(3600),
      }],
    );
    let payload = SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: 1700000000000,
      source_platform: "macos".to_string(),
      accounts: vec![AccountRecord {
        provider_id: ProviderId::muse(),
        uuid: "11111111-1111-4111-8111-111111111111".to_string(),
        alias: "work@example.com".to_string(),
        created_at_ms: 1700000000000,
        auto_alias: false,
        proxy_url: None,
        proxy_via_relay: false,
        proxy_pool_id: None,
        proxy_pool_node_id: None,
        proxy_session_nonce: None,
        timezone: Some("America/New_York".to_string()),
        avatar_url: None,
        custom_avatar_url: Some(
          "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII="
            .to_string(),
        ),
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
        auth_state: AuthState::Authenticated,
        auth_updated_at_ms: 0,
        cookie_expires_at_ms: None,
        cookie_session_only: false,
        lightweight_chat: false,
        cue_agents: Vec::new(),
        active_cue_agent_uid: None,
        cue_agents_updated_at_ms: 0,
        last_session_verified_at_ms: 0,
        last_auth_event: String::new(),
        keepalive_pinned: false,
        last_egress_ip: String::new(),
        synced_cookie_hash: String::new(),
        bound_identity_email: None,
        bound_auth_user: None,
        identity_mismatch: false,
        profile_updated_at_ms: 0,
        mode_updated_at_ms: 0,
      }],
      account_cookies: cookies,
      dot_oauth_credentials: BTreeMap::new(),
      group_chats: Vec::new(),
      deleted_group_chats: Vec::new(),
      deleted_accounts: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      prompt_templates_updated_at_ms: 0,
      filtered_group_members: Vec::new(),
      notes: Vec::new(),
      proxy_pools: vec![ProxyPool {
        id: "pool-socks5-test".to_string(),
        name: "Socks5 Pool".to_string(),
        proxies: vec!["socks5://127.0.0.1:1080".to_string()],
        timezone: Some("America/New_York".to_string()),
        subscription_url: None,
        node_filter: None,
        subscription_nodes: Vec::new(),
        subscription_updated_at_ms: None,
        bypass_tun: true,
        dynamic_rotating: false,
        updated_at_ms: 1700000000000,
      }],
      provider_order: Vec::new(),
      app_config: Some(SyncAppConfigBundle {
        computer_use: Some(ComputerUseSettings {
          enabled: true,
          local_brain_agent_keys: vec!["muse:11111111-1111-4111-8111-111111111111".to_string()],
          ..ComputerUseSettings::default()
        }),
        mcp_servers: vec![McpServerConfig {
          id: "mcp-1".to_string(),
          name: "Test MCP".to_string(),
          enabled: true,
          transport: crate::storage::McpTransportKind::Stdio,
          command: "npx".to_string(),
          args: vec!["-y".to_string(), "test-mcp".to_string()],
          url: String::new(),
          bearer_token: String::new(),
        }],
        local_gateway: Some(LocalGatewayConfig {
          enabled: true,
          port: 19735,
          allow_lan: false,
          api_key: "gw-test".to_string(),
          pools: Vec::new(),
        }),
        preferences: Some(SyncAppPreferences {
          prevent_sleep: Some(true),
          ui_zoom_percent: Some(110),
          ..SyncAppPreferences::default()
        }),
        ..SyncAppConfigBundle::default()
      }),
      bundle_kind: None,
    };

    let encrypted = encrypt_sync_bundle(&payload, "pass1234").expect("encrypt ok");
    let err = decrypt_sync_bundle(&encrypted, "wrong999").unwrap_err();
    assert!(err.contains("口令错误"));
    let dec = decrypt_sync_bundle(&encrypted, "pass1234").expect("decrypt ok");
    assert_eq!(dec.accounts.len(), 1);
    assert_eq!(dec.accounts[0].alias, "work@example.com");
    assert!(dec.accounts[0]
      .custom_avatar_url
      .as_deref()
      .is_some_and(|s| s.starts_with("data:image/png;base64,")));
    assert_eq!(dec.proxy_pools.len(), 1);
    assert_eq!(dec.proxy_pools[0].proxies, vec!["socks5://127.0.0.1:1080".to_string()]);
    assert_eq!(dec.proxy_pools[0].updated_at_ms, 1700000000000);
    assert_eq!(
      dec.account_cookies["muse:11111111-1111-4111-8111-111111111111"][0].value,
      "secret-val"
    );
    let cfg = dec.app_config.as_ref().expect("app_config present");
    assert!(cfg.computer_use.as_ref().is_some_and(|cu| cu.enabled && cu.local_brain_agent_keys.len() == 1));
    assert_eq!(cfg.mcp_servers.len(), 1);
    assert_eq!(cfg.mcp_servers[0].name, "Test MCP");
    assert!(cfg.local_gateway.as_ref().is_some_and(|gw| gw.enabled && gw.port == 19735));
    assert_eq!(cfg.preferences.as_ref().and_then(|p| p.ui_zoom_percent), Some(110));

    let mut legacy_payload = dec;
    legacy_payload.app_config = None;
    let legacy_enc = encrypt_sync_bundle(&legacy_payload, "pass1234").expect("legacy encrypt");
    let legacy_dec = decrypt_sync_bundle(&legacy_enc, "pass1234").expect("legacy decrypt");
    assert!(legacy_dec.app_config.is_none());
  }

  #[test]
  fn parse_lan_target_supports_sync_uri_and_rejects_public_ip() {
    let (ip, port, pass) =
      parse_lan_target("maam-sync://192.168.1.25:54321#123456", "").expect("parse uri");
    assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 25));
    assert_eq!(port, 54321);
    assert_eq!(pass, "123456");

    let err = parse_lan_target("8.8.8.8:8080", "123456").unwrap_err();
    assert!(err.contains("内网"));
  }

  #[test]
  fn normalize_http_and_cloudflare_and_gist_validation() {
    let s3_url = "https://bucket.example.com/sync/vault.maam?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc";
    assert_eq!(
      normalize_http_sync_url(s3_url, "HTTP 同步端点").unwrap(),
      s3_url
    );
    assert!(normalize_http_sync_url("http://8.8.8.8/vault.maam", "HTTP 同步端点").is_err());
    assert!(normalize_http_sync_url("http://192.168.1.20:8080/vault.maam", "HTTP 同步端点").is_ok());

    let (header_k, header_v) = normalize_auth_header_pair("", "my-secret-token").unwrap().unwrap();
    assert_eq!(header_k, "Authorization");
    assert_eq!(header_v, "Bearer my-secret-token");

    let (_, slot, cf_url) =
      normalize_cloudflare_slot_target("https://sync.example.workers.dev/", "work_mbp", "12345678")
        .unwrap();
    assert_eq!(slot, "work_mbp");
    assert_eq!(cf_url, "https://sync.example.workers.dev/v1/cloud/work_mbp");
    assert!(normalize_cloudflare_slot_target("https://sync.example.workers.dev", "bad/slot", "12345678").is_err());

    assert_eq!(
      normalize_github_gist_id("https://gist.github.com/ldjx7/0123456789abcdef0123456789abcdef")
        .unwrap()
        .as_deref(),
      Some("0123456789abcdef0123456789abcdef")
    );
  }

  #[test]
  fn extract_github_gist_handles_inline_and_truncated() {
    let inline_json = r#"{
      "id": "abc12345",
      "files": {
        "maam-sync.maam": {
          "content": "{\"magic\":\"MAAM_SYNC\"}",
          "truncated": false,
          "raw_url": "https://gist.githubusercontent.com/u/abc12345/raw/maam-sync.maam"
        }
      }
    }"#;
    let (c1, r1) = extract_github_gist_raw_or_content(inline_json, "maam-sync.maam").unwrap();
    assert!(c1.unwrap().contains("MAAM_SYNC"));
    assert!(r1.is_none());

    let trunc_json = r#"{
      "id": "abc12345",
      "files": {
        "maam-sync.maam": {
          "content": "partial",
          "truncated": true,
          "raw_url": "https://gist.githubusercontent.com/u/abc12345/raw/maam-sync.maam"
        }
      }
    }"#;
    let (c2, r2) = extract_github_gist_raw_or_content(trunc_json, "maam-sync.maam").unwrap();
    assert!(c2.is_none());
    assert_eq!(
      r2.as_deref(),
      Some("https://gist.githubusercontent.com/u/abc12345/raw/maam-sync.maam")
    );
  }

  #[test]
  fn cloud_sync_config_uri_roundtrip() {
    let payload = CloudSyncSharePayload {
      v: 1,
      provider: CloudSyncProvider::Cloudflare,
      url: "https://my-sync.example.workers.dev".to_string(),
      username: String::new(),
      password: String::new(),
      filename: "maam-sync.maam".to_string(),
      auth_header_name: String::new(),
      auth_token: "slot-token-9988".to_string(),
      gist_id: String::new(),
      slot_id: "mac-mini".to_string(),
      sync_passphrase: "my-e2ee-passphrase".to_string(),
      auto_sync_enabled: true,
      auto_pull_on_startup: true,
      auto_push_on_auth: true,
      auto_pull_on_resume: true,
      auto_push_interval_mins: 5,
      auto_include_proxy: false,
      sync_realtime_enabled: true,
    };
    let qr = encode_cloud_sync_config_uri(&payload).expect("encode cfg");
    assert!(is_cloud_sync_config_uri(&qr.config_uri));
    assert!(qr.qr_svg.contains("<svg"));
    let decoded = decode_cloud_sync_config_uri(&qr.config_uri).expect("decode cfg");
    assert_eq!(decoded.provider, CloudSyncProvider::Cloudflare);
    assert_eq!(decoded.slot_id, "mac-mini");
    assert_eq!(decoded.auth_token, "slot-token-9988");
    assert_eq!(decoded.sync_passphrase, "my-e2ee-passphrase");

    let mut gist_payload = payload.clone();
    gist_payload.provider = CloudSyncProvider::GithubGist;
    gist_payload.url = String::new();
    gist_payload.auth_token = "ghp_test_token_123456".to_string();
    gist_payload.gist_id = String::new();
    assert!(encode_cloud_sync_config_uri(&gist_payload).is_err());

    gist_payload.gist_id = "0123456789abcdef".to_string();
    let gist_qr = encode_cloud_sync_config_uri(&gist_payload).expect("encode gist cfg");
    let gist_decoded = decode_cloud_sync_config_uri(&gist_qr.config_uri).expect("decode gist cfg");
    assert_eq!(gist_decoded.provider, CloudSyncProvider::GithubGist);
    assert_eq!(gist_decoded.gist_id, "0123456789abcdef");
  }

  #[test]
  fn github_gist_raw_url_whitelist_rejects_untrusted_hosts() {
    assert!(validate_github_gist_raw_url(
      "https://gist.githubusercontent.com/u/id/raw/maam-sync.maam"
    )
    .is_ok());
    assert!(validate_github_gist_raw_url(
      "https://raw.githubusercontent.com/u/id/raw/maam-sync.maam"
    )
    .is_ok());
    assert!(validate_github_gist_raw_url("http://gist.githubusercontent.com/a").is_err());
    assert!(validate_github_gist_raw_url("https://evil.example.com/raw").is_err());
  }

  fn payload_with_note(content: String) -> SyncBundlePayload {
    serde_json::from_value(serde_json::json!({
      "schemaVersion": 1,
      "exportedAtMs": 1700000000000u64,
      "sourcePlatform": "android",
      "accounts": [],
      "groupChats": [],
      "externalAgents": [],
      "cueDirectChats": [],
      "customProviders": [],
      "promptTemplates": [],
      "notes": [{
        "id": "n1", "title": "big", "content": content,
        "tags": [], "pinned": false,
        "createdAtMs": 1, "updatedAtMs": 2
      }]
    }))
    .expect("payload json")
  }

  #[test]
  fn small_snapshot_stays_v1_without_compression_field() {
    let payload = payload_with_note("hello".to_string());
    let enc = encrypt_sync_bundle(&payload, "pass1234").expect("encrypt");
    let env: serde_json::Value = serde_json::from_str(&enc).unwrap();
    assert_eq!(env["version"], 1);
    assert!(env.get("compression").is_none(), "v1 wire format unchanged");
    let dec = decrypt_sync_bundle(&enc, "pass1234").expect("decrypt v1");
    assert_eq!(dec.notes[0].content, "hello");
  }

  #[test]
  fn oversize_snapshot_writes_v2_gzip_and_roundtrips() {
    let content = "同步快照压缩测试 group message task prompt ".repeat(600_000);
    assert!(content.len() > 20 * 1024 * 1024);
    let payload = payload_with_note(content.clone());
    let enc = encrypt_sync_bundle(&payload, "pass1234").expect("encrypt");
    let env: serde_json::Value = serde_json::from_str(&enc).unwrap();
    assert_eq!(env["version"], 2);
    assert_eq!(env["compression"], "gzip");
    assert!(
      enc.len() < LEGACY_SYNC_BODY_BYTES,
      "compressed envelope {} must fit legacy cap",
      enc.len()
    );
    validate_sync_snapshot_size(enc.len()).expect("within gate");
    let dec = decrypt_sync_bundle(&enc, "pass1234").expect("decrypt v2");
    assert_eq!(dec.notes[0].content, content);
    assert!(decrypt_sync_bundle(&enc, "wrong999").is_err());
  }

  #[test]
  fn snapshot_size_gate_and_warning_thresholds() {
    assert!(sync_snapshot_size_warning(LEGACY_SYNC_BODY_BYTES).is_none());
    let w = sync_snapshot_size_warning(LEGACY_SYNC_BODY_BYTES + 1).unwrap();
    assert!(w.contains("旧版设备"), "{w}");
    assert!(validate_sync_snapshot_size(MAX_SYNC_BODY_BYTES).is_ok());
    let err = validate_sync_snapshot_size(MAX_SYNC_BODY_BYTES + 1).unwrap_err();
    assert!(err.contains("32 MB"), "{err}");
  }

  #[test]
  fn event_writer_stays_v1_and_reader_accepts_v2_gzip() {
    let big = "a".repeat(13_000_000);
    let enc = encrypt_sync_event_json(&big, "pass1234", "scope-t").unwrap();
    let env: serde_json::Value = serde_json::from_str(&enc).unwrap();
    assert_eq!(env["v"], 1);
    assert!(env.get("compression").is_none());
    let dec: String = decrypt_sync_event_json(&enc, "pass1234", "scope-t").unwrap();
    assert_eq!(dec, big);
    let master = cached_event_master_key("pass1234", "scope-t");
    let salt = [3u8; 16];
    let nonce_bytes = [5u8; 12];
    let subkey = derive_event_subkey(&master, &salt).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&subkey).unwrap();
    let gz = gzip_compress(&serde_json::to_vec(&big).unwrap()).unwrap();
    let ct = cipher
      .encrypt(Nonce::from_slice(&nonce_bytes), gz.as_ref())
      .unwrap();
    let v2 = serde_json::to_string(&EncryptedEventEnvelope {
      v: 2,
      cipher: "aes-256-gcm".to_string(),
      salt_b64: B64.encode(salt),
      nonce_b64: B64.encode(nonce_bytes),
      ciphertext_b64: B64.encode(ct),
      compression: Some("gzip".to_string()),
    })
    .unwrap();
    let dec2: String = decrypt_sync_event_json(&v2, "pass1234", "scope-t").unwrap();
    assert_eq!(dec2, big);
  }

  #[test]
  fn blob_writer_stays_v1_and_reader_accepts_v2_gzip() {
    let raw = b"fake-png-bytes".repeat(1000);
    let (_sha, env_json) =
      encrypt_sync_blob_envelope(&raw, "pass1234", "scope-t").unwrap();
    let env: serde_json::Value = serde_json::from_str(&env_json).unwrap();
    assert_eq!(env["v"], 1);
    assert!(env.get("compression").is_none());
    assert_eq!(
      decrypt_sync_blob_envelope(&env_json, "pass1234", "scope-t").unwrap(),
      raw
    );
    let master = cached_event_master_key("pass1234", "scope-t");
    let salt = [7u8; 16];
    let nonce_bytes = [9u8; 12];
    let subkey = derive_event_subkey(&master, &salt).unwrap();
    let cipher = Aes256Gcm::new_from_slice(&subkey).unwrap();
    let gz = gzip_compress(&raw).unwrap();
    let ct = cipher
      .encrypt(Nonce::from_slice(&nonce_bytes), gz.as_ref())
      .unwrap();
    let v2 = serde_json::to_string(&EncryptedEventEnvelope {
      v: 2,
      cipher: "aes-256-gcm".to_string(),
      salt_b64: B64.encode(salt),
      nonce_b64: B64.encode(nonce_bytes),
      ciphertext_b64: B64.encode(ct),
      compression: Some("gzip".to_string()),
    })
    .unwrap();
    assert_eq!(
      decrypt_sync_blob_envelope(&v2, "pass1234", "scope-t").unwrap(),
      raw
    );
  }
  #[test]
  fn dual_split_strips_media_and_enforces_kinds() {
    // Legacy JSON without bundleKind parses as None (full bundle).
    let mut payload = payload_with_note("hello".to_string());
    assert!(payload.bundle_kind.is_none());
    payload.group_chats = serde_json::from_value(serde_json::json!([{
      "id": "g1", "name": "grp", "members": [], "createdAtMs": 1,
      "messages": [{
        "id": "m1", "role": "user", "senderName": "me",
        "content": "看图 data:image/png;base64,iVBORw0KGgo= 完",
        "createdAtMs": 2, "status": "done",
        "media": [{
          "kind": "image",
          "url": "data:image/png;base64,aGVsbG8td29ybGQ=",
          "mimeType": "image/png", "name": "shot.png",
          "localPath": "shot.png", "sizeBytes": 11
        }, {
          "kind": "image", "url": "https://example.com/a.png",
          "name": "remote.png"
        }]
      }],
      "sharedContext": ""
    }]))
    .expect("group json");
    let (mut core, mut large) = split_sync_bundle_payload(payload);
    assert_eq!(core.bundle_kind.as_deref(), Some(BUNDLE_KIND_CORE));
    assert_eq!(large.bundle_kind.as_deref(), Some(BUNDLE_KIND_LARGE));
    assert!(core.group_chats.is_empty() && core.notes.is_empty());
    assert!(large.accounts.is_empty() && large.account_cookies.is_empty());
    let media = &large.group_chats[0].messages[0].media;
    // Embedded bytes stripped, placeholder metadata kept.
    assert!(media[0].url.is_empty());
    assert_eq!(media[0].name.as_deref(), Some("shot.png"));
    assert_eq!(media[0].mime_type.as_deref(), Some("image/png"));
    assert_eq!(media[0].size_bytes, Some(11));
    assert_eq!(
      media[0].content_sha256.as_deref(),
      Some(sha256_hex_bytes(b"hello-world").as_str())
    );
    assert_eq!(media[0].local_path.as_deref(), Some("shot.png"));
    // Remote URL is text and stays.
    assert_eq!(media[1].url, "https://example.com/a.png");
    // Embedded data URL inside message text becomes a note.
    let content = &large.group_chats[0].messages[0].content;
    assert!(!content.contains("data:image"), "{content}");
    assert!(content.contains("未同步"), "{content}");

    // Apply-side enforcement: a poisoned large carrying
    // accounts/cookies and a poisoned core carrying messages
    // are both stripped before merge.
    large.accounts = core.accounts.clone();
    enforce_bundle_kind(&mut large).expect("large enforce");
    assert!(large.accounts.is_empty());
    core.group_chats = large.group_chats.clone();
    enforce_bundle_kind(&mut core).expect("core enforce");
    assert!(core.group_chats.is_empty());
    let mut unknown = payload_with_note("x".to_string());
    unknown.bundle_kind = Some("huge".to_string());
    assert!(enforce_bundle_kind(&mut unknown).is_err());
    // Legacy None is untouched (old snapshots with media read).
    let mut legacy = payload_with_note("x".to_string());
    enforce_bundle_kind(&mut legacy).expect("legacy enforce");
    assert_eq!(legacy.notes.len(), 1);
  }

  #[test]
  fn dual_large_over_32mb_chunk_roundtrip() {
    // >32 MiB of near-incompressible note text: the legacy
    // single envelope could never carry this, the chunked
    // large bundle must round-trip it.
    let mut state = 0x9e3779b97f4a7c15u64;
    let mut content = String::with_capacity(44 * 1024 * 1024);
    const ALPHABET: &[u8] =
      b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
    while content.len() < 44 * 1024 * 1024 {
      state ^= state << 13;
      state ^= state >> 7;
      state ^= state << 17;
      content.push(ALPHABET[(state >> 32) as usize % 64] as char);
    }
    let payload = payload_with_note(content.clone());
    let (core, large) = split_sync_bundle_payload(payload);
    // Core stays tiny and encrypts inside the snapshot cap.
    let core_enc = encrypt_sync_bundle(&core, "pass1234").expect("core encrypt");
    validate_sync_snapshot_size(core_enc.len()).expect("core fits snapshot cap");
    let core_dec = decrypt_sync_bundle(&core_enc, "pass1234").expect("core decrypt");
    assert_eq!(core_dec.bundle_kind.as_deref(), Some(BUNDLE_KIND_CORE));
    assert!(core_dec.notes.is_empty());

    // Large: stream gzip to temp file, chunk at 4 MiB, wrap
    // each chunk in a deterministic encrypted blob envelope
    // (the blob-channel wire form), then reassemble.
    let (gzip_file, total_bytes, gzip_sha256) =
      build_large_gzip_file(&large).expect("build large gzip");
    assert!(
      total_bytes > 32 * 1024 * 1024,
      "gzip total {total_bytes} must exceed the old 32 MiB cap"
    );
    let raw = std::fs::read(&gzip_file.path).expect("read gzip file");
    assert_eq!(raw.len() as u64, total_bytes);
    let mut chunk_sha256s = Vec::new();
    let mut envelope_total: u64 = 0;
    let mut reassembled: Vec<u8> = Vec::new();
    for slice in raw.chunks(LARGE_CHUNK_BYTES) {
      let (sha, envelope) =
        encrypt_sync_blob_envelope(slice, "pass1234", "scope-t").expect("chunk encrypt");
      // HEAD dedup address is the envelope hash, deterministic.
      let (sha2, _) =
        encrypt_sync_blob_envelope(slice, "pass1234", "scope-t").expect("chunk encrypt 2");
      assert_eq!(sha, sha2);
      assert_eq!(sha, sha256_hex_bytes(envelope.as_bytes()));
      let plain =
        decrypt_sync_blob_envelope(&envelope, "pass1234", "scope-t").expect("chunk decrypt");
      assert_eq!(plain, slice);
      reassembled.extend_from_slice(&plain);
      envelope_total += envelope.len() as u64;
      chunk_sha256s.push(sha);
    }
    assert!(
      chunk_sha256s.len() >= 9,
      "expected >=9 chunks, got {}",
      chunk_sha256s.len()
    );
    assert_eq!(reassembled, raw);
    // Server wire shape: totalBytes = chunk envelope size sum,
    // sha256 = whole gzip stream hash.
    let manifest = LargeSnapshotManifest {
      chunk_sha256s,
      total_bytes: envelope_total,
      sha256: gzip_sha256,
      exported_at_ms: large.exported_at_ms,
      revision: None,
    };
    manifest.validate().expect("manifest valid");
    let manifest_json = serde_json::to_string(&manifest).expect("manifest json");
    assert!(manifest_json.contains("\"chunkSha256s\""), "{manifest_json:.120}");
    assert!(manifest_json.contains("\"totalBytes\""));
    let manifest_back: LargeSnapshotManifest =
      serde_json::from_str(&manifest_json).expect("manifest parse");
    assert_eq!(manifest_back.chunk_sha256s.len(), manifest.chunk_sha256s.len());
    let back = read_large_gzip_file(&gzip_file.path, &manifest).expect("read large");
    assert_eq!(back.bundle_kind.as_deref(), Some(BUNDLE_KIND_LARGE));
    assert_eq!(back.notes[0].content, content);
    // Oversize manifest is rejected by the 1 GiB cap.
    let mut oversize = manifest.clone();
    oversize.total_bytes = MAX_LARGE_TOTAL_BYTES + 1;
    assert!(oversize.validate().is_err());
    // Chunk-count cap.
    let mut too_many = manifest.clone();
    too_many.chunk_sha256s = vec!["b".repeat(64); MAX_LARGE_CHUNKS + 1];
    assert!(too_many.validate().is_err());
  }

}
