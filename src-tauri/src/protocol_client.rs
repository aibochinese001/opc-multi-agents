use crate::storage::GroupMediaAttachment;
use base64::Engine as _;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[cfg(target_os = "windows")]
pub const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";
#[cfg(not(target_os = "windows"))]
pub const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

static PROTOCOL_CLIENT_CACHE: OnceLock<Mutex<HashMap<(String, u64), reqwest::Client>>> = OnceLock::new();

pub type SubmissionCheckpoint<'a, Receipt> =
  &'a (dyn Fn(Receipt) -> futures_util::future::BoxFuture<'a, Result<(), String>> + Send + Sync);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectUploadAttachment {
  pub name: String,
  pub mime_type: String,
  #[serde(default)]
  pub data_base64: String,
  #[serde(default)]
  pub size: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub local_path: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub extracted_text: Option<String>,
}

#[derive(Debug)]
pub enum ProtocolOutcome<T> {
  Ok(T),
  NeedsAuth(String),
  NeedsApproval {
    partial_text: String,
    thread_url: Option<String>,
    approval: crate::storage::DirectApprovalRequest,
  },
  FallbackWebView(String),
}

#[derive(Debug, Clone)]
pub struct ProtocolReply {
  pub text: String,
  pub media: Vec<GroupMediaAttachment>,
  pub thread_url: Option<String>,
}

pub fn build_fresh_protocol_http_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  build_fresh_protocol_http_client_inner(proxy_url, timeout_secs, false, false)
}

/// Same protocol client construction (proxy resolution, DNS,
/// connection pool) with redirects disabled, for callers that
/// classify the redirect Location themselves.
pub fn build_protocol_http_client_no_redirect(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  build_fresh_protocol_http_client_inner(proxy_url, timeout_secs, false, true)
}

/// Fresh client pinned to HTTP/1.1, for retrying a request whose HTTP/2
/// connection was reset by the upstream (seen as a bare
/// "error sending request" from reqwest). Identical to the first
/// attempt in proxy, DNS resolution, timeouts and pool settings:
/// ALPN/HTTP version is the single changed variable, so a retry
/// result actually proves or disproves the HTTP/2-reset theory.
/// (An earlier version also swapped in FakeIpAwareDnsResolver for
/// the retry only, confounding the two variables.)
pub fn build_fresh_protocol_http_client_http1(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  build_fresh_protocol_http_client_inner(proxy_url, timeout_secs, true, false)
}

/// HTTP/1.1-pinned variant of the no-redirect client, for
/// StreamGenerate downgrade retries (redirects stay classified
/// by the caller, exactly as on the first attempt).
pub fn build_fresh_protocol_http_client_http1_no_redirect(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  build_fresh_protocol_http_client_inner(proxy_url, timeout_secs, true, true)
}

/// ALPN offer for a protocol client. Split out so the downgrade
/// offer is unit-testable off Android, where the preconfigured
/// rustls config that consumes it does not exist.
fn protocol_client_alpn(http1_only: bool) -> &'static [&'static str] {
  if http1_only {
    crate::platform::REQWEST_ALPN_HTTP1_ONLY
  } else {
    crate::platform::REQWEST_ALPN_DEFAULT
  }
}

fn build_fresh_protocol_http_client_inner(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
  http1_only: bool,
  no_redirect: bool,
) -> Result<reqwest::Client, String> {
  let is_dynamic = proxy_url.is_some_and(crate::proxy_bridge::is_dynamic_rotating_proxy);
  // Both halves are required: the ALPN list is what Android's
  // preconfigured rustls actually negotiates (http1_only() alone
  // is a fake downgrade there), while http1_only() is what
  // desktop native-tls / iOS managed rustls honor.
  let mut builder =
    crate::platform::new_reqwest_client_builder_with_alpn(protocol_client_alpn(http1_only))
      .user_agent(CHROME_UA)
      .connect_timeout(Duration::from_secs(10))
      .timeout(Duration::from_secs(timeout_secs));
  if http1_only {
    builder = builder.http1_only();
  }
  if no_redirect {
    builder = builder.redirect(reqwest::redirect::Policy::none());
  }
  if is_dynamic {
    builder = builder.pool_max_idle_per_host(0);
  } else {
    builder = builder
      .pool_idle_timeout(Duration::from_secs(30))
      .pool_max_idle_per_host(4)
      .tcp_keepalive(Duration::from_secs(30));
  }

  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)
      .map_err(|e| strip_url_tokens(&e))?;
    let proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造协议代理失败: {}", format_reqwest_error_owned(e)))?;
    builder = builder.proxy(proxy);
  }

  builder
    .build()
    .map_err(|e| format!("初始化协议 HTTP 客户端失败: {}", format_reqwest_error_owned(e)))
}

pub fn evict_protocol_http_client(proxy_url: Option<&url::Url>) {
  let Some(upstream) = proxy_url else {
    return;
  };
  let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream).ok();
  if let Some(cache) = PROTOCOL_CLIENT_CACHE.get() {
    if let Ok(mut guard) = cache.lock() {
      guard.retain(|(k, _), _| {
        k != upstream.as_str() && effective.as_ref().is_none_or(|e| k != e.as_str())
      });
    }
  }
}

pub fn classify_transport_hint(chain: &str, is_timeout: bool, is_connect: bool) -> Option<&'static str> {
  let lower = chain.to_ascii_lowercase();
  if lower.contains("503") || lower.contains("tunnel") {
    Some("代理隧道不可用，请检查账号代理或系统代理节点")
  } else if lower.contains("407") {
    Some("代理认证失败 (HTTP 407)")
  } else if is_timeout || lower.contains("timed out") || lower.contains("timeout") {
    Some("连接超时")
  } else if is_connect {
    Some("网络连接失败，请检查代理或网络")
  } else if lower.contains("error sending request")
    || lower.contains("connection reset")
    || lower.contains("connection closed")
    || lower.contains("broken pipe")
  {
    Some("请求发送失败（连接被重置），请确认 VPN/代理节点可访问目标站点后重试")
  } else {
    None
  }
}

/// Remove every `http(s)://` / `ws(s)://` token (with its query
/// string) from error text. Request URLs can carry tokens or
/// credentials in the query, so no user-visible error copy may
/// embed one verbatim; this is the last-resort scrub for error
/// strings that arrive already formatted.
pub fn strip_url_tokens(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  loop {
    let lower = rest.to_ascii_lowercase();
    let found = ["https://", "http://", "wss://", "ws://"]
      .iter()
      .filter_map(|scheme| lower.find(scheme))
      .min();
    let Some(idx) = found else {
      out.push_str(rest);
      break;
    };
    out.push_str(&rest[..idx]);
    let after = &rest[idx..];
    let end = after
      .find(|c: char| {
        c.is_whitespace()
          || matches!(
            c,
            ')' | ']' | '}' | '"' | '\'' | '<' | '>' | '|' | ',' | ';' | '）' | '】'
              | '」' | '。' | '，' | '；' | '、'
          )
      })
      .unwrap_or(after.len());
    rest = &after[end..];
  }
  out
    .replace("for url ()", "")
    .replace("for url()", "")
    .replace(" ()", "")
    .replace("（）", "")
    .replace(" :", ":")
    .trim()
    .to_string()
}

/// One-line, URL-free rendering of an error string, for slots that
/// forward a member failure into another prompt (commander
/// synthesis) or a compact card: newlines collapse, URL tokens are
/// stripped, and the result is truncated to `max_chars`.
pub fn sanitize_error_one_line(text: &str, max_chars: usize) -> String {
  let stripped = strip_url_tokens(text);
  let one_line = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
  let cleaned = one_line
    .replace(" :", ":")
    .replace(" ，", "，")
    .replace(" 。", "。");
  if cleaned.chars().count() > max_chars {
    let clipped: String = cleaned.chars().take(max_chars).collect();
    format!("{clipped}…")
  } else {
    cleaned
  }
}

fn reqwest_error_chain(err: &reqwest::Error) -> String {
  use std::error::Error as _;
  let mut parts = vec![strip_url_tokens(&err.to_string())];
  let mut cur = err.source();
  while let Some(src) = cur {
    let s = strip_url_tokens(&src.to_string());
    if !s.is_empty() && !parts.last().is_some_and(|p| p == &s) {
      parts.push(s);
    }
    cur = src.source();
  }
  parts.retain(|p| !p.is_empty());
  parts.join(": ")
}

/// Classified transport hint for a reqwest error, without the raw
/// chain: copy that only needs the human-readable reason (e.g.
/// "网络连接失败，请检查代理或网络") uses this so no host, path or
/// query detail leaks into the message.
pub fn reqwest_error_hint(err: &reqwest::Error) -> Option<&'static str> {
  classify_transport_hint(&reqwest_error_chain(err), err.is_timeout(), err.is_connect())
}

fn format_reqwest_error_inner(err: &reqwest::Error) -> String {
  let chain = reqwest_error_chain(err);
  match classify_transport_hint(&chain, err.is_timeout(), err.is_connect()) {
    Some(hint) => format!("{hint} ({chain})"),
    None => chain,
  }
}

/// Format a reqwest error for user-visible copy. The request URL
/// (which may carry tokens/credentials in its query) is stripped
/// from every part of the chain; the classified transport hint
/// stays as the anchored prefix other providers parse.
pub fn format_reqwest_error(err: &reqwest::Error) -> String {
  format_reqwest_error_inner(err)
}

/// Owned variant: `without_url()` removes the URL at the source
/// before formatting (the reference variant above scrubs the
/// formatted text to the same effect for callers that still need
/// the error afterwards).
pub fn format_reqwest_error_owned(err: reqwest::Error) -> String {
  format_reqwest_error_inner(&err.without_url())
}

pub fn build_protocol_http_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  let Some(upstream) = proxy_url else {
    return build_fresh_protocol_http_client(None, timeout_secs);
  };
  if crate::proxy_bridge::is_dynamic_rotating_proxy(upstream) {
    return build_fresh_protocol_http_client(Some(upstream), timeout_secs);
  }
  let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)
    .map_err(|e| strip_url_tokens(&e))?;
  let cache_key = (effective.as_str().to_string(), timeout_secs);
  let cache = PROTOCOL_CLIENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  if let Ok(guard) = cache.lock() {
    if let Some(existing) = guard.get(&cache_key) {
      return Ok(existing.clone());
    }
  }

  let built = build_fresh_protocol_http_client(Some(upstream), timeout_secs)?;
  if let Ok(mut guard) = cache.lock() {
    if guard.len() > 32 {
      guard.clear();
    }
    guard.insert(cache_key, built.clone());
  }
  Ok(built)
}

fn extract_url_path_lower(url: &str) -> String {
  let no_frag = url.split('#').next().unwrap_or(url);
  let no_query = no_frag.split('?').next().unwrap_or(no_frag);
  no_query.trim().to_ascii_lowercase()
}

fn has_any_ext(s: &str, exts: &[&str]) -> bool {
  exts.iter().any(|ext| s.ends_with(ext))
}

const IMAGE_EXTS: &[&str] = &[
  ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg", ".avif", ".heic", ".heif", ".ico",
];
const VIDEO_EXTS: &[&str] = &[".mp4", ".webm", ".mov", ".m4v", ".mkv", ".avi"];
const AUDIO_EXTS: &[&str] = &[".mp3", ".wav", ".ogg", ".m4a", ".aac", ".flac", ".opus"];
const DOC_EXTS: &[&str] = &[
  ".txt", ".md", ".markdown", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv",
  ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".html", ".htm", ".py", ".rs", ".ts", ".js",
  ".tsx", ".jsx", ".css", ".sql", ".sh", ".toml", ".ini", ".conf", ".rtf",
];
const ARCHIVE_EXTS: &[&str] = &[
  ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".dmg", ".exe", ".apk", ".ipa",
];

pub fn classify_media_kind(url: &str, mime: Option<&str>, name: Option<&str>) -> &'static str {
  if let Some(m) = mime.map(str::trim).filter(|s| !s.is_empty()) {
    let low = m.to_ascii_lowercase();
    if low.starts_with("image/") {
      return "image";
    }
    if low.starts_with("video/") {
      return "video";
    }
    if low.starts_with("audio/") {
      return "audio";
    }
    if low.starts_with("text/")
      || low.contains("pdf")
      || low.contains("json")
      || low.contains("xml")
      || low.contains("yaml")
      || low.contains("csv")
      || low.contains("word")
      || low.contains("document")
      || low.contains("spreadsheet")
      || low.contains("excel")
      || low.contains("presentation")
      || low.contains("powerpoint")
      || low.contains("msword")
    {
      return "document";
    }
  }

  let url_low = url.trim().to_ascii_lowercase();
  if url_low.starts_with("data:image/") {
    return "image";
  }
  if url_low.starts_with("data:video/") {
    return "video";
  }
  if url_low.starts_with("data:audio/") {
    return "audio";
  }
  if url_low.starts_with("data:text/") || url_low.starts_with("data:application/pdf") {
    return "document";
  }

  let name_low = name
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  let path_low = extract_url_path_lower(url);

  for cand in [name_low.as_str(), path_low.as_str()] {
    if has_any_ext(cand, IMAGE_EXTS) {
      return "image";
    }
    if has_any_ext(cand, VIDEO_EXTS) {
      return "video";
    }
    if has_any_ext(cand, AUDIO_EXTS) {
      return "audio";
    }
    if has_any_ext(cand, DOC_EXTS) {
      return "document";
    }
    if has_any_ext(cand, ARCHIVE_EXTS) {
      return "file";
    }
  }
  "file"
}

pub fn is_text_previewable(mime: Option<&str>, name: Option<&str>, url: &str) -> bool {
  if let Some(m) = mime.map(str::trim).filter(|s| !s.is_empty()) {
    let low = m.to_ascii_lowercase();
    if low.starts_with("text/")
      || low.contains("json")
      || low.contains("xml")
      || low.contains("yaml")
      || low.contains("csv")
      || low.contains("javascript")
      || low.contains("typescript")
      || low.contains("markdown")
    {
      return true;
    }
    if low.starts_with("image/")
      || low.starts_with("video/")
      || low.starts_with("audio/")
      || low.contains("pdf")
      || low.contains("zip")
    {
      return false;
    }
  }
  let name_low = name
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  let path_low = extract_url_path_lower(url);
  const TEXT_EXTS: &[&str] = &[
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".html",
    ".htm", ".py", ".rs", ".ts", ".js", ".tsx", ".jsx", ".css", ".sql", ".sh", ".toml", ".ini",
    ".conf",
  ];
  TEXT_EXTS
    .iter()
    .any(|ext| name_low.ends_with(ext) || path_low.ends_with(ext))
}

fn looks_like_link_media_url(url: &str, name: &str) -> bool {
  let path_low = extract_url_path_lower(url);
  let name_low = name.trim().to_ascii_lowercase();
  let url_low = url.trim().to_ascii_lowercase();
  if has_any_ext(&path_low, IMAGE_EXTS)
    || has_any_ext(&path_low, VIDEO_EXTS)
    || has_any_ext(&path_low, AUDIO_EXTS)
    || has_any_ext(&path_low, DOC_EXTS)
    || has_any_ext(&path_low, ARCHIVE_EXTS)
    || has_any_ext(&name_low, IMAGE_EXTS)
    || has_any_ext(&name_low, VIDEO_EXTS)
    || has_any_ext(&name_low, AUDIO_EXTS)
    || has_any_ext(&name_low, DOC_EXTS)
    || has_any_ext(&name_low, ARCHIVE_EXTS)
  {
    return true;
  }
  url_low.contains("/download")
    || url_low.contains("response-content-disposition=attachment")
    || url_low.contains("content-disposition=attachment")
    || url_low.contains("download=1")
    || url_low.contains("download=true")
}

pub fn extract_markdown_media(text: &str) -> Vec<GroupMediaAttachment> {
  let mut out = Vec::new();
  let mut seen = std::collections::HashSet::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i + 3 < bytes.len() {
    let is_image_syntax = bytes[i] == b'!' && bytes[i + 1] == b'[';
    let is_link_syntax = bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!');
    if is_image_syntax || is_link_syntax {
      let label_start = if is_image_syntax { i + 2 } else { i + 1 };
      if let Some(close_bracket) = text[label_start..].find("](") {
        let label = text[label_start..label_start + close_bracket].trim();
        if label.contains('\n') {
          i += 1;
          continue;
        }
        let url_start = label_start + close_bracket + 2;
        if let Some(close_paren) = text[url_start..].find(')') {
          let raw_target = text[url_start..url_start + close_paren].trim();
          let url = raw_target
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['<', '>']);
          let allowed_scheme = url.starts_with("https://")
            || url.starts_with("http://")
            || (is_image_syntax && url.starts_with("data:image/"));
          let keep = allowed_scheme
            && (is_image_syntax || looks_like_link_media_url(url, label));
          if keep && seen.insert(url.to_string()) {
            let inferred_kind = classify_media_kind(url, None, if label.is_empty() { None } else { Some(label) });
            let kind = if is_image_syntax && inferred_kind == "file" {
              "image"
            } else {
              inferred_kind
            };
            out.push(GroupMediaAttachment {
              kind: kind.to_string(),
              url: url.to_string(),
              mime_type: None,
              name: if label.is_empty() { None } else { Some(label.to_string()) },
              local_path: None,
              text_preview: None,
              size_bytes: None,
              sync_blob_sha256: None,
              content_sha256: None,
            });
          }
          i = url_start + close_paren + 1;
          continue;
        }
      }
    }
    i += 1;
  }
  out
}

pub fn is_safe_public_url(raw: &str, require_https: bool) -> bool {
  let Ok(parsed) = url::Url::parse(raw.trim()) else {
    return false;
  };
  let scheme_ok = if require_https {
    parsed.scheme() == "https"
  } else {
    matches!(parsed.scheme(), "http" | "https")
  };
  if !scheme_ok {
    return false;
  }
  match parsed.host() {
    None => false,
    Some(url::Host::Domain(dom)) => {
      let host = dom.trim_end_matches('.').to_ascii_lowercase();
      !host.is_empty() && host != "localhost" && !host.ends_with(".localhost")
    }
    Some(url::Host::Ipv4(ip)) => is_public_media_ip(ip.into()),
    Some(url::Host::Ipv6(ip)) => is_public_media_ip(ip.into()),
  }
}

fn is_public_media_ip(ip: IpAddr) -> bool {
  match ip.to_canonical() {
    IpAddr::V4(ip) => {
      let [first, second, third, _] = ip.octets();
      !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!((first, second, third), (0 | 224..=255, _, _) | (100, 64..=127, _) | (192, 0, 0) | (198, 18 | 19, _))
    }
    IpAddr::V6(ip) => {
      let segments = ip.segments();
      (segments[0] & 0xe000) == 0x2000
        && !matches!((segments[0], segments[1]), (0x2001, 0 | 0x0db8) | (0x2002, _) | (0x3fff, _))
    }
  }
}

pub(crate) async fn resolve_public_media_addrs(
  host: &str,
  port: u16,
  proxy_url: Option<&url::Url>,
) -> std::io::Result<Vec<SocketAddr>> {
  let clean_host = host.trim_matches(['[', ']']);
  if let Ok(ip) = clean_host.parse::<IpAddr>() {
    return if is_public_media_ip(ip) {
      Ok(vec![SocketAddr::new(ip, port)])
    } else {
      Err(std::io::Error::other("media host has no public address"))
    };
  }
  let dns_suffix = clean_host.trim_end_matches('.').rsplit_once('.').map(|(_, suffix)| suffix);
  let is_public_resolvable_domain = dns_suffix.is_some_and(|suffix| {
    !matches!(
      suffix.to_ascii_lowercase().as_str(),
      "arpa" | "example" | "internal" | "invalid" | "lan" | "local" | "localhost" | "onion" | "test"
    )
  });

  if proxy_url.is_some() {
    if !is_public_resolvable_domain {
      return Err(std::io::Error::other("media host has no public address"));
    }
    let doh_addrs = resolve_media_fake_ip(clean_host, port, proxy_url)
      .await
      .unwrap_or_default();
    return if doh_addrs.is_empty() {
      Err(std::io::Error::other("media host has no public address"))
    } else {
      Ok(doh_addrs)
    };
  }

  let resolved: Vec<_> = tokio::net::lookup_host((clean_host, port)).await?.collect();
  let mut addresses: Vec<_> = resolved.iter().copied()
    .filter(|address| is_public_media_ip(address.ip())).collect();
  if addresses.is_empty()
    && is_public_resolvable_domain
    && !resolved.is_empty()
    && resolved.iter().all(|address| match address.ip().to_canonical() {
      IpAddr::V4(ip) => matches!(ip.octets(), [198, 18 | 19, ..]),
      IpAddr::V6(ip) => ip.segments()[..2] == [0xfc00, 0],
    })
  {
    addresses = resolve_media_fake_ip(clean_host, port, None).await.unwrap_or_default();
  }
  if addresses.is_empty() {
    Err(std::io::Error::other("media host has no public address"))
  } else {
    Ok(addresses)
  }
}

async fn resolve_media_fake_ip(
  host: &str,
  port: u16,
  proxy_url: Option<&url::Url>,
) -> Option<Vec<SocketAddr>> {
  use futures_util::{stream::FuturesUnordered, StreamExt};

  const DOH_ENDPOINTS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
    "https://dns.alidns.com/resolve",
  ];
  let mut builder = crate::platform::new_reqwest_client_builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(5));
  if let Some(proxy_url) = proxy_url {
    let upstream = crate::proxy_bridge::resolve_local_http_proxy(proxy_url).ok()?;
    builder = builder.proxy(reqwest::Proxy::all(upstream.as_str()).ok()?);
  }
  let client = builder.build().ok()?;
  let mut tasks = FuturesUnordered::new();
  for endpoint in DOH_ENDPOINTS {
    let client = client.clone();
    let host = host.to_string();
    let endpoint = *endpoint;
    tasks.push(async move {
      let query = |kind: &'static str, record_type: u64| {
        let request = client
          .get(endpoint)
          .header(reqwest::header::ACCEPT, "application/dns-json")
          .query(&[("name", host.as_str()), ("type", kind)]);
        async move {
          let mut response = request.send().await.ok()?.error_for_status().ok()?;
          let response: serde_json::Value =
            serde_json::from_slice(&read_media_bytes(&mut response, 64 * 1024).await?).ok()?;
          if response.get("Status")?.as_u64()? != 0 {
            return None;
          }
          Some(
            response
              .get("Answer")?
              .as_array()?
              .iter()
              .filter(|answer| {
                answer.get("type").and_then(serde_json::Value::as_u64) == Some(record_type)
              })
              .filter_map(|answer| answer.get("data")?.as_str()?.parse::<IpAddr>().ok())
              .filter(|ip| is_public_media_ip(*ip))
              .map(|ip| SocketAddr::new(ip, port))
              .collect::<Vec<_>>(),
          )
        }
      };
      let (ipv4, ipv6) = tokio::join!(query("A", 1), query("AAAA", 28));
      let combined: Vec<_> = ipv4.into_iter().flatten().chain(ipv6.into_iter().flatten()).collect();
      if combined.is_empty() {
        None
      } else {
        Some(combined)
      }
    });
  }
  while let Some(res) = tasks.next().await {
    if let Some(addrs) = res {
      return Some(addrs);
    }
  }
  None
}

/// DNS resolver for direct (system VPN / TUN) connections: prefers
/// IPv4, and when the system resolver only returns TUN fake-IP
/// addresses (198.18.0.0/15 or fc00::/16) that reqwest cannot reach
/// directly, falls back to real addresses via DoH, mirroring the
/// media-fetch handling.
///
/// Currently not wired into protocol clients: it was previously
/// enabled for the HTTP/1.1 retry only, which changed DNS and ALPN
/// at once and made the retry result uninterpretable (and DoH real
/// IPs can bypass TUN domain routing / the fixed exit IP). If a
/// future round wants this, enable it for the first attempt and
/// the retry alike, never for one leg only.
#[allow(dead_code)]
pub struct FakeIpAwareDnsResolver;

impl reqwest::dns::Resolve for FakeIpAwareDnsResolver {
  fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
    Box::pin(async move {
      let host = name.as_str().to_string();
      let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
        .await?
        .collect();
      let all_fake = !resolved.is_empty()
        && resolved.iter().all(|address| match address.ip().to_canonical() {
          IpAddr::V4(ip) => matches!(ip.octets(), [198, 18 | 19, ..]),
          IpAddr::V6(ip) => ip.segments()[..2] == [0xfc00, 0],
        });
      let mut addresses = if all_fake {
        resolve_media_fake_ip(&host, 443, None)
          .await
          .filter(|addrs| !addrs.is_empty())
          .unwrap_or(resolved)
      } else {
        resolved
      };
      // IPv4 first: a broken IPv6 path under TUN must not mask IPv4.
      addresses.sort_by_key(|address| !address.is_ipv4());
      if addresses.is_empty() {
        return Err(Box::new(std::io::Error::other(
          "no addresses resolved for host",
        )) as Box<dyn std::error::Error + Send + Sync>);
      }
      Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
    })
  }
}

struct MediaDnsResolver;

impl reqwest::dns::Resolve for MediaDnsResolver {
  fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
    Box::pin(async move {
      let addresses = resolve_public_media_addrs(name.as_str(), 0, None).await?;
      Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
    })
  }
}

pub fn is_provider_first_party_media_url(
  provider_id: &crate::providers::ProviderId,
  raw: &str,
) -> bool {
  if !is_safe_public_url(raw, true) {
    return false;
  }
  let Ok(parsed) = url::Url::parse(raw.trim()) else {
    return false;
  };
  if parsed.port().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
    return false;
  }
  let Some(host) = parsed
    .host_str()
    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
  else {
    return false;
  };
  let domains: &[&str] = match provider_id.as_str() {
    "muse" => &["muse.ai", "hatch.ai", "metaaivm.com"],
    "cue" => &["manus.im", "cue.ai", "cue.im"],
    "hark" => &["hark.com", "hark.ai"],
    "dot" => &["openai.com", "chatgpt.com"],
    "gemini" => &["gemini.google.com", "google.com", "googleusercontent.com", "lh3.googleusercontent.com"],
    "xiaodou" => &["doubao.com", "bytedance.com", "byteimg.com"],
    _ => &[],
  };
  domains
    .iter()
    .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

pub async fn fetch_media_response_with_timeout(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
  timeout_secs: u64,
) -> Option<reqwest::Response> {
  let mut url = url::Url::parse(media_url.trim()).ok()?;
  let system_proxy = proxy_url.is_none().then(
    hyper_util::client::proxy::matcher::Matcher::from_system,
  );
  let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(10));
  let mut send_cookie = !cookie_header.trim().is_empty();
  for _ in 0..=5 {
    if !is_safe_public_url(url.as_str(), false)
      || !url.username().is_empty()
      || url.password().is_some()
    {
      return None;
    }
    let mut builder = crate::platform::new_reqwest_client_builder()
      .no_proxy()
      .redirect(reqwest::redirect::Policy::none())
      .user_agent(CHROME_UA)
      .connect_timeout(Duration::from_secs(10))
      .timeout(deadline.checked_duration_since(tokio::time::Instant::now())?);
    let matched = system_proxy.as_ref().and_then(|matcher| {
      matcher.intercept(&url.as_str().parse().ok()?)
    });
    let system_url = if let Some(proxy) = matched {
      let mut upstream = url::Url::parse(&proxy.uri().to_string()).ok()?;
      let basic = proxy.basic_auth().and_then(|value| {
        let encoded = value.to_str().ok()?.strip_prefix("Basic ")?;
        String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded).ok()?).ok()
      });
      if let Some((username, password)) = proxy.raw_auth().or_else(|| basic.as_deref()?.split_once(':')) {
        upstream.set_username(username).ok()?;
        upstream.set_password(Some(password)).ok()?;
      }
      Some(upstream)
    } else {
      None
    };
    if let Some(upstream) = proxy_url.or(system_url.as_ref()) {
      let proxy = crate::proxy_bridge::resolve_media_http_proxy(upstream).ok()?;
      builder = builder.proxy(reqwest::Proxy::all(proxy.as_str()).ok()?);
    } else {
      builder = builder.dns_resolver(std::sync::Arc::new(MediaDnsResolver));
    }
    let client = builder.build().ok()?;
    send_cookie &= is_provider_first_party_media_url(provider_id, url.as_str());
    let mut request = client.get(url.clone());
    if send_cookie {
      request = request.header(reqwest::header::COOKIE, cookie_header);
    }
    let response = request.send().await.ok()?;
    if response.status().is_success() {
      return Some(response);
    }
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
      return None;
    }
    let next = url.join(response.headers().get(reqwest::header::LOCATION)?.to_str().ok()?).ok()?;
    if url.scheme() == "https" && next.scheme() != "https" {
      return None;
    }
    send_cookie &= url.origin() == next.origin();
    url = next;
  }
  None
}

pub async fn read_media_bytes(response: &mut reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
  if response.content_length().is_some_and(|length| length > max_bytes as u64) {
    return None;
  }
  let mut bytes = Vec::new();
  while let Some(chunk) = response.chunk().await.ok()? {
    if bytes.len().saturating_add(chunk.len()) > max_bytes {
      return None;
    }
    bytes.extend_from_slice(&chunk);
  }
  (!bytes.is_empty()).then_some(bytes)
}

pub async fn fetch_media_response(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
) -> Option<reqwest::Response> {
  fetch_media_response_with_timeout(proxy_url, provider_id, cookie_header, media_url, 30).await
}

pub async fn fetch_media_bytes_with_limit(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
  fallback_mime: &str,
  max_bytes: usize,
  timeout_secs: u64,
) -> Option<(Vec<u8>, String)> {
  let mut resp =
    fetch_media_response_with_timeout(proxy_url, provider_id, cookie_header, media_url, timeout_secs)
      .await?;
  let content_type = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .and_then(|v| v.to_str().ok())
    .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| fallback_mime.to_string());
  let bytes = read_media_bytes(&mut resp, max_bytes).await?;
  Some((bytes, content_type))
}

pub async fn fetch_media_as_data_url(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
  fallback_mime: &str,
  max_bytes: usize,
) -> Option<String> {
  let mut resp = fetch_media_response(proxy_url, provider_id, cookie_header, media_url).await?;
  let content_type = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .and_then(|v| v.to_str().ok())
    .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| fallback_mime.to_string());
  let bytes = read_media_bytes(&mut resp, max_bytes).await?;
  let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
  Some(format!("data:{content_type};base64,{b64}"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn http1_downgrade_alpn_excludes_h2() {
    assert_eq!(protocol_client_alpn(true), ["http/1.1"]);
    assert!(!protocol_client_alpn(true).contains(&"h2"));
    assert_eq!(protocol_client_alpn(false), ["h2", "http/1.1"]);
  }

  #[test]
  fn extract_markdown_media_deduplicates_and_classifies() {
    let md = "看图 ![img](https://cdn.example.com/a.png) 和 ![vid](https://cdn.example.com/b.mp4) 以及文档 [report.txt](https://cdn.example.com/report.txt) [总结.pdf](https://cdn.example.com/download?id=9) 普通链接 [官网](https://example.com/home) 以及重复 ![dup](https://cdn.example.com/a.png)";
    let list = extract_markdown_media(md);
    assert_eq!(list.len(), 4);
    assert_eq!(list[0].kind, "image");
    assert_eq!(list[0].url, "https://cdn.example.com/a.png");
    assert_eq!(list[1].kind, "video");
    assert_eq!(list[2].kind, "document");
    assert_eq!(list[2].name.as_deref(), Some("report.txt"));
    assert_eq!(list[3].kind, "document");
    assert_eq!(list[3].name.as_deref(), Some("总结.pdf"));
  }

  #[test]
  fn classify_transport_hint_identifies_proxy_tunnel_and_timeout() {
    assert_eq!(
      classify_transport_hint("hyper::Error(Connect, TunnelUnsuccessful): 503", false, true),
      Some("代理隧道不可用，请检查账号代理或系统代理节点")
    );
    assert_eq!(
      classify_transport_hint("proxy authentication required: 407", false, true),
      Some("代理认证失败 (HTTP 407)")
    );
    assert_eq!(
      classify_transport_hint("operation timed out", true, false),
      Some("连接超时")
    );
    assert_eq!(
      classify_transport_hint("connection refused", false, true),
      Some("网络连接失败，请检查代理或网络")
    );
    assert_eq!(classify_transport_hint("unexpected eof", false, false), None);
  }

  #[test]
  fn strip_url_tokens_removes_full_url_with_query() {
    let raw = "error sending request for url (https://api.example.com/im/chain?aid=1&token=secret123): connection reset";
    let cleaned = strip_url_tokens(raw);
    assert!(!cleaned.contains("http"), "{cleaned}");
    assert!(!cleaned.contains("secret123"), "{cleaned}");
    assert!(!cleaned.contains("api.example.com"), "{cleaned}");
    assert!(cleaned.contains("error sending request"), "{cleaned}");
    assert!(cleaned.contains("connection reset"), "{cleaned}");
    // Chinese punctuation terminates the token, copy survives.
    let zh = strip_url_tokens("拉取失败：https://example.com/a?b=c，消息未发送");
    assert_eq!(zh, "拉取失败：，消息未发送");
    // No URL: unchanged apart from trimming.
    assert_eq!(strip_url_tokens("连接超时"), "连接超时");
  }

  #[test]
  fn sanitize_error_one_line_collapses_and_truncates() {
    let raw = "第一行失败 https://example.com/x?token=abc\n第二行  细节";
    let cleaned = sanitize_error_one_line(raw, 200);
    assert!(!cleaned.contains("http"), "{cleaned}");
    assert!(!cleaned.contains('\n'), "{cleaned}");
    assert!(cleaned.contains("第一行失败"), "{cleaned}");
    assert!(cleaned.contains("第二行 细节"), "{cleaned}");
    let long = "错".repeat(300);
    let clipped = sanitize_error_one_line(&long, 10);
    assert_eq!(clipped.chars().count(), 11);
    assert!(clipped.ends_with('…'));
  }

  #[test]
  fn muse_first_party_media_url_includes_metaaivm() {
    assert!(is_provider_first_party_media_url(
      &crate::providers::ProviderId::muse(),
      "https://vm.metaaivm.com/media/raw/workspace/a.mp4"
    ));
  }
}
