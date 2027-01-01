use serde::{Deserialize, Serialize};
use std::sync::{OnceLock, RwLock};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(String);

impl ProviderId {
  pub fn muse() -> Self {
    Self("muse".to_string())
  }

  pub fn hark() -> Self {
    Self("hark".to_string())
  }

  pub fn cue() -> Self {
    Self("cue".to_string())
  }

  pub fn xiaodou() -> Self {
    Self("xiaodou".to_string())
  }

  pub fn dot() -> Self {
    Self("dot".to_string())
  }

  pub fn gemini() -> Self {
    Self("gemini".to_string())
  }

  pub fn claude() -> Self {
    Self("claude".to_string())
  }

  pub fn chatgpt() -> Self {
    Self("chatgpt".to_string())
  }

  pub fn lightvela() -> Self {
    Self("lightvela".to_string())
  }

  pub fn lingguang() -> Self {
    Self("lingguang".to_string())
  }

  pub fn today() -> Self {
    Self("today".to_string())
  }

  pub fn yuanbao() -> Self {
    Self("yuanbao".to_string())
  }

  pub fn qianwen() -> Self {
    Self("qianwen".to_string())
  }

  pub fn manus() -> Self {
    Self("manus".to_string())
  }

  pub fn workbuddy() -> Self {
    Self("workbuddy".to_string())
  }

  pub fn qoder() -> Self {
    Self("qoder".to_string())
  }

  pub fn duet() -> Self {
    Self("duet".to_string())
  }

  pub fn api() -> Self {
    Self("api".to_string())
  }

  pub fn cli() -> Self {
    Self("cli".to_string())
  }

  pub fn as_str(&self) -> &str {
    &self.0
  }

  pub fn is_muse(&self) -> bool {
    self.0 == "muse"
  }

  pub fn is_hark(&self) -> bool {
    self.0 == "hark"
  }

  pub fn is_cue(&self) -> bool {
    self.0 == "cue"
  }

  pub fn is_xiaodou(&self) -> bool {
    self.0 == "xiaodou"
  }

  pub fn is_dot(&self) -> bool {
    self.0 == "dot"
  }

  pub fn is_gemini(&self) -> bool {
    self.0 == "gemini"
  }

  pub fn is_claude(&self) -> bool {
    self.0 == "claude"
  }

  pub fn is_chatgpt(&self) -> bool {
    self.0 == "chatgpt"
  }

  /// Cookie-only providers: no in-app web sign-in at all. Login is
  /// by importing cookies exported from a desktop browser (Gemini
  /// additionally has a protocol mode; Claude/ChatGPT are
  /// web-isolated single chat only). Navigation to their sign-in
  /// pages/hosts is blocked and routed to the Cookie-import card.
  pub fn is_cookie_only(&self) -> bool {
    self.is_gemini() || self.is_claude() || self.is_chatgpt()
  }

  /// Generic web providers: no dedicated protocol/session API, login
  /// state is judged by the generic web probe (or manual confirm).
  /// Single source of truth for that set -- keepalive manual-confirm
  /// eligibility and sync green-travels both key off this, so a new
  /// generic provider added here is covered everywhere at once.
  pub fn is_generic_web(&self) -> bool {
    matches!(
      self.as_str(),
      "instinct" | "lightvela" | "lingguang" | "today" | "yuanbao" | "qianwen" | "manus"
        | "grok" | "workbuddy" | "qoder" | "duet" | "claude" | "chatgpt"
    )
  }

  #[allow(dead_code)]
  pub fn is_lightvela(&self) -> bool {
    self.0 == "lightvela"
  }

  pub fn is_api(&self) -> bool {
    self.0 == "api"
  }

  pub fn is_cli(&self) -> bool {
    self.0 == "cli"
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub fn is_external(&self) -> bool {
    self.is_api() || self.is_cli()
  }

  pub fn is_builtin(&self) -> bool {
    matches!(
      self.as_str(),
      "muse" | "hark" | "cue" | "xiaodou" | "dot" | "gemini" | "claude" | "chatgpt" | "instinct" | "grok" | "lightvela"
      | "lingguang" | "today" | "yuanbao" | "qianwen" | "manus" | "workbuddy" | "qoder" | "duet"
    )
  }

  pub fn is_custom(&self) -> bool {
    self.0.starts_with("custom-") && self.0.len() > "custom-".len()
  }

  pub fn parse(value: &str) -> Option<Self> {
    let clean = value.trim().to_ascii_lowercase();
    let id = Self(clean);
    if id.is_builtin() || id.is_external() {
      Some(id)
    } else if let Some(suffix) = id.as_str().strip_prefix("custom-") {
      if (2..=40).contains(&suffix.len())
        && suffix
          .bytes()
          .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
      {
        Some(id)
      } else {
        None
      }
    } else {
      None
    }
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderInfo {
  pub id: ProviderId,
  pub name: String,
  pub short_name: String,
  pub enabled: bool,
  pub status_text: String,
  pub entry_url: String,
  pub homepage_url: String,
  pub callback_origins: Vec<String>,
  pub verified_methods: Vec<String>,
  #[serde(default)]
  pub is_custom: bool,
}

#[derive(Debug, Clone)]
pub struct ProviderSpec {
  pub info: ProviderInfo,
  pub allowed_hosts: Vec<String>,
}

impl ProviderSpec {
  pub fn cookie_hosts(&self) -> Vec<String> {
    let mut hosts = self.allowed_hosts.clone();
    if Url::parse(&self.info.entry_url).is_ok_and(|url| url.host_str() == Some("gemini.google.com"))
      && !hosts.iter().any(|host| host == "google.com")
    {
      hosts.push("google.com".to_string());
    }
    hosts
  }
}

fn builtin_web_provider(id: &str, name: &str, entry: &str, allowed_hosts: &[&str]) -> ProviderSpec {
  let entry_url = Url::parse(entry).expect("valid built-in provider entry");
  ProviderSpec {
    info: ProviderInfo {
      id: ProviderId(id.to_string()),
      name: name.to_string(),
      short_name: name.to_string(),
      enabled: true,
      status_text: "网页隔离".to_string(),
      entry_url: entry.to_string(),
      homepage_url: entry.to_string(),
      callback_origins: vec![entry_url.origin().ascii_serialization()],
      verified_methods: vec!["cookie".to_string()],
      is_custom: false,
    },
    allowed_hosts: allowed_hosts.iter().map(ToString::to_string).collect(),
  }
}

pub fn builtin_provider_specs() -> Vec<ProviderSpec> {
  vec![
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::muse(),
        name: "Muse · Meta".to_string(),
        short_name: "Muse".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://muse.ai/".to_string(),
        homepage_url: "https://muse.ai/".to_string(),
        callback_origins: vec![
          "https://muse.ai".to_string(),
          "https://www.muse.ai".to_string(),
        ],
        verified_methods: vec!["email".to_string(), "phone".to_string()],
        is_custom: false,
      },
      allowed_hosts: vec![
        "muse.ai".to_string(),
        "metaaivm.com".to_string(),
        "hatch.ai".to_string(),
        "meta.com".to_string(),
        "meta.ai".to_string(),
        "metaaiusercontent.com".to_string(),
        "ecto1usercontent.com".to_string(),
        "meta-agents-apps.workers.dev".to_string(),
        "facebook.com".to_string(),
        "fbsbx.com".to_string(),
        "fbcdn.net".to_string(),
        "instagram.com".to_string(),
        "cdninstagram.com".to_string(),
        "fb.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId("instinct".to_string()),
        name: "Instinct".to_string(),
        short_name: "Instinct".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://app.instinct.com/login".to_string(),
        homepage_url: "https://instinct.com/".to_string(),
        callback_origins: vec![
          "https://app.instinct.com".to_string(),
          "https://instinct.com".to_string(),
        ],
        verified_methods: vec!["phone".to_string(), "cookie".to_string()],
        is_custom: false,
      },
      allowed_hosts: vec![
        "instinct.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    builtin_web_provider(
      "grok",
      "Grok Bot",
      "https://x.com/i/chat",
      &[
        "x.com", "twitter.com", "grok.com", "x.ai", "cursor.com", "accounts.google.com",
        "appleid.apple.com", "idmsa.apple.com", "github.com",
      ],
    ),
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::hark(),
        name: "Hark".to_string(),
        short_name: "Hark".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://app.hark.com/".to_string(),
        homepage_url: "https://hark.com/".to_string(),
        callback_origins: vec![
          "https://app.hark.com".to_string(),
          "https://hark.com".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "phone".to_string(),
          "apple".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "app.hark.com".to_string(),
        "hark.com".to_string(),
        "hark.ai".to_string(),
        "assets.hark.com".to_string(),
        "e2b.dev".to_string(),
        "e2b.app".to_string(),
        "daytona.io".to_string(),
        "browserbase.com".to_string(),
        "livekit.cloud".to_string(),
        "novnc.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::cue(),
        name: "Cue · Manus".to_string(),
        short_name: "Cue".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://cue.im/login?from=desktop&type=signIn&desktopAgents=1&redirectUrl=https%3A%2F%2Fcue.im%2Flogin-success%3FdesktopAgents%3D1%26agentsScheme%3Dcuedev".to_string(),
        homepage_url: "https://cue.im/".to_string(),
        callback_origins: vec![
          "https://cue.im".to_string(),
          "https://www.cue.im".to_string(),
          "https://manus.im".to_string(),
          "https://www.manus.im".to_string(),
          "https://cue.cn".to_string(),
          "https://manus.cn".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "google".to_string(),
          "apple".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "cue.im".to_string(),
        "cue.cn".to_string(),
        "manus.im".to_string(),
        "manus.cn".to_string(),
        "api.manus.im".to_string(),
        "manuscdn.com".to_string(),
        "manus.space".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::xiaodou(),
        name: "小豆 · 豆包".to_string(),
        short_name: "小豆".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://www.doubao.com/".to_string(),
        homepage_url: "https://www.doubao.com/".to_string(),
        callback_origins: vec![
          "https://www.doubao.com".to_string(),
          "https://doubao.com".to_string(),
        ],
        verified_methods: vec![
          "phone".to_string(),
          "douyin".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "doubao.com".to_string(),
        "bytedance.com".to_string(),
        "snssdk.com".to_string(),
        "feishu.cn".to_string(),
        "douyin.com".to_string(),
        "byteimg.com".to_string(),
        "bytednsdoc.com".to_string(),
        "bytegecko.com".to_string(),
        "cmpassport.com".to_string(),
        "zjbyte.com".to_string(),
        "zijieapi.com".to_string(),
        "toutiao.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::dot(),
        name: "ChatGPT · Dot".to_string(),
        short_name: "Dot".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://chatgpt.com/dots".to_string(),
        homepage_url: "https://chatgpt.com/dots".to_string(),
        callback_origins: vec![
          "https://chatgpt.com".to_string(),
          "https://chat.openai.com".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "google".to_string(),
          "apple".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "chatgpt.com".to_string(),
        "chat.openai.com".to_string(),
        "openai.com".to_string(),
        "auth.openai.com".to_string(),
        "auth0.openai.com".to_string(),
        "codex-cloud-backend.chatgpt.com".to_string(),
        "oaistatic.com".to_string(),
        "oaiusercontent.com".to_string(),
        "cdn.oaistatic.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::gemini(),
        name: "Gemini · Google".to_string(),
        short_name: "Gemini".to_string(),
        enabled: true,
        status_text: "已启用".to_string(),
        entry_url: "https://gemini.google.com/app".to_string(),
        homepage_url: "https://gemini.google.com/app".to_string(),
        callback_origins: vec!["https://gemini.google.com".to_string()],
        verified_methods: vec!["cookie".to_string()],
        is_custom: false,
      },
      allowed_hosts: vec![
        "gemini.google.com".to_string(),
        "google.com".to_string(),
        "accounts.google.com".to_string(),
        "googleusercontent.com".to_string(),
        "lh3.googleusercontent.com".to_string(),
        "content-push.googleapis.com".to_string(),
      ],
    },
    // Claude (Anthropic): cookie-only like Gemini, but web-isolated
    // single chat only -- no lightweight protocol. Sign-in happens in
    // the user's desktop browser; cookies exported from the signed-in
    // claude.ai page are pasted in, and the isolated WebView keeps the
    // session (green/grey dot via the generic web probe / manual
    // confirm, green travels with the encrypted sync cookie bundle
    // through is_generic_web). Domains stay minimal: claude.ai only;
    // no auth domain is listed because no in-app login ever renders
    // (classify_top_level_url blocks the login page and Google sign-in
    // for this provider), and imported cookies are filtered to
    // claude.ai. No key-cookie name is asserted: the generic import
    // only requires cookies on the allowed domain, and the page probe
    // decides whether the session is actually signed in.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::claude(),
        name: "Claude · Anthropic".to_string(),
        short_name: "Claude".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://claude.ai/".to_string(),
        homepage_url: "https://claude.ai/".to_string(),
        callback_origins: vec!["https://claude.ai".to_string()],
        verified_methods: vec!["cookie".to_string()],
        is_custom: false,
      },
      allowed_hosts: vec!["claude.ai".to_string()],
    },
    // ChatGPT (OpenAI): cookie-only like Gemini, but with no
    // lightweight protocol -- web-isolated single chat only, login
    // state kept by the imported cookie (green/grey dot via the
    // generic web probe). Distinct from Dot (chatgpt.com/dots,
    // OAuth protocol) which shares the chatgpt.com host.
    // allowed_hosts stays restrained: chatgpt.com for the chat page
    // and auth.openai.com only so cookie-import validation accepts
    // auth cookies from the export (navigation to it is blocked by
    // classify_top_level_url, like Gemini's accounts.google.com).
    // openai.com / auth0.openai.com / oaistatic.com /
    // oaiusercontent.com are deliberately excluded so cookie
    // clearing and top-level navigation stay narrow; add only if
    // real-device checks show a needed top-level page is denied.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::chatgpt(),
        name: "ChatGPT · OpenAI".to_string(),
        short_name: "ChatGPT".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://chatgpt.com/".to_string(),
        homepage_url: "https://chatgpt.com/".to_string(),
        callback_origins: vec!["https://chatgpt.com".to_string()],
        verified_methods: vec!["cookie".to_string()],
        is_custom: false,
      },
      allowed_hosts: vec![
        "chatgpt.com".to_string(),
        "auth.openai.com".to_string(),
      ],
    },
    // LightVela (Tencent Lighthouse personal cloud agent): no public chat
    // API, so it runs as a WebView-isolated account like custom sites.
    // Login (WeChat / QQ / phone) happens on lightvela.com; the console
    // chat page lives on the same domain after sign-in.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::lightvela(),
        name: "LightVela · 腾讯轻量云".to_string(),
        short_name: "LightVela".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://lightvela.com/agents/chat".to_string(),
        homepage_url: "https://lightvela.com/".to_string(),
        callback_origins: vec![
          "https://lightvela.com".to_string(),
          "https://lightvela.ai".to_string(),
        ],
        verified_methods: vec![
          "wechat".to_string(),
          "qq".to_string(),
          "phone".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "lightvela.com".to_string(),
        "lightvela.ai".to_string(),
        "qq.com".to_string(),
        "tencent.com".to_string(),
        "gtimg.com".to_string(),
        "qpic.cn".to_string(),
      ],
    },
    // Lingguang (Ant Group): web chat at lingguang.com/chat, phone-code
    // login proxied via auth.alipay.com (verified from the page shell's
    // site config). WebView-isolated like LightVela.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::lingguang(),
        name: "灵光 · 蚂蚁集团".to_string(),
        short_name: "灵光".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://www.lingguang.com/chat".to_string(),
        homepage_url: "https://www.lingguang.com/".to_string(),
        callback_origins: vec![
          "https://www.lingguang.com".to_string(),
          "https://lingguang.com".to_string(),
        ],
        verified_methods: vec!["phone".to_string(), "cookie".to_string()],
        is_custom: false,
      },
      allowed_hosts: vec![
        "lingguang.com".to_string(),
        "alipay.com".to_string(),
        "alipayobjects.com".to_string(),
        "lingguangcontent.com".to_string(),
        "uniocontent.com".to_string(),
      ],
    },
    // Today (personal agent): Chinese web entry todayai.cn with
    // phone-code (SMS) login served from auth.todayai.cn /
    // api.todayai.cn (site research 2027-01-02; today.ai is the
    // international mirror of the same app and stays allowed).
    // Generic web provider like WorkBuddy: login state is judged by
    // the generic web probe / manual confirm (is_generic_web), the
    // session cookie rides the encrypted sync bundle via
    // cookie_hosts, and single chat is the web-isolated page.
    // verified_methods only claims what the Chinese entry evidences
    // (phone + cookie import); email/WeChat are not claimed.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::today(),
        name: "Today".to_string(),
        short_name: "Today".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://todayai.cn/".to_string(),
        homepage_url: "https://todayai.cn/".to_string(),
        callback_origins: vec![
          "https://todayai.cn".to_string(),
          "https://www.todayai.cn".to_string(),
          "https://today.ai".to_string(),
        ],
        verified_methods: vec!["phone".to_string(), "cookie".to_string()],
        is_custom: false,
      },
      // auth/api subdomains are listed explicitly (not just covered
      // by the todayai.cn suffix) so cookie_hosts enumerates them:
      // mobile cookie export is URL-scoped and desktop cookie reads
      // iterate these hosts, so a host-only session cookie set on
      // auth.todayai.cn still syncs. The qq.com/tencent.com hosts
      // stay as a defensive allowance in case a WeChat QR jump
      // appears; without them such a popup would be treated as an
      // external link.
      allowed_hosts: vec![
        "todayai.cn".to_string(),
        "auth.todayai.cn".to_string(),
        "api.todayai.cn".to_string(),
        "today.ai".to_string(),
        "qq.com".to_string(),
        "tencent.com".to_string(),
        "gtimg.com".to_string(),
        "qpic.cn".to_string(),
      ],
    },
    // Yuanbao (Tencent): web chat at yuanbao.tencent.com, WeChat/QQ
    // login. WebView-isolated like LightVela.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::yuanbao(),
        name: "元宝 · 腾讯".to_string(),
        short_name: "元宝".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://yuanbao.tencent.com/".to_string(),
        homepage_url: "https://yuanbao.tencent.com/".to_string(),
        callback_origins: vec!["https://yuanbao.tencent.com".to_string()],
        verified_methods: vec![
          "wechat".to_string(),
          "qq".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "yuanbao.tencent.com".to_string(),
        "tencent.com".to_string(),
        "qq.com".to_string(),
        "gtimg.com".to_string(),
        "qpic.cn".to_string(),
      ],
    },
    // Qianwen (Alibaba): current web entry is qianwen.com (the old
    // tongyi.aliyun.com now redirects to an Aliyun promo page).
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::qianwen(),
        name: "千问 · 阿里".to_string(),
        short_name: "千问".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://www.qianwen.com/".to_string(),
        homepage_url: "https://www.qianwen.com/".to_string(),
        callback_origins: vec![
          "https://www.qianwen.com".to_string(),
          "https://qianwen.com".to_string(),
        ],
        verified_methods: vec![
          "phone".to_string(),
          "wechat".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "qianwen.com".to_string(),
        "tongyi.com".to_string(),
        "alicdn.com".to_string(),
        "aliyun.com".to_string(),
        "taobao.com".to_string(),
        "alipay.com".to_string(),
      ],
    },
    // Manus: standalone task agent at manus.im, separate from Cue.
    // Login page offers email / Google / Apple (same account system
    // as Cue; the shared session_id/UserInfo probe also runs on
    // manus.im, with the generic-web fallback on top).
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::manus(),
        name: "Manus".to_string(),
        short_name: "Manus".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://manus.im/login".to_string(),
        homepage_url: "https://manus.im/".to_string(),
        callback_origins: vec![
          "https://manus.im".to_string(),
          "https://www.manus.im".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "google".to_string(),
          "apple".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "manus.im".to_string(),
        "api.manus.im".to_string(),
        "manuscdn.com".to_string(),
        "manus.space".to_string(),
        "accounts.google.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
    // WorkBuddy (Tencent office agent): China web app at
    // workbuddy.cn/app (WeChat scan / phone / QQ / email login),
    // international site workbuddy.ai. WebView-isolated.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::workbuddy(),
        name: "WorkBuddy · 腾讯".to_string(),
        short_name: "WorkBuddy".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://www.workbuddy.cn/app".to_string(),
        homepage_url: "https://www.workbuddy.cn/".to_string(),
        callback_origins: vec![
          "https://www.workbuddy.cn".to_string(),
          "https://workbuddy.cn".to_string(),
          "https://www.workbuddy.ai".to_string(),
        ],
        verified_methods: vec![
          "wechat".to_string(),
          "phone".to_string(),
          "qq".to_string(),
          "email".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "workbuddy.cn".to_string(),
        "workbuddy.ai".to_string(),
        "tencent.com".to_string(),
        "qq.com".to_string(),
        "gtimg.com".to_string(),
        "qpic.cn".to_string(),
      ],
    },
    // Qoder (Alibaba coding agent): web task entry qoder.com/agents
    // (email / Google / GitHub login); China site qoder.cn.
    // Task-type agent: group send creates a cloud task.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::qoder(),
        name: "Qoder · 阿里".to_string(),
        short_name: "Qoder".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://qoder.com/agents".to_string(),
        homepage_url: "https://qoder.com/".to_string(),
        callback_origins: vec![
          "https://qoder.com".to_string(),
          "https://qoder.cn".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "google".to_string(),
          "github".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "qoder.com".to_string(),
        "qoder.cn".to_string(),
        "github.com".to_string(),
        "accounts.google.com".to_string(),
        "aliyun.com".to_string(),
        "alicdn.com".to_string(),
      ],
    },
    // Claude Duet (Anthropic personal agent, launched 2026-10): web
    // entry is claude.ai/duet (verified from the product page
    // claude.com/product/claude-duet, whose links point there).
    // Login is the Claude account (email magic link / Google).
    // WebView-isolated like the other generic web providers.
    ProviderSpec {
      info: ProviderInfo {
        id: ProviderId::duet(),
        name: "Claude Duet".to_string(),
        short_name: "Duet".to_string(),
        enabled: true,
        status_text: "网页隔离".to_string(),
        entry_url: "https://claude.ai/duet".to_string(),
        homepage_url: "https://claude.com/product/claude-duet".to_string(),
        callback_origins: vec![
          "https://claude.ai".to_string(),
          "https://claude.com".to_string(),
        ],
        verified_methods: vec![
          "email".to_string(),
          "google".to_string(),
          "cookie".to_string(),
        ],
        is_custom: false,
      },
      allowed_hosts: vec![
        "claude.ai".to_string(),
        "claude.com".to_string(),
        "anthropic.com".to_string(),
        "accounts.google.com".to_string(),
        "appleid.apple.com".to_string(),
        "idmsa.apple.com".to_string(),
      ],
    },
  ]
}

static CUSTOM_PROVIDERS_REGISTRY: OnceLock<RwLock<Vec<ProviderSpec>>> = OnceLock::new();

fn custom_registry() -> &'static RwLock<Vec<ProviderSpec>> {
  CUSTOM_PROVIDERS_REGISTRY.get_or_init(|| RwLock::new(Vec::new()))
}

pub fn sync_custom_providers(records: &[crate::storage::CustomProviderRecord]) {
  let specs = records
    .iter()
    .filter_map(|rec| {
      let id = ProviderId::parse(&rec.id).filter(|p| p.is_custom())?;
      let parsed = Url::parse(rec.entry_url.trim()).ok()?;
      if parsed.scheme() != "https" {
        return None;
      }
      let host = parsed.host_str()?.trim().to_ascii_lowercase();
      if host.is_empty() {
        return None;
      }
      let origin = parsed.origin().ascii_serialization();
      let mut allowed = vec![host];
      for extra in &rec.allowed_hosts {
        let clean = extra.trim().trim_start_matches('.').to_ascii_lowercase();
        if !clean.is_empty() && !allowed.contains(&clean) {
          allowed.push(clean);
        }
      }
      if !allowed.iter().any(|h| h == "*") {
        allowed.push("*".to_string());
      }
      let short_name = if rec.short_name.trim().is_empty() {
        rec.name.trim().to_string()
      } else {
        rec.short_name.trim().to_string()
      };
      Some(ProviderSpec {
        info: ProviderInfo {
          id,
          name: rec.name.trim().to_string(),
          short_name,
          enabled: true,
          status_text: "自定义站点".to_string(),
          entry_url: parsed.to_string(),
          homepage_url: origin.clone(),
          callback_origins: vec![origin],
          verified_methods: vec!["email".to_string(), "cookie".to_string()],
          is_custom: true,
        },
        allowed_hosts: allowed,
      })
    })
    .collect::<Vec<_>>();
  if let Ok(mut guard) = custom_registry().write() {
    *guard = specs;
  }
}

pub fn resolve_provider(id: &ProviderId) -> Option<ProviderSpec> {
  if id.is_builtin() {
    return builtin_provider_specs()
      .into_iter()
      .find(|p| &p.info.id == id);
  }
  if id.is_custom() {
    if let Ok(guard) = custom_registry().read() {
      return guard.iter().find(|p| &p.info.id == id).cloned();
    }
  }
  None
}

pub fn all_provider_infos() -> Vec<ProviderInfo> {
  let mut list: Vec<ProviderInfo> = builtin_provider_specs()
    .into_iter()
    .map(|p| p.info)
    .collect();
  if let Ok(guard) = custom_registry().read() {
    list.extend(guard.iter().map(|p| p.info.clone()));
  }
  list
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavigationDecision {
  AllowBlank,
  AllowHttps,
  ExternalGoogleOAuth,
  /// Cookie-only providers (Gemini/Claude/ChatGPT): their sign-in
  /// pages/hosts must never render in-app (and never escape
  /// externally). Callers close/hide the WebView, mark the account
  /// logged out and route the user to the Cookie-import card.
  BlockCookieOnly,
  Deny,
}

pub fn host_matches(host: &str, domain: &str) -> bool {
  if host.eq_ignore_ascii_case(domain) {
    return true;
  }
  let suffix = format!(".{}", domain.to_ascii_lowercase());
  host.to_ascii_lowercase().ends_with(&suffix)
}

pub(crate) const EMBEDDED_WIDGET_HOSTS: &[&str] = &[
  "challenges.cloudflare.com",
  "turnstile.cloudflare.com",
  "hcaptcha.com",
  "recaptcha.net",
  "recaptcha.google.com",
  "gstatic.com",
  "fbsbx.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "friendlycaptcha.com",
  "geetest.com",
  "captcha-delivery.com",
  "firebaseapp.com",
  "stripe.com",
  "stripecdn.com",
];

fn is_embedded_widget_url(url: &Url, host: &str) -> bool {
  if EMBEDDED_WIDGET_HOSTS.iter().any(|allowed| host_matches(host, allowed)) {
    return true;
  }
  (host.eq_ignore_ascii_case("www.google.com") || host.eq_ignore_ascii_case("google.com"))
    && url.path().starts_with("/recaptcha")
}

/// Login-related navigation (IdP / OAuth / SSO / captcha) must stay inside
/// the account WebView: if it escapes to the system browser, the resulting
/// session cookie never lands in the account profile and binding fails.
/// Message-area links are the opposite (opened externally by the UI layer).
pub fn is_login_related_url(url: &Url) -> bool {
  if url.scheme() != "https" {
    return false;
  }
  let host = url.host_str().unwrap_or("").to_ascii_lowercase();
  const LOGIN_HOSTS: &[&str] = &[
    "open.weixin.qq.com",
    "graph.qq.com",
    "auth.alipay.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "login.microsoftonline.com",
    "login.live.com",
    "accounts.google.com",
    "github.com",
  ];
  if LOGIN_HOSTS.iter().any(|h| host_matches(&host, h)) {
    return true;
  }
  let host_hit = ["login", "auth", "sso", "passport", "accounts", "oauth", "signin", "captcha", "verify"]
    .iter()
    .any(|k| host.split('.').any(|label| label.contains(k)));
  if host_hit {
    return true;
  }
  let path = url.path().to_ascii_lowercase();
  let query = url.query().unwrap_or("").to_ascii_lowercase();
  ["/login", "/signin", "/sign-in", "/oauth", "/authorize", "/auth/", "/sso", "/passport", "/callback", "/verify", "/captcha"]
    .iter()
    .any(|k| path.contains(k))
    || query.contains("redirect_uri=")
    || query.contains("oauth")
}

/// Google sign-in support hosts that bounce around during an in-WebView
/// Google login (consent, account chooser, token endpoints). They must
/// stay inside the account profile for providers whose Google login is
/// internal (Gemini and every provider listing accounts.google.com).
pub fn is_google_auth_support_host(host: &str) -> bool {
  const SUPPORT_HOSTS: &[&str] = &[
    "accounts.google.com",
    "accounts.youtube.com",
    "myaccount.google.com",
    "consent.google.com",
    "oauth2.googleapis.com",
    "gds.google.com",
    "apis.google.com",
    "ssl.gstatic.com",
    "www.gstatic.com",
  ];
  SUPPORT_HOSTS.iter().any(|h| host_matches(host, h))
}

/// True when this provider's Google login belongs inside the account
/// WebView: every provider (incl. custom "*") whose allowed_hosts
/// already list accounts.google.com. Gemini stays in this set only
/// for the support hosts (consent etc.) and the zero-injection guard:
/// the exact accounts.google.com sign-in host is blocked earlier in
/// classify_top_level_url because Gemini sign-in is cookie-only.
/// Only the remaining providers (Muse/Hark/Cue/Dot dedicated browser
/// OAuth, and sites with no Google login) may route Google OAuth out
/// of the WebView.
pub fn google_login_is_internal(spec: &ProviderSpec) -> bool {
  spec.info.id.is_gemini()
    || spec
      .allowed_hosts
      .iter()
      .any(|h| h == "*" || host_matches("accounts.google.com", h))
}

/// True when a cookie-only provider's WebView must never render
/// this URL: Gemini's exact accounts.google.com sign-in host,
/// Claude's own /login page plus that Google host, and ChatGPT's
/// auth.openai.com / accounts.google.com sign-in hosts plus the
/// chatgpt.com login paths. Shared by the navigation classifier
/// and the page-load callbacks (redirects may skip the navigation
/// callback). Provider id is the first condition, so Dot (shared
/// chatgpt.com host), Duet (shared claude.ai host) and the
/// internal-Google-login providers are untouched.
pub fn is_cookie_only_blocked_url(provider_id: &ProviderId, url: &Url) -> bool {
  let Some(host) = url.host_str() else {
    return false;
  };
  if provider_id.is_gemini() {
    return host.eq_ignore_ascii_case("accounts.google.com");
  }
  if provider_id.is_claude() {
    return host.eq_ignore_ascii_case("accounts.google.com")
      || (host_matches(host, "claude.ai")
        && (url.path() == "/login" || url.path().starts_with("/login/")));
  }
  if provider_id.is_chatgpt() {
    return host.eq_ignore_ascii_case("auth.openai.com")
      || host.eq_ignore_ascii_case("accounts.google.com")
      || (host.eq_ignore_ascii_case("chatgpt.com")
        && (url.path() == "/auth/login" || url.path().starts_with("/auth/login/")));
  }
  false
}

pub fn classify_top_level_url(spec: &ProviderSpec, url: &Url, allow_blank: bool) -> NavigationDecision {
  let raw = url.as_str();
  if raw == "about:srcdoc"
    || raw.starts_with("blob:https://")
    || raw.starts_with("blob:null/")
  {
    return NavigationDecision::AllowBlank;
  }
  if allow_blank && raw == "about:blank" {
    return NavigationDecision::AllowBlank;
  }
  if url.scheme() != "https" {
    return NavigationDecision::Deny;
  }
  let Some(host) = url.host_str() else {
    return NavigationDecision::Deny;
  };
  // Cookie-only gate, first condition is the provider: the sign-in
  // pages/hosts are blocked in-app and must not fall through to
  // ExternalGoogleOAuth either. Gemini blocks accounts.google.com
  // (allowed_hosts keeps it for cookie-import validation and the
  // support hosts below; this explicit check overrides it).
  // Claude lists no auth domain: its own /login page and the
  // Google sign-in host are both blocked. ChatGPT blocks
  // auth.openai.com (kept in allowed_hosts for cookie-import
  // validation), accounts.google.com (social sign-in entry) and
  // the chatgpt.com login paths. Grok/Manus/Qoder/Duet/custom
  // keep their internal Google login (Duet shares claude.ai but
  // is a different provider id), and Dot keeps its own
  // auth.openai.com handling untouched.
  if is_cookie_only_blocked_url(&spec.info.id, url) {
    return NavigationDecision::BlockCookieOnly;
  }
  if host_matches(host, "accounts.google.com") && !google_login_is_internal(spec) {
    return NavigationDecision::ExternalGoogleOAuth;
  }
  // Internal Google login (Grok, Manus, Qoder, Duet, custom):
  // accounts.google.com is in allowed_hosts, so it falls through to
  // AllowHttps; support hosts (consent etc., also for Gemini) bounce
  // inside the same profile too.
  if is_google_auth_support_host(host) && google_login_is_internal(spec) {
    return NavigationDecision::AllowHttps;
  }
  if spec
    .allowed_hosts
    .iter()
    .any(|allowed| allowed == "*" || host_matches(host, allowed))
    || is_embedded_widget_url(url, host)
  {
    NavigationDecision::AllowHttps
  } else {
    NavigationDecision::Deny
  }
}

#[allow(dead_code)] // retained for dedicated OAuth callback-origin checks
pub fn is_verified_callback_origin(spec: &ProviderSpec, url: &Url) -> bool {
  if url.scheme() != "https" {
    return false;
  }
  let origin = url.origin().ascii_serialization();
  spec
    .info
    .callback_origins
    .iter()
    .any(|allowed| allowed.eq_ignore_ascii_case(&origin))
}

#[cfg(test)]
mod today_provider_tests {
  use super::*;

  fn today_spec() -> ProviderSpec {
    builtin_provider_specs()
      .into_iter()
      .find(|spec| spec.info.id.as_str() == "today")
      .expect("today provider spec")
  }

  #[test]
  fn today_cn_generic_web_parity_with_workbuddy() {
    // Restored 2027-01-02 as a mature generic web provider (the
    // WorkBuddy shape): is_generic_web is the single switch behind
    // generic-probe login judgement, manual confirm eligibility and
    // green-travels-with-cookie sync, so Today must stay in it.
    let today = ProviderId::today();
    assert!(today.is_builtin());
    assert!(today.is_generic_web());
    assert!(!today.is_cookie_only());
    assert_eq!(ProviderId::parse("today"), Some(today));
    assert!(ProviderId::workbuddy().is_generic_web());
  }

  #[test]
  fn today_cn_spec_order_entry_and_methods() {
    let specs = builtin_provider_specs();
    let ids: Vec<&str> = specs.iter().map(|s| s.info.id.as_str()).collect();
    let pos = |id: &str| ids.iter().position(|x| *x == id).expect(id);
    // Add-list order: after Lingguang, before Yuanbao.
    assert!(pos("lingguang") < pos("today") && pos("today") < pos("yuanbao"));

    let spec = today_spec();
    assert!(spec.info.enabled);
    assert_eq!(spec.info.entry_url, "https://todayai.cn/");
    assert!(
      spec
        .info
        .callback_origins
        .iter()
        .any(|o| o == "https://www.todayai.cn"),
      "callback_origins must include www: {:?}",
      spec.info.callback_origins
    );
    // Only evidenced Chinese-entry methods are claimed.
    assert_eq!(
      spec.info.verified_methods,
      vec!["phone".to_string(), "cookie".to_string()]
    );
  }

  #[test]
  fn today_cn_cookie_hosts_enumerate_auth_and_api() {
    // cookie_hosts drives encrypted-sync cookie collection (mobile
    // export is URL-scoped per host), so the auth/api subdomains
    // must be enumerated explicitly, and the defensive WeChat QR
    // hosts stay allowed.
    let spec = today_spec();
    for host in [
      "todayai.cn",
      "auth.todayai.cn",
      "api.todayai.cn",
      "today.ai",
      "qq.com",
      "tencent.com",
    ] {
      assert!(
        spec.allowed_hosts.iter().any(|h| h == host),
        "allowed_hosts missing {host}: {:?}",
        spec.allowed_hosts
      );
      assert!(
        spec.cookie_hosts().iter().any(|h| h == host),
        "cookie_hosts missing {host}"
      );
    }
  }

  #[test]
  fn today_cn_navigation_stays_internal() {
    let spec = today_spec();
    for url in [
      "https://todayai.cn/",
      "https://auth.todayai.cn/login",
      "https://api.todayai.cn/",
      "https://today.ai/",
      "https://open.weixin.qq.com/connect/qrconnect",
    ] {
      assert_eq!(
        classify_top_level_url(&spec, &Url::parse(url).unwrap(), false),
        NavigationDecision::AllowHttps,
        "{url} must stay in the account WebView"
      );
    }
    assert_eq!(
      classify_top_level_url(
        &spec,
        &Url::parse("https://example.com/article").unwrap(),
        false
      ),
      NavigationDecision::Deny
    );
  }
}
