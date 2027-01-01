#!/usr/bin/env node
// External-navigation guard.
//
// Hard rule: entering an agent page (account WebView, web login,
// single chat) must never jump to the system browser or another app;
// the session cookie would land outside the account profile and the
// in-app page hangs on "Verifying session…". Only explicitly external
// user entries may leave the app: agent guide / IDE / merchant
// (data-yunzhi-url, locked to three URLs below), official site,
// payment, legal pages, update download, user center, main-UI chat
// Markdown links the user taps, downloaded-file opening, and the
// dedicated Muse/Hark/Cue/Dot browser-OAuth flows (explicit login
// button + callback).
//
// This check scans every external-open call site and compares it
// against the registered inventory below. A new call site, or one
// more occurrence in a registered file, fails the build until it is
// reviewed and registered here with a reason.
//
// Usage: node scripts/check-external-navigation.mjs [repo-root]
// The optional root lets you verify the guard against an older
// revision checked out elsewhere; it should fail there.
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { dirname, join, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : join(dirname(fileURLToPath(import.meta.url)), "..");

const PATTERNS = [
  "open_external_url",
  "open_external_browser",
  "open::that",
  "ACTION_VIEW",
  "UIApplication.shared.open",
  "open_auth_tab",
  "openAuthTab",
  "authenticate_web_session",
  "ASWebAuthenticationSession",
  "CustomTabsIntent",
  "open_official_site",
];

// Registered inventory: file -> pattern -> { count, why }.
// Counts include definitions/bridge declarations in that file.
const REGISTERED = {
  "src/main.ts": {
    open_external_url: { count: 8, why: "yunzhi guide/IDE/merchant, update download, legal, payment x2, cue explicit open, user center, chat Markdown link tap" },
    open_official_site: { count: 1, why: "explicit official-site button" },
  },
  "src-tauri/src/desktop_tools.rs": {
    "open::that": { count: 2, why: "user-approved desktop tool opening local target/settings" },
  },
  "src-tauri/src/lib.rs": {
    open_external_url: { count: 4, why: "Tauri command definition/registration + forgot-PIN OAuth authorize (dedicated browser OAuth)" },
    open_official_site: { count: 3, why: "Tauri command definition/registration" },
  },
  "src-tauri/src/platform.rs": {
    open_external_browser: { count: 1, why: "shared external-browser helper definition" },
    "open::that": { count: 5, why: "browser helper + open local folder/file" },
    ASWebAuthenticationSession: { count: 2, why: "macOS dedicated browser-OAuth helper" },
  },
  "src-tauri/src/session_manager/auth_providers.rs": {
    open_external_url: { count: 1, why: "Dot iOS dedicated OAuth (localhost callback)" },
    open_external_browser: { count: 5, why: "Hark/Muse/Cue/Dot dedicated desktop browser OAuth" },
    open_auth_tab: { count: 3, why: "Hark/Cue/Dot Android Custom Tab dedicated OAuth" },
    authenticate_web_session: { count: 1, why: "Cue iOS ASWebAuth dedicated OAuth" },
    ASWebAuthenticationSession: { count: 1, why: "comment explaining Dot iOS limitation" },
  },
  "src-tauri/src/session_manager/bridges_im.rs": {
    "open::that": { count: 3, why: "open local extension directory" },
  },
  "src-tauri/src/session_manager/cloud_sync.rs": {
    open_external_url: { count: 2, why: "explicit account authorize (user center) entries" },
  },
  "src-tauri/src/session_manager/webview_lifecycle.rs": {
    open_external_url: { count: 2, why: "official site (mobile) + Muse iOS dedicated Google OAuth" },
    open_external_browser: { count: 1, why: "official site (desktop)" },
    open_auth_tab: { count: 2, why: "Hark/Muse Android Custom Tab dedicated OAuth" },
    authenticate_web_session: { count: 1, why: "Hark iOS ASWebAuth dedicated OAuth" },
    open_official_site: { count: 1, why: "official-site command implementation" },
  },
  "src-tauri/src/updater.rs": {
    open_external_url: { count: 3, why: "shared helper definition + update download" },
    open_external_browser: { count: 1, why: "shared helper desktop branch" },
    "open::that": { count: 4, why: "open downloaded update package/folder" },
  },
  "src-tauri/plugins/account-session/android/src/main/java/com/ldjx/accountmanager/AccountSessionPlugin.kt": {
    ACTION_VIEW: { count: 3, why: "openExternalUrl bridge, Custom Tab fallback, APK install" },
    openAuthTab: { count: 1, why: "Custom Tab bridge definition" },
    CustomTabsIntent: { count: 3, why: "Custom Tab dedicated OAuth" },
  },
  "src-tauri/plugins/account-session/android/src/main/java/com/ldjx/accountmanager/AccountWebActivity.kt": {
    ACTION_VIEW: { count: 3, why: "open downloaded file / downloads folder only" },
  },
  "src-tauri/plugins/account-session/ios/Sources/AccountSessionPlugin.swift": {
    "UIApplication.shared.open": { count: 1, why: "openExternalUrl bridge" },
    ASWebAuthenticationSession: { count: 5, why: "dedicated OAuth session bridge" },
  },
  "src-tauri/plugins/account-session/src/lib.rs": {
    open_external_url: { count: 1, why: "mobile bridge definition" },
    open_auth_tab: { count: 1, why: "mobile bridge definition" },
    openAuthTab: { count: 1, why: "mobile bridge command name" },
    authenticate_web_session: { count: 1, why: "mobile bridge definition" },
  },
};

// data-yunzhi-url is locked to exactly these explicit entries.
const ALLOWED_YUNZHI_URLS = new Set([
  "https://muse.yunzhi.dev",
  "https://it.yunzhi.dev/ide",
  "https://it.yunzhi.dev/merchant",
]);

// Internal-Google-login exemptions must stay in place on all three
// platforms; removing one reintroduces the external Google jump.
const REQUIRED_MARKERS = [
  ["src-tauri/src/providers.rs", "google_login_is_internal"],
  ["src-tauri/plugins/account-session/android/src/main/java/com/ldjx/accountmanager/AccountWebActivity.kt", "googleLoginIsInternal(spec)"],
  ["src-tauri/plugins/account-session/ios/Sources/AccountWebViewController.swift", "googleLoginIsInternal()"],
];

const errors = [];
const roots = ["src", "src-tauri/src", "src-tauri/plugins/account-session"];
const exts = new Set([".rs", ".kt", ".swift", ".ts"]);

function walk(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if ([...exts].some((e) => entry.name.endsWith(e))) out.push(full);
  }
  return out;
}

let scanned = 0;
for (const root of roots) {
  for (const file of walk(join(repoRoot, root))) {
    const rel = relative(repoRoot, file).split("\\").join("/");
    const source = readFileSync(file, "utf8");
    for (const pattern of PATTERNS) {
      const count = source.split(pattern).length - 1;
      if (count === 0) continue;
      scanned += count;
      const registered = REGISTERED[rel]?.[pattern];
      if (!registered) {
        errors.push(`${rel}: unregistered external-open call site "${pattern}" x${count}`);
      } else if (count > registered.count) {
        errors.push(
          `${rel}: "${pattern}" x${count} exceeds registered x${registered.count} (${registered.why})`
        );
      }
    }
    if (rel === "src/main.ts") {
      for (const m of source.matchAll(/data-yunzhi-url="([^"]+)"/g)) {
        if (!ALLOWED_YUNZHI_URLS.has(m[1])) {
          errors.push(`src/main.ts: data-yunzhi-url not in locked set: ${m[1]}`);
        }
      }
    }
  }
}

for (const [rel, marker] of REQUIRED_MARKERS) {
  const full = join(repoRoot, rel);
  if (!existsSync(full) || !readFileSync(full, "utf8").includes(marker)) {
    errors.push(`${rel}: missing internal-Google-login exemption marker "${marker}"`);
  }
}

if (errors.length > 0) {
  console.error("check-external-navigation: FAIL");
  for (const e of errors) console.error(`  - ${e}`);
  console.error(
    "Agent pages must not jump external. Review the call site; if it is an explicitly external user entry or a dedicated browser-OAuth flow, register it in scripts/check-external-navigation.mjs with a reason."
  );
  process.exit(1);
}

console.log(
  `check-external-navigation: OK - ${scanned} registered external-open occurrence(s), yunzhi entries locked, internal Google login exemptions present (${repoRoot})`
);
