import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const mainSource = readFileSync(join(repoRoot, "src/main.ts"), "utf8");
const i18nSource = readFileSync(join(repoRoot, "src/i18n.ts"), "utf8");

test("gemini drawer buttons are bound outside activeDirectTarget (web mode)", () => {
  // Regression: in web mode activeDirectTarget is null, so handlers
  // bound only inside that block left the detail-drawer Gemini
  // import/logout buttons dead.
  const marker = "// Gemini cookie import / logout must also work in web mode";
  const markerIdx = mainSource.indexOf(marker);
  assert.ok(markerIdx > 0, "standalone gemini binding block missing");
  const activeBlockIdx = mainSource.indexOf("if (activeDirectTarget) {");
  assert.ok(activeBlockIdx > 0 && activeBlockIdx < markerIdx);
  const beforeMarker = mainSource.slice(activeBlockIdx, markerIdx);
  for (const id of [
    "#gemini-toggle-paste-btn",
    "#gemini-import-cookie-btn",
    "#gemini-logout-btn",
    "#gemini-cookie-input",
  ]) {
    assert.ok(
      !beforeMarker.includes(`querySelector("${id}")`),
      `${id} still bound only inside activeDirectTarget`
    );
    assert.ok(
      mainSource.slice(markerIdx).includes(`"${id}"`),
      `${id} not bound in standalone block`
    );
  }
  const block = mainSource.slice(markerIdx, markerIdx + 6000);
  // Bound against the current account, not activeDirectTarget.
  assert.ok(block.includes("state.activeAccount?.providerId === \"gemini\""));
  assert.ok(block.includes("uuid: geminiAuthUuid"));
  // Web-mode drawer opens the native card modal with the paste box.
  assert.ok(block.includes("geminiShowCookiePaste = true"));
  assert.ok(block.includes("kind: \"cue-auth\""));
  assert.ok(block.includes("providerId: \"gemini\""));
  // Duplicate ids (drawer + stage/modal) all get handlers.
  assert.ok(block.includes("querySelectorAll<HTMLButtonElement>(\"#gemini-toggle-paste-btn\")"));
  assert.ok(block.includes("querySelectorAll<HTMLButtonElement>(\"#gemini-import-cookie-btn\")"));
  assert.ok(block.includes("querySelectorAll<HTMLButtonElement>(\"#gemini-logout-btn\")"));
});

test("gemini identity backend strings have exact English entries", () => {
  for (const key of [
    "身份不一致：当前登录的是其他 Google 账号，与该账号绑定的目标账号不同；已保留原登录态，未标记登出，请重新导入目标账号 Cookie",
    "身份不一致：检测到多个可用的 Google 账号，尚未绑定目标账号；请只导入目标账号的 Cookie，避免串号",
    "Gemini 页面可用但未能确认账号身份，已保留原登录态，请重新导入目标账号 Cookie 确认",
    "该服务暂不支持原生协议单聊",
  ]) {
    assert.ok(
      i18nSource.includes(JSON.stringify(key)),
      `backend string not covered: ${key}`
    );
  }
});

test("gemini is cookie-only in the frontend", () => {
  // No in-app web sign-in affordance or copy remains.
  for (const gone of [
    "在应用内网页登录",
    "打开目标账号",
    "GEMINI_COOKIE_IMPORT_HINT",
    'entryUrl: "https://gemini.google.com/"',
  ]) {
    assert.ok(!mainSource.includes(gone), `still present: ${gone}`);
  }
  // Logged-out Gemini routes to the native Cookie card.
  assert.ok(
    mainSource.includes(
      'return Boolean(acc.lightweightChat) || acc.authState === "logged_out";'
    )
  );
  // Three-step instructions, batch step 3, unified placeholder/label.
  for (const step of [
    "1. 使用 Cookie Editor：在电脑浏览器登录 Gemini（gemini.google.com），并安装 Cookie Editor 扩展。",
    "2. 导出 JSON：须在 gemini.google.com 页面导出完整 JSON（含 OSID），不要只复制一部分；关键 Cookie 在 .google.com 域。",
    "3. 复制到这里：将导出的 JSON 整段粘贴到下方。Cookie 等同登录凭据，不要发给他人。",
    "每份账号重复第 1、2 步",
    "将第 2 步导出的完整 JSON 整段粘贴到这里",
    "导入 Gemini Cookie",
    "留空创建后需导入 Cookie 才能登录",
  ]) {
    assert.ok(mainSource.includes(step), `missing copy: ${step}`);
  }
  // Blocked-navigation signal opens the Cookie card/modal.
  assert.ok(mainSource.includes('"gemini-cookie-only-blocked"'));
  assert.ok(mainSource.includes('kind: "cue-auth", providerId: "gemini", uuid'));
  // Protocol needs-auth error offers Cookie import; waiting
  // approval still offers switching to the web page.
  assert.ok(mainSource.includes('data-gemini-open-paste="1"'));
  assert.ok(mainSource.includes("切回网页端处理"));
});

test("gemini http1 retry is a true ALPN downgrade with same DNS path", () => {
  // Android preconfigured rustls ignores reqwest http1_only():
  // the downgrade must bake alpn_protocols=[http/1.1] into the
  // preconfigured config, and the retry must not swap DNS.
  const platform = readFileSync(
    join(repoRoot, "src-tauri/src/platform.rs"),
    "utf8"
  );
  const client = readFileSync(
    join(repoRoot, "src-tauri/src/protocol_client.rs"),
    "utf8"
  );
  const gemini = readFileSync(
    join(repoRoot, "src-tauri/src/protocol_gemini.rs"),
    "utf8"
  );
  assert.ok(platform.includes("new_reqwest_client_builder_with_alpn"));
  assert.ok(
    platform.includes('REQWEST_ALPN_HTTP1_ONLY: &[&str] = &["http/1.1"]')
  );
  assert.ok(platform.includes("tls.alpn_protocols = alpn_protocols"));
  // Both halves: ALPN for Android, http1_only() for managed TLS.
  assert.ok(client.includes("new_reqwest_client_builder_with_alpn"));
  assert.ok(client.includes("builder.http1_only()"));
  // Single variable: no DNS resolver swap on the retry leg.
  const inner = client.slice(
    client.indexOf("fn build_fresh_protocol_http_client_inner"),
    client.indexOf("pub fn evict_protocol_http_client")
  );
  assert.ok(!inner.includes("dns_resolver"), "retry must keep first-attempt DNS");
  assert.ok(!inner.includes("FakeIpAwareDnsResolver"));
  // Transport failure: one backoff, one HTTP/1.1 retry, then break
  // the slot scan instead of hammering every /u/N slot.
  const probe = gemini.slice(
    gemini.indexOf("async fn probe_gemini_slots"),
    gemini.indexOf("async fn probe_with_stale_ts_fallback")
  );
  assert.ok(probe.includes("GEMINI_TRANSPORT_RETRY_BACKOFF"));
  assert.ok(probe.includes("已用 HTTP/1.1 自动重试一次"));
  assert.ok(
    /已用 HTTP\/1\.1 自动重试一次[\s\S]{0,300}?break 'slots;/.test(probe),
    "transport failure must break the slot scan"
  );
  // Body mid-reset also downgrade-retries; incomplete scan must
  // not silently bind a single unbound identity.
  assert.ok(probe.includes("scan_incomplete = true"));
  assert.ok(gemini.includes("bound_email.is_none() && found.is_some() && scan_incomplete"));
  // Every Gemini leg shares the downgrade: rotate / upload /
  // stream build true-HTTP/1.1 retry clients, and a proven
  // downgrade is remembered per route for all legs.
  assert.ok(gemini.includes("build_gemini_client(proxy_url, 20, false)"));
  assert.ok(gemini.includes("build_gemini_client(proxy_url, 25, false)"));
  assert.ok(gemini.includes("build_gemini_client(proxy_url, 150, false)"));
  assert.ok(gemini.includes("build_gemini_client(proxy_url, 150, true)"));
  assert.ok(gemini.includes("build_fresh_protocol_http_client_http1(proxy_url, 150)"));
  assert.ok(
    gemini.includes("build_fresh_protocol_http_client_http1_no_redirect(proxy_url, 150)")
  );
  assert.ok(gemini.includes("mark_gemini_http1_downgraded(proxy_url)"));
  assert.ok(gemini.includes("TransportFailedNoContent"));
});
