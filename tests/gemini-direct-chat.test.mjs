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
    "身份不一致：当前登录的是其他 Google 账号，与该账号绑定的目标账号不同；已保留原登录态，未标记登出，请切换到目标账号或重新导入目标账号 Cookie",
    "身份不一致：检测到多个可用的 Google 账号，尚未绑定目标账号；请先在应用内打开目标账号页面确认身份，避免串号",
    "Gemini 页面可用但未能确认账号身份，已保留原登录态，请在应用内打开 Gemini 页面确认",
    "该服务暂不支持原生协议单聊",
  ]) {
    assert.ok(
      i18nSource.includes(JSON.stringify(key)),
      `backend string not covered: ${key}`
    );
  }
});
