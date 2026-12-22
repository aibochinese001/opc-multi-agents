import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const enSource = readFileSync(join(repoRoot, "src/locales/en.ts"), "utf8");
const i18nSource = readFileSync(join(repoRoot, "src/i18n.ts"), "utf8");

function enValue(key) {
  const re = new RegExp(
    `^\\s*${JSON.stringify(key).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*:\\s*("(?:[^"\\\\]|\\\\.)*")`,
    "m"
  );
  const m = enSource.match(re);
  return m ? JSON.parse(m[1]) : undefined;
}

test("previously missing frontend keys are translated", () => {
  for (const key of [
    "主题即时生效并自动保存在本地。",
    "候场中",
    "当前已是最新版本 v{0}。",
    "服务器未发布版本信息，无法确认是否有更新。",
    "检查更新失败，请检查网络后重试。",
    "正在发送验证码…",
    "该邮箱已绑定，正在刷新账号状态…",
  ]) {
    const value = enValue(key);
    assert.ok(value, `missing ${key}`);
    assert.ok(!/[\u4e00-\u9fff]/.test(value), `still Chinese: ${key} -> ${value}`);
  }
});

test("terminology fixes", () => {
  assert.equal(enValue("在线可聊"), "Online");
  assert.equal(enValue("需重登"), "Signed out");
  assert.equal(enValue("偏低"), "Quota low");
  assert.equal(enValue("已限额"), "Rate limited");
  assert.equal(enValue("限"), "!");
  assert.equal(enValue("在应用内网页登录"), "Sign in in the in-app browser");
  assert.equal(enValue("灵光 · 蚂蚁集团"), "Lingguang · Ant Group");
  assert.ok(!enSource.includes("native protocol"));
  assert.ok(!enSource.includes("keep-alive"));
});

test("backend high-frequency and status strings are covered", () => {
  for (const key of [
    "无效的账号 UUID",
    "无效的服务标识",
    "未找到对应的服务配置",
    "未找到对应的群聊",
    "任务已取消",
    "账号别名不能为空",
    "空闲中",
    "正在联网搜索",
    "已手动停止生成",
    "已手动停止接力",
  ]) {
    assert.ok(
      i18nSource.includes(JSON.stringify(key)),
      `backend string not covered: ${key}`
    );
  }
  // Guard family + identity mismatch + failure suffix are patterns,
  // not one exact entry per action.
  assert.ok(i18nSource.includes("仅智能组织引擎主界面可以(.+)"));
  assert.ok(i18nSource.includes("身份不一致[:：]"));
  assert.ok(i18nSource.includes("translateBackendFragments"));
});

test("check-i18n passes on this tree", () => {
  const out = execFileSync(
    process.execPath,
    [join(repoRoot, "scripts/check-i18n.mjs")],
    { encoding: "utf8" }
  );
  assert.match(out, /check-i18n: ok/);
  assert.match(out, /0 residual/);
});

test("check-i18n fails when a translation is removed", () => {
  const root = mkdtempSync(join(tmpdir(), "maam-i18n-"));
  cpSync(join(repoRoot, "src"), join(root, "src"), { recursive: true });
  cpSync(join(repoRoot, "src-tauri/src"), join(root, "src-tauri/src"), {
    recursive: true,
  });
  const enPath = join(root, "src/locales/en.ts");
  const mutated = readFileSync(enPath, "utf8").replace(
    /^\s*"候场中"\s*:.*\n/m,
    ""
  );
  assert.notEqual(mutated, readFileSync(enPath, "utf8"));
  writeFileSync(enPath, mutated);
  assert.throws(
    () =>
      execFileSync(
        process.execPath,
        [join(repoRoot, "scripts/check-i18n.mjs"), root],
        { encoding: "utf8", stdio: "pipe" }
      ),
    /候场中/
  );
});
