import { test } from "node:test";
import assert from "node:assert/strict";
import {
  appLockErrorText,
  autoLockDelayMs,
  autoLockLabelKey,
  isAppLockCommandMissing,
  isLockShortcut,
  lockShortcutLabel,
  normalizeAppLockStatus,
  parseRetryAfterMs,
  validateNewPin,
} from "../src/appLockCore.ts";

test("normalize camelCase contract", () => {
  assert.deepEqual(
    normalizeAppLockStatus({
      enabled: true,
      locked: true,
      autoLockMinutes: 5,
      retryAfterMs: 30000,
    }),
    { enabled: true, locked: true, autoLockMinutes: 5, retryAfterMs: 30000 }
  );
});

test("normalize snake_case, wrappers and loose types", () => {
  assert.deepEqual(
    normalizeAppLockStatus({
      status: {
        enabled: "true",
        is_locked: 1,
        auto_lock_minutes: "15",
        retry_after_seconds: 30,
      },
    }),
    { enabled: true, locked: true, autoLockMinutes: 15, retryAfterMs: 30000 }
  );
  assert.deepEqual(normalizeAppLockStatus({ enabled: false }), {
    enabled: false,
    locked: false,
    autoLockMinutes: 5,
    retryAfterMs: 0,
  });
  assert.equal(normalizeAppLockStatus(null), null);
  assert.equal(normalizeAppLockStatus("locked"), null);
  assert.equal(normalizeAppLockStatus({ unrelated: true }), null);
});

test("command-missing detection does not fail open on plain not-found", () => {
  assert.equal(
    isAppLockCommandMissing("Command app_lock_status not found"),
    true
  );
  assert.equal(isAppLockCommandMissing("unknown command: app_lock_unlock"), true);
  assert.equal(isAppLockCommandMissing("PIN record not found"), false);
  assert.equal(isAppLockCommandMissing("PIN 不正确"), false);
});

test("retry-after parsing from objects and strings", () => {
  assert.equal(parseRetryAfterMs({ retryAfterMs: 12000 }), 12000);
  assert.equal(parseRetryAfterMs({ retry_after_seconds: 9 }), 9000);
  assert.equal(parseRetryAfterMs("retryAfterMs: 45000"), 45000);
  assert.equal(parseRetryAfterMs("尝试次数过多，请 30 秒后重试"), 30000);
  assert.equal(parseRetryAfterMs("retry in 12 seconds"), 12000);
  assert.equal(parseRetryAfterMs("PIN 不正确"), 0);
  assert.equal(parseRetryAfterMs({ retryAfterMs: 99999999 }), 3600000);
});

test("error text extraction", () => {
  assert.equal(appLockErrorText("  boom "), "boom");
  assert.equal(appLockErrorText(new Error("bad")), "bad");
  assert.equal(appLockErrorText({ message: "nope" }), "nope");
  assert.equal(appLockErrorText(null), "");
});

test("pin validation allows alphanumeric, enforces length and match", () => {
  assert.equal(validateNewPin("a1b2c3", "a1b2c3"), null);
  assert.equal(validateNewPin("123456", "123456"), null);
  assert.equal(validateNewPin("", ""), "请输入 PIN");
  assert.equal(validateNewPin("12345", "12345"), "PIN 至少 6 位，只能包含数字和字母");
  assert.equal(
    validateNewPin("abc-123", "abc-123"),
    "PIN 至少 6 位，只能包含数字和字母"
  );
  assert.equal(validateNewPin("x".repeat(65), "x".repeat(65)), "PIN 不能超过 64 位");
  assert.equal(validateNewPin("abcdef", "abcdeg"), "两次输入的 PIN 不一致");
});

test("auto-lock labels and delays", () => {
  assert.equal(autoLockLabelKey(0), "立即");
  assert.equal(autoLockLabelKey(5), "{0} 分钟");
  assert.equal(autoLockDelayMs(0), 0);
  assert.equal(autoLockDelayMs(15), 900000);
});

test("lock shortcut is Ctrl/Cmd+Shift+L only", () => {
  const base = { key: "l", ctrlKey: false, metaKey: false, altKey: false, shiftKey: true };
  assert.equal(isLockShortcut({ ...base, ctrlKey: true }), true);
  assert.equal(isLockShortcut({ ...base, key: "L", metaKey: true }), true);
  assert.equal(isLockShortcut({ ...base, ctrlKey: true, shiftKey: false }), false);
  assert.equal(isLockShortcut({ ...base, ctrlKey: true, altKey: true }), false);
  assert.equal(isLockShortcut({ ...base, ctrlKey: true, key: "k" }), false);
  assert.equal(lockShortcutLabel("macos"), "⌘⇧L");
  assert.equal(lockShortcutLabel("windows"), "Ctrl+Shift+L");
});
