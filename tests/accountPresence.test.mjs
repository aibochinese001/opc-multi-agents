import { test } from "node:test";
import assert from "node:assert/strict";
import { accountPresenceKind, accountPresenceLabelKey } from "../src/accountPresence.ts";

const cases = [
  [{ authState: "authenticated" }, "online"],
  // Page error / quota never cover green for a verified account.
  [{ authState: "authenticated", hasPageError: true }, "online"],
  [{ authState: "authenticated", quotaStatus: "critical" }, "limited"],
  [{ authState: "authenticated", quotaStatus: "low" }, "low"],
  [{ authState: "unknown" }, "unknown"],
  [{ authState: "unknown", hasPageError: true }, "offline"],
  [{ authState: "logged_out" }, "offline"],
  // Mismatch outranks green and logged-out alike.
  [{ authState: "authenticated", identityMismatch: true }, "mismatch"],
  [{ authState: "logged_out", identityMismatch: true }, "mismatch"],
  [{ authState: "unknown", identityMismatch: true }, "mismatch"],
  [{ authState: "unknown", isCustom: true }, "online"],
  [{ authState: "unknown", isCustom: true, hasPageError: true }, "offline"],
];
for (const [input, expected] of cases) {
  test(`presence ${JSON.stringify(input)} -> ${expected}`, () => {
    assert.equal(accountPresenceKind(input), expected);
  });
}
test("labels", () => {
  assert.equal(accountPresenceLabelKey("online"), "在线可聊");
  assert.equal(accountPresenceLabelKey("unknown"), "待验证");
  assert.equal(accountPresenceLabelKey("mismatch"), "身份不一致");
  assert.equal(accountPresenceLabelKey("offline"), "需重登");
});
