import { test } from "node:test";
import assert from "node:assert/strict";
import {
  chatFilterDotKind,
  chatFilterDotLabelKey,
  isPendingAttentionKind,
} from "../src/chatFilterDot.ts";

const cases = [
  // Green = unread, red = alert, red wins when both hold.
  [{ hasUnread: true, hasAlert: false }, "unread"],
  [{ hasUnread: false, hasAlert: true }, "alert"],
  [{ hasUnread: true, hasAlert: true }, "alert"],
  [{ hasUnread: false, hasAlert: false }, null],
  // Selected category: green hides, red stays.
  [{ hasUnread: true, hasAlert: false, active: true }, null],
  [{ hasUnread: false, hasAlert: true, active: true }, "alert"],
  [{ hasUnread: true, hasAlert: true, active: true }, "alert"],
  [{ hasUnread: false, hasAlert: false, active: true }, null],
  // Unsupported categories show no dot on surfaces that pass this.
  [{ hasUnread: true, hasAlert: true, unsupported: true }, null],
];
for (const [input, expected] of cases) {
  test(`dot ${JSON.stringify(input)} -> ${expected}`, () => {
    assert.equal(chatFilterDotKind(input), expected);
  });
}

test("labels", () => {
  assert.equal(chatFilterDotLabelKey("unread"), "有新消息");
  assert.equal(chatFilterDotLabelKey("alert"), "有异常需处理");
  assert.equal(chatFilterDotLabelKey(null), "");
});

test("pending attention kinds exclude plain errors", () => {
  assert.equal(isPendingAttentionKind("unconfirmed"), true);
  assert.equal(isPendingAttentionKind("waiting_approval"), true);
  assert.equal(isPendingAttentionKind("error"), false);
  assert.equal(isPendingAttentionKind("needs_auth"), false);
  assert.equal(isPendingAttentionKind("done"), false);
  assert.equal(isPendingAttentionKind("streaming"), false);
});
