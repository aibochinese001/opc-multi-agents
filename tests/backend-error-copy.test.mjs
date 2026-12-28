import { test } from "node:test";
import assert from "node:assert/strict";
import { stripBackendErrorUrls } from "../src/backendErrorCopy.ts";

test("strips full parameterized URL from legacy transport error", () => {
  const raw =
    "拉取小豆会话失败: error sending request for url (https://api.example.com/im/chain/recent_conv?aid=1&token=secret123): connection reset";
  const cleaned = stripBackendErrorUrls(raw);
  assert.ok(!cleaned.includes("http"), cleaned);
  assert.ok(!cleaned.includes("secret123"), cleaned);
  assert.ok(!cleaned.includes("api.example.com"), cleaned);
  assert.ok(cleaned.includes("error sending request"), cleaned);
  assert.ok(cleaned.includes("connection reset"), cleaned);
});

test("Chinese punctuation terminates the URL token", () => {
  assert.equal(
    stripBackendErrorUrls("拉取失败：https://example.com/a?b=c，消息未发送，可直接重试"),
    "拉取失败：，消息未发送，可直接重试"
  );
});

test("copy without URLs is unchanged", () => {
  const copy = "小豆会话拉取暂时失败（网络），消息未发送，可直接重试";
  assert.equal(stripBackendErrorUrls(copy), copy);
});
