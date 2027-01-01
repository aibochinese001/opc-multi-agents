import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  loadDirectDrafts,
  saveDirectDrafts,
  loadDirectScrollEntries,
  saveDirectScrollEntries,
  DIRECT_DRAFTS_KEY,
  DIRECT_SCROLL_KEY,
} from "../src/directDraftStore.ts";
import { shouldDeferDirectStageSnapshot } from "../src/cueAuthDefer.ts";

function fakeStorage() {
  const map = new Map();
  return {
    map,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

const now = 10_000_000_000;

test("draft round-trips per account and empty drafts are dropped", () => {
  const storage = fakeStorage();
  saveDirectDrafts(
    { "muse:u1": "未发送的草稿", "hark:u2": "", "cue:u3": "hello" },
    storage,
    now
  );
  assert.deepEqual(loadDirectDrafts(storage, now), {
    "muse:u1": "未发送的草稿",
    "cue:u3": "hello",
  });
  // Sending clears the stored draft so it cannot resurrect.
  saveDirectDrafts({ "muse:u1": "" }, storage, now + 1000);
  assert.deepEqual(loadDirectDrafts(storage, now + 1000), {});
  assert.equal(storage.getItem(DIRECT_DRAFTS_KEY), null);
});

test("corrupt or expired draft storage loads clean", () => {
  const storage = fakeStorage();
  storage.setItem(DIRECT_DRAFTS_KEY, "{not json");
  assert.deepEqual(loadDirectDrafts(storage, now), {});
  storage.setItem(
    DIRECT_DRAFTS_KEY,
    JSON.stringify({
      "muse:old": { text: "stale", updatedAt: now - 31 * 24 * 3600 * 1000 },
      "muse:new": { text: "fresh", updatedAt: now },
      "muse:bad": { text: 42, updatedAt: now },
    })
  );
  assert.deepEqual(loadDirectDrafts(storage, now), { "muse:new": "fresh" });
});

test("scroll positions round-trip for direct chats only", () => {
  const storage = fakeStorage();
  saveDirectScrollEntries(
    {
      "direct:muse:u1": { scrollTop: 1234, atBottom: false },
      "group:g1": { scrollTop: 99, atBottom: true },
    },
    storage,
    now
  );
  const loaded = loadDirectScrollEntries(storage, now);
  assert.deepEqual(Object.keys(loaded), ["direct:muse:u1"]);
  assert.equal(loaded["direct:muse:u1"].scrollTop, 1234);
  assert.equal(loaded["direct:muse:u1"].atBottom, false);
  assert.ok(storage.getItem(DIRECT_SCROLL_KEY));
});

const stage = (overrides = {}) => ({
  authState: "authenticated",
  lightweightChat: true,
  quotaText: "quota",
  activeTopicId: "t1",
  messages: [{ id: "m1", status: "done", content: "hi" }],
  ...overrides,
});

test("cue-auth defer: unchanged snapshot does not rebuild", () => {
  assert.equal(
    shouldDeferDirectStageSnapshot({
      prev: stage(),
      next: stage(),
      composerFocused: false,
    }),
    true
  );
});

test("cue-auth defer: streaming growth defers while generating/typing", () => {
  const prev = stage({
    messages: [{ id: "m1", status: "streaming", content: "partial" }],
  });
  const next = stage({
    messages: [{ id: "m1", status: "streaming", content: "partial reply grows" }],
  });
  assert.equal(
    shouldDeferDirectStageSnapshot({ prev, next, composerFocused: false }),
    true
  );
  assert.equal(
    shouldDeferDirectStageSnapshot({
      prev: stage(),
      next: stage({ quotaText: "quota changed" }),
      composerFocused: true,
    }),
    true
  );
  // Not typing and not generating: quota change may render.
  assert.equal(
    shouldDeferDirectStageSnapshot({
      prev: stage(),
      next: stage({ quotaText: "quota changed" }),
      composerFocused: false,
    }),
    false
  );
});

test("cue-auth defer: terminal and auth changes render immediately", () => {
  const streaming = stage({
    messages: [{ id: "m1", status: "streaming", content: "partial" }],
  });
  const done = stage({
    messages: [{ id: "m1", status: "done", content: "partial reply" }],
  });
  assert.equal(
    shouldDeferDirectStageSnapshot({
      prev: streaming,
      next: done,
      composerFocused: true,
    }),
    false
  );
  assert.equal(
    shouldDeferDirectStageSnapshot({
      prev: stage(),
      next: stage({ authState: "logged_out" }),
      composerFocused: true,
    }),
    false
  );
  assert.equal(
    shouldDeferDirectStageSnapshot({
      prev: stage(),
      next: stage({
        messages: [
          { id: "m1", status: "done", content: "hi" },
          { id: "m2", status: "sending", content: "" },
        ],
      }),
      composerFocused: true,
    }),
    false
  );
});

test("main wiring: restore, draft and defer paths are connected", () => {
  const main = readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
  // Drafts seeded from storage, persisted on input, flushed on hide.
  assert.match(main, /cueDirectDrafts[^=]*= loadDirectDrafts\(\)/);
  assert.match(main, /cueDirectDrafts\[activeDraftKey\] = cueDirectInput\.value;\s*scheduleDirectDraftPersistence\(\)/);
  assert.match(main, /visibilityState === "hidden"[\s\S]{0,120}flushDirectDraftPersistence\(\)/);
  // Transient failure keeps the open-session target; only the
  // explicit-back path clears it.
  assert.match(main, /mobileUiOpenAccount &&\s*mobileTab === "messages"/);
  assert.match(main, /modal\.kind === "cue-auth" && modalReturnStack\.length === 0[\s\S]{0,80}clearMobileUiAccountExplicitly\(\)/);
  // Restore reopens the session modal itself.
  assert.match(main, /saved\.sessionModal \|\| usesNativeDirectStage\(refreshed\) \|\| ext/);
  // Lightweight stage survives an auth flip.
  assert.match(main, /lightweightSession =\s*\(acc\.providerId === "muse" \|\| acc\.providerId === "hark"\)/);
  // cue-auth signature deferral is consulted for snapshots.
  assert.match(main, /shouldDeferDirectStageStateChanged\(prevSnapshot, nextSnapshot\)/);
});
