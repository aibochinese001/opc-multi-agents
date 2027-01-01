import { test } from "node:test";
import assert from "node:assert/strict";
import {
  decideMobileRestore,
  mobileRestoreTargetForAccount,
  mobileRestoreTargetForGroup,
  MOBILE_RESTORE_MAX_AGE_MS,
} from "../src/mobileRestoreGuard.ts";

const target = mobileRestoreTargetForAccount("muse", "uuid-1");
const now = 10_000_000_000;

test("first restore is allowed and records the attempt", () => {
  const d = decideMobileRestore(null, target, now);
  assert.equal(d.action, "restore");
  assert.deepEqual(d.attempt, { target, startedAt: now });
});

test("uncleared attempt for same account blocks the next restore", () => {
  const d = decideMobileRestore({ target, startedAt: now - 30_000 }, target, now);
  assert.equal(d.action, "block");
  assert.equal(d.attempt, null);
});

test("attempt for another account or group does not block", () => {
  assert.equal(
    decideMobileRestore(
      { target: mobileRestoreTargetForAccount("hark", "uuid-1"), startedAt: now - 1000 },
      target,
      now
    ).action,
    "restore"
  );
  assert.equal(
    decideMobileRestore(
      { target: mobileRestoreTargetForGroup("g1"), startedAt: now - 1000 },
      mobileRestoreTargetForGroup("g2"),
      now
    ).action,
    "restore"
  );
  assert.equal(
    decideMobileRestore(
      { target: mobileRestoreTargetForGroup("g1"), startedAt: now - 1000 },
      mobileRestoreTargetForGroup("g1"),
      now
    ).action,
    "block"
  );
});

test("stale attempt beyond the UI-state horizon does not block", () => {
  const d = decideMobileRestore(
    { target, startedAt: now - MOBILE_RESTORE_MAX_AGE_MS - 1 },
    target,
    now
  );
  assert.equal(d.action, "restore");
});
