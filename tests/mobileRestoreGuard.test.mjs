import { test } from "node:test";
import assert from "node:assert/strict";
import {
  decideMobileRestore,
  mobileRestoreTargetForAccount,
  mobileRestoreTargetForGroup,
  MOBILE_RESTORE_MAX_AGE_MS,
  MOBILE_RESTORE_MAX_FAILURES,
} from "../src/mobileRestoreGuard.ts";

const target = mobileRestoreTargetForAccount("muse", "uuid-1");
const now = 10_000_000_000;

test("first restore is allowed immediately and records the attempt", () => {
  const d = decideMobileRestore(null, target, now);
  assert.equal(d.action, "restore");
  assert.equal(d.delayMs, 0);
  assert.deepEqual(d.attempt, { target, startedAt: now, failures: 1 });
});

test("one unstabilized restore retries with backoff, not the list", () => {
  const d = decideMobileRestore(
    { target, startedAt: now - 30_000, failures: 1 },
    target,
    now
  );
  assert.equal(d.action, "restore");
  assert.ok(d.delayMs > 0);
  assert.equal(d.attempt.failures, 2);
});

test("backoff grows with consecutive failures", () => {
  const first = decideMobileRestore(
    { target, startedAt: now - 1000, failures: 1 },
    target,
    now
  );
  const second = decideMobileRestore(
    { target, startedAt: now - 1000, failures: 2 },
    target,
    now
  );
  assert.equal(second.action, "restore");
  assert.ok(second.delayMs > first.delayMs);
  assert.equal(second.attempt.failures, 3);
});

test("exhausted failure budget blocks on the list for manual entry", () => {
  const d = decideMobileRestore(
    { target, startedAt: now - 1000, failures: MOBILE_RESTORE_MAX_FAILURES },
    target,
    now
  );
  assert.equal(d.action, "block");
  assert.equal(d.attempt.blocked, true);
  assert.equal(d.attempt.target, target);
});

test("blocked record keeps blocking later launches", () => {
  const d = decideMobileRestore(
    { target, startedAt: now - 1000, failures: 3, blocked: true },
    target,
    now
  );
  assert.equal(d.action, "block");
  assert.equal(d.attempt.blocked, true);
});

test("legacy attempt without a failure count counts as one failure", () => {
  const d = decideMobileRestore({ target, startedAt: now - 1000 }, target, now);
  assert.equal(d.action, "restore");
  assert.equal(d.attempt.failures, 2);
});

test("attempt for another account or group does not block", () => {
  assert.equal(
    decideMobileRestore(
      {
        target: mobileRestoreTargetForAccount("hark", "uuid-1"),
        startedAt: now - 1000,
        failures: 3,
        blocked: true,
      },
      target,
      now
    ).action,
    "restore"
  );
  assert.equal(
    decideMobileRestore(
      {
        target: mobileRestoreTargetForGroup("g1"),
        startedAt: now - 1000,
        failures: 3,
        blocked: true,
      },
      mobileRestoreTargetForGroup("g2"),
      now
    ).action,
    "restore"
  );
});

test("stale attempt beyond the UI-state horizon does not block", () => {
  const d = decideMobileRestore(
    {
      target,
      startedAt: now - MOBILE_RESTORE_MAX_AGE_MS - 1,
      failures: 3,
      blocked: true,
    },
    target,
    now
  );
  assert.equal(d.action, "restore");
  assert.equal(d.attempt.failures, 1);
});
