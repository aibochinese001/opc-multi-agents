// Mobile startup-restore loop guard.
//
// Android may kill the whole process while an account page is open
// (memory pressure); the saved UI state then auto-reopens the same
// account on the next launch. If that reopen is killed again before
// it stabilizes, restoring forever just loops the kill.
//
// Counting backoff (not a one-strike stop): the attempt is recorded
// before reopening and cleared after MOBILE_RESTORE_STABLE_MS of
// stable running (or when the user explicitly navigates away), so
// finding the same target's record at startup means the previous
// auto-restore never stabilized. The first two such failures still
// restore, after a short backoff delay, because a single transient
// kill (session failure, auth flip, OOM elsewhere) must not drop
// the user back to the list. Only MOBILE_RESTORE_MAX_FAILURES
// consecutive unstabilized restores stop at the list with a manual
// entry; the blocked record is kept so later launches also wait
// for the user, and a manual open that stabilizes clears it.

export type MobileRestoreAttempt = {
  target: string;
  startedAt: number;
  /// Consecutive auto-restores of this target that never reached
  /// the stable window, including the recorded one. Records written
  /// by older builds have no count and count as one.
  failures?: number;
  /// True once the failure budget is exhausted: startup stays on
  /// the list until the user opens the target manually.
  blocked?: boolean;
};

export const MOBILE_RESTORE_STABLE_MS = 60_000;
export const MOBILE_RESTORE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
export const MOBILE_RESTORE_MAX_FAILURES = 3;
/// Backoff before retrying after the 1st / 2nd unstabilized
/// restore (index = failures already recorded). The delay lets a
/// transient backend/session failure settle instead of reopening
/// into the same kill, without stranding the user on the list.
export const MOBILE_RESTORE_BACKOFF_MS = [0, 1_200, 3_000];

export function mobileRestoreTargetForAccount(
  providerId: string,
  uuid: string
): string {
  return `account:${providerId}:${uuid}`;
}

export function mobileRestoreTargetForGroup(groupId: string): string {
  return `group:${groupId}`;
}

export type MobileRestoreDecision = {
  action: "restore" | "block";
  /// Record to persist now (for "block", the kept blocked record).
  attempt: MobileRestoreAttempt | null;
  /// Wait this long before reopening (counting backoff).
  delayMs: number;
  /// Consecutive unstabilized restores including this decision.
  failures: number;
};

/// Decide whether this launch may auto-restore `target`. A previous
/// attempt for the same target that was never cleared (the process
/// died before the stable window elapsed) counts as one failure;
/// records for other targets or older than the UI-state horizon do
/// not. Restoring is allowed with backoff until the failure budget
/// is exhausted, then the launch blocks on the list for a manual
/// open. When allowed, `attempt` is the record to persist now.
export function decideMobileRestore(
  prev: MobileRestoreAttempt | null,
  target: string,
  now: number
): MobileRestoreDecision {
  const sameTarget =
    prev !== null &&
    prev.target === target &&
    typeof prev.startedAt === "number" &&
    now - prev.startedAt <= MOBILE_RESTORE_MAX_AGE_MS;
  if (!sameTarget || !prev) {
    return {
      action: "restore",
      attempt: { target, startedAt: now, failures: 1 },
      delayMs: 0,
      failures: 1,
    };
  }
  const prevFailures = Math.max(1, Math.floor(prev.failures ?? 1) || 1);
  if (prev.blocked || prevFailures >= MOBILE_RESTORE_MAX_FAILURES) {
    return {
      action: "block",
      attempt: {
        target,
        startedAt: now,
        failures: prevFailures,
        blocked: true,
      },
      delayMs: 0,
      failures: prevFailures,
    };
  }
  const failures = prevFailures + 1;
  return {
    action: "restore",
    attempt: { target, startedAt: now, failures },
    delayMs:
      MOBILE_RESTORE_BACKOFF_MS[
        Math.min(prevFailures, MOBILE_RESTORE_BACKOFF_MS.length - 1)
      ] ?? 0,
    failures,
  };
}
