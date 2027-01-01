// Mobile startup-restore loop guard.
//
// Android may kill the whole process while an account page is open
// (memory pressure); the saved UI state then auto-reopens the same
// account on the next launch. If that reopen is killed again before
// it stabilizes, restoring forever just loops the kill. The attempt
// is recorded before reopening and cleared after
// MOBILE_RESTORE_STABLE_MS of stable running (or when the user
// navigates away), so finding the same target's record at startup
// means the previous auto-restore never stabilized: stay on the
// manager page this launch and let the user open it manually.

export type MobileRestoreAttempt = {
  target: string;
  startedAt: number;
};

export const MOBILE_RESTORE_STABLE_MS = 60_000;
export const MOBILE_RESTORE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

export function mobileRestoreTargetForAccount(
  providerId: string,
  uuid: string
): string {
  return `account:${providerId}:${uuid}`;
}

export function mobileRestoreTargetForGroup(groupId: string): string {
  return `group:${groupId}`;
}

/// Decide whether this launch may auto-restore `target`. A previous
/// attempt for the same target that was never cleared (the process
/// died before the stable window elapsed) blocks the restore;
/// records for other targets or older than the UI-state horizon do
/// not. When allowed, `attempt` is the record to persist now.
export function decideMobileRestore(
  prev: MobileRestoreAttempt | null,
  target: string,
  now: number
): { action: "restore" | "block"; attempt: MobileRestoreAttempt | null } {
  if (
    prev &&
    prev.target === target &&
    typeof prev.startedAt === "number" &&
    now - prev.startedAt <= MOBILE_RESTORE_MAX_AGE_MS
  ) {
    return { action: "block", attempt: null };
  }
  return { action: "restore", attempt: { target, startedAt: now } };
}
