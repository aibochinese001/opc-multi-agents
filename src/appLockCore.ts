// Pure helpers for the app PIN lock frontend. No DOM / Tauri imports so
// node tests can import this file directly (same pattern as
// accountPresence.ts). UI strings are returned as Chinese source keys
// and translated by the caller through t().

export interface AppLockStatus {
  enabled: boolean;
  locked: boolean;
  autoLockMinutes: number;
  retryAfterMs: number;
}

export const APP_LOCK_AUTO_LOCK_OPTIONS: readonly number[] = [0, 1, 5, 15];

export const APP_LOCK_PIN_MIN_LENGTH = 6;
export const APP_LOCK_PIN_MAX_LENGTH = 64;

function asRecord(raw: unknown): Record<string, unknown> | null {
  return raw && typeof raw === "object" && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : null;
}

function pickField(
  obj: Record<string, unknown>,
  names: readonly string[]
): unknown {
  for (const name of names) {
    if (Object.hasOwn(obj, name) && obj[name] !== undefined && obj[name] !== null) {
      return obj[name];
    }
  }
  return undefined;
}

function toBool(raw: unknown): boolean | undefined {
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "number") return raw !== 0;
  if (typeof raw === "string") {
    const v = raw.trim().toLowerCase();
    if (v === "true" || v === "1" || v === "yes") return true;
    if (v === "false" || v === "0" || v === "no" || v === "") return false;
  }
  return undefined;
}

function toNonNegativeNumber(raw: unknown): number | undefined {
  const n = typeof raw === "string" ? Number(raw.trim()) : raw;
  if (typeof n !== "number" || !Number.isFinite(n) || n < 0) return undefined;
  return n;
}

// The backend contract is camelCase (enabled / locked /
// autoLockMinutes / retryAfterMs), matching the rest of the invoke
// surface. Accept snake_case and a { status: {...} } / { data: {...} }
// wrapper too, so a backend serialization drift degrades to a working
// lock screen instead of a permanently blocked or silently unlocked
// app. Returns null when nothing status-shaped is present.
export function normalizeAppLockStatus(raw: unknown): AppLockStatus | null {
  let obj = asRecord(raw);
  if (!obj) return null;
  for (const wrapperKey of ["status", "data", "appLock", "app_lock"]) {
    const inner = asRecord(obj[wrapperKey]);
    if (inner && pickField(obj, ["enabled", "locked"]) === undefined) {
      obj = inner;
      break;
    }
  }
  const enabled = toBool(pickField(obj, ["enabled", "isEnabled", "is_enabled"]));
  const locked = toBool(pickField(obj, ["locked", "isLocked", "is_locked"]));
  if (enabled === undefined && locked === undefined) return null;
  const autoLockMinutes =
    toNonNegativeNumber(
      pickField(obj, [
        "autoLockMinutes",
        "auto_lock_minutes",
        "autoLockMins",
        "auto_lock_mins",
      ])
    ) ?? 5;
  const retryAfterMs =
    toNonNegativeNumber(
      pickField(obj, ["retryAfterMs", "retry_after_ms", "retryAfterMillis"])
    ) ??
    (() => {
      const secs = toNonNegativeNumber(
        pickField(obj, ["retryAfterSeconds", "retry_after_seconds", "retryAfterSecs"])
      );
      return secs === undefined ? 0 : secs * 1000;
    })();
  return {
    enabled: enabled ?? Boolean(locked),
    locked: locked ?? false,
    autoLockMinutes: Math.round(autoLockMinutes),
    retryAfterMs: Math.round(retryAfterMs),
  };
}

export function appLockErrorText(err: unknown): string {
  if (err === null || err === undefined) return "";
  if (typeof err === "string") return err.trim();
  if (err instanceof Error) return err.message.trim();
  const obj = asRecord(err);
  if (obj) {
    for (const key of ["message", "error", "detail", "reason", "code"]) {
      const v = obj[key];
      if (typeof v === "string" && v.trim()) return v.trim();
    }
    try {
      return JSON.stringify(err);
    } catch {
      return String(err);
    }
  }
  return String(err).trim();
}

// True only when the invoke itself is unregistered (older backend
// without the PIN-lock commands). A plain "not found" from inside a
// command must not be read as "feature absent", or a locked app could
// fail open.
export function isAppLockCommandMissing(err: unknown): boolean {
  const text = appLockErrorText(err);
  return /unknown command|command not found|command .*not registered|app_lock_\w+.*(not found|not registered|unknown)/i.test(
    text
  );
}

const MAX_RETRY_AFTER_MS = 60 * 60 * 1000;

// Backoff hint from a failed unlock: structured fields first, then
// the shapes a plain string error might carry ("retryAfterMs: 30000",
// a seconds-based retry hint in either language).
export function parseRetryAfterMs(err: unknown): number {
  const obj = asRecord(err);
  if (obj) {
    const direct = toNonNegativeNumber(
      pickField(obj, ["retryAfterMs", "retry_after_ms", "retryAfterMillis"])
    );
    if (direct !== undefined) return Math.min(Math.round(direct), MAX_RETRY_AFTER_MS);
    const secs = toNonNegativeNumber(
      pickField(obj, ["retryAfterSeconds", "retry_after_seconds", "retryAfterSecs"])
    );
    if (secs !== undefined) {
      return Math.min(Math.round(secs * 1000), MAX_RETRY_AFTER_MS);
    }
    const nested = normalizeAppLockStatus(obj);
    if (nested && nested.retryAfterMs > 0) {
      return Math.min(nested.retryAfterMs, MAX_RETRY_AFTER_MS);
    }
  }
  const text = appLockErrorText(err);
  const msMatch = text.match(/retry_?after_?(?:ms|millis)\D{0,4}(\d+)/i);
  if (msMatch) return Math.min(Number(msMatch[1]), MAX_RETRY_AFTER_MS);
  const secMatch =
    text.match(/(\d+)\s*秒后(?:再|重)试/) ||
    text.match(/retry(?:\s+again)?\s+in\s+(\d+)\s*(?:s|sec|seconds?)/i) ||
    text.match(/wait\s+(\d+)\s*(?:s|sec|seconds?)/i) ||
    text.match(/retry_?after_?(?:seconds?|secs?)\D{0,4}(\d+)/i);
  if (secMatch) return Math.min(Number(secMatch[1]) * 1000, MAX_RETRY_AFTER_MS);
  return 0;
}

// Returns a Chinese source key for t(), or null when the PIN pair is
// acceptable. PINs may mix digits and letters (password-style input);
// only length and the confirm match are enforced on the frontend, the
// backend re-validates.
export function validateNewPin(pin: string, confirmPin: string): string | null {
  if (!pin) return "请输入 PIN";
  if (pin.length < APP_LOCK_PIN_MIN_LENGTH || !/^[A-Za-z0-9]+$/.test(pin))
    return "PIN 至少 6 位，只能包含数字和字母";
  if (pin.length > APP_LOCK_PIN_MAX_LENGTH) return "PIN 不能超过 64 位";
  if (pin !== confirmPin) return "两次输入的 PIN 不一致";
  return null;
}

export function autoLockLabelKey(minutes: number): string {
  return minutes <= 0 ? "立即" : "{0} 分钟";
}

export interface LockShortcutEventLike {
  key: string;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
}

// Ctrl/Cmd+Shift+L: not used by the existing in-app shortcuts
// (Ctrl/Cmd+1..9 and Ctrl/Cmd+arrows/brackets for account switching).
export function isLockShortcut(ev: LockShortcutEventLike): boolean {
  return (
    (ev.ctrlKey || ev.metaKey) &&
    ev.shiftKey &&
    !ev.altKey &&
    ev.key.toLowerCase() === "l"
  );
}

export function lockShortcutLabel(platform: string | undefined): string {
  return platform === "macos" ? "⌘⇧L" : "Ctrl+Shift+L";
}

// Milliseconds after going to background at which the app must be
// locked; 0 means lock immediately on backgrounding.
export function autoLockDelayMs(autoLockMinutes: number): number {
  return Math.max(0, Math.round(autoLockMinutes)) * 60_000;
}
