import { invoke } from "@tauri-apps/api/core";
import { escapeHtml, t, tBackend, tHtml } from "./i18n";
import {
  APP_LOCK_AUTO_LOCK_OPTIONS,
  appLockErrorText,
  autoLockDelayMs,
  autoLockLabelKey,
  isAppLockCommandMissing,
  isLockShortcut,
  lockShortcutLabel,
  normalizeAppLockStatus,
  parseRetryAfterMs,
  validateNewPin,
  type AppLockStatus,
} from "./appLockCore";

// App PIN lock frontend. The backend commands (app_lock_*) are the
// source of truth; this module owns the lock screen gate, the
// 安全与隐私 settings section, background auto-lock timing and the
// desktop blur shield. main.ts only wires three hooks: initAppLock()
// at bootstrap, the render() gate, and bindAppLockSettingsEvents()
// inside bindEvents().

export interface AppLockCloudAccountLike {
  loggedIn: boolean;
  serverUrl?: string;
  username?: string;
  email?: string;
  nickname?: string;
}

export interface AppLockContext {
  rerender: () => void;
  getCloudAccount: () => AppLockCloudAccountLike | null | undefined;
  getPlatform: () => string | undefined;
  // Drop account/chat/unread content from JS memory while locked.
  // The backend snapshot is desensitized in the locked state, but
  // delta merges could otherwise keep the pre-lock full snapshot
  // alive in the frontend. Must be idempotent and must not invoke
  // set_modal_active (the backend rejects it while locked).
  purgeSensitiveState: () => void;
  // Re-pull the full manager state after a successful unlock/reset/
  // clear, before the account shell renders again.
  reloadFullState: () => Promise<void>;
}

const LOCK_ICON_SVG = `<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><circle cx="12" cy="16" r="1.4" fill="currentColor" stroke="none"/></svg>`;

type StatusState = "loading" | "ready" | "missing" | "error";
type GateView = "pin" | "forgot" | "clear";
type SettingsMode = "idle" | "enable" | "change" | "disable" | "autoLock";
type ForgotMethod = "password" | "emailCode";

let ctx: AppLockContext | null = null;
let initialized = false;
let status: AppLockStatus | null = null;
let statusState: StatusState = "loading";
let statusError = "";
let statusRefreshInFlight: Promise<void> | null = null;

// Lock-screen (gate) state.
let gateView: GateView = "pin";
let pinDraft = "";
let pinError = "";
let pinBusy = false;
let retryUntilMs = 0;
let retryTicker: number | null = null;
let gateFocusPending = true;
const forgot = {
  method: "password" as ForgotMethod,
  manualCloudVerify: false,
  username: "",
  password: "",
  email: "",
  emailCode: "",
  newPin: "",
  confirmPin: "",
  busy: false,
  codeBusy: false,
  codeCooldownUntilMs: 0,
  error: "",
  hint: "",
};
let clearConfirmed = false;
let clearBusy = false;
let clearError = "";
// Backend says unlocked but the full-state reload failed: stay on
// the gate with a reload retry instead of rendering an empty shell
// from the purged snapshot.
let needsReload = false;
let reloadBusy = false;
// Notification click that arrived while locked: navigate only after
// unlock + full-state reload.
let pendingNotification: {
  target: unknown;
  navigate: (target: never) => void | Promise<void>;
} | null = null;
let historySentinelPushed = false;

// Settings-section state.
const settingsUi = {
  mode: "idle" as SettingsMode,
  currentPin: "",
  newPin: "",
  confirmPin: "",
  autoMinutesDraft: null as number | null,
  busy: false,
  error: "",
  hint: "",
};

// Background / blur tracking for auto-lock + shield.
let backgroundSinceMs: number | null = null;
let autoLockTimer: number | null = null;
let shieldTimer: number | null = null;
let shieldEl: HTMLElement | null = null;

function rerender(): void {
  ctx?.rerender();
}

function platform(): string | undefined {
  return ctx?.getPlatform();
}

function isMobile(): boolean {
  const p = platform();
  return p === "android" || p === "ios";
}

function cloudAccount(): AppLockCloudAccountLike | null {
  return ctx?.getCloudAccount() ?? null;
}

function isEnabled(): boolean {
  return statusState === "ready" && Boolean(status?.enabled);
}

function isLocked(): boolean {
  return statusState === "ready" && Boolean(status?.enabled && status?.locked);
}

// The gate blocks rendering the account shell while the first status
// read is in flight (no flash of account list / unread badges at
// startup), while locked, and when the status read failed for a
// reason other than "backend has no PIN-lock commands" (fail closed
// with a retry, never silently open). A missing command means an
// older backend without the feature: fail open so the app stays
// usable, and the settings section explains it.
export function isAppLockBlocking(): boolean {
  if (!initialized) return false;
  if (needsReload) return true;
  if (statusState === "loading" || statusState === "error") return true;
  return isLocked();
}

// Called by the notification-open-target listener. While locked (or
// still checking), the target is stashed and navigation happens
// after unlock; returns true when the click was intercepted.
export function interceptNotificationTarget<T>(
  target: T,
  navigate: (target: T) => void | Promise<void>
): boolean {
  if (!isAppLockBlocking()) return false;
  pendingNotification = {
    target,
    navigate: navigate as (target: never) => void | Promise<void>,
  };
  return true;
}

async function flushPendingNotification(): Promise<void> {
  const pending = pendingNotification;
  pendingNotification = null;
  if (!pending) return;
  try {
    await pending.navigate(pending.target as never);
  } catch {
    // Navigation failures surface through the normal command path.
  }
}

// After the backend reports unlocked, pull the full state back
// before letting the shell render, then run any stashed
// notification navigation.
async function finishUnlock(): Promise<boolean> {
  try {
    await ctx?.reloadFullState();
  } catch {
    needsReload = true;
    pinError = t("已解锁，但数据加载失败，请重试");
    return false;
  }
  needsReload = false;
  pinError = "";
  gateView = "pin";
  rerender();
  await flushPendingNotification();
  return true;
}

async function refreshStatus(): Promise<void> {
  if (statusRefreshInFlight) return statusRefreshInFlight;
  statusRefreshInFlight = (async () => {
    try {
      const raw = await invoke<unknown>("app_lock_status");
      const next = normalizeAppLockStatus(raw);
      if (!next) {
        statusState = "error";
        statusError = t("PIN 锁状态返回异常，请重试");
        return;
      }
      status = next;
      statusState = "ready";
      statusError = "";
      if (next.retryAfterMs > 0) {
        retryUntilMs = Math.max(retryUntilMs, Date.now() + next.retryAfterMs);
        ensureRetryTicker();
      }
      if (!next.locked) {
        gateView = "pin";
        pinDraft = "";
        pinError = "";
        gateFocusPending = true;
      } else if (next.enabled) {
        ctx?.purgeSensitiveState();
        pushHistorySentinel();
      }
    } catch (err) {
      if (isAppLockCommandMissing(err)) {
        status = null;
        statusState = "missing";
        statusError = "";
      } else {
        statusState = "error";
        statusError = tBackend(appLockErrorText(err)) || t("读取 PIN 锁状态失败");
      }
    } finally {
      statusRefreshInFlight = null;
    }
  })();
  return statusRefreshInFlight;
}

export function refreshAppLockStatus(): void {
  if (!initialized) return;
  void refreshStatus().then(() => rerender());
}

// Apply a command result that may itself be a status object, then
// re-read the authoritative status. Optimistic local state keeps the
// UI correct even if the follow-up read is slow.
async function applyCommandResult(raw: unknown): Promise<void> {
  const parsed = normalizeAppLockStatus(raw);
  if (parsed) {
    status = parsed;
    statusState = "ready";
    statusError = "";
  }
  await refreshStatus();
}

function retryRemainingSecs(): number {
  return Math.max(0, Math.ceil((retryUntilMs - Date.now()) / 1000));
}

// Tick only the countdown nodes in place; a full rerender every
// second would steal focus from the PIN input.
function ensureRetryTicker(): void {
  if (retryTicker !== null) return;
  retryTicker = window.setInterval(() => {
    const remaining = retryRemainingSecs();
    const codeRemaining = Math.max(
      0,
      Math.ceil((forgot.codeCooldownUntilMs - Date.now()) / 1000)
    );
    const retryEl = document.querySelector<HTMLElement>("#app-lock-retry-countdown");
    if (retryEl) {
      retryEl.textContent =
        remaining > 0 ? t("尝试次数过多，请 {0} 秒后再试", remaining) : "";
    }
    const unlockBtn = document.querySelector<HTMLButtonElement>("#app-lock-unlock-btn");
    if (unlockBtn && remaining <= 0 && !pinBusy) unlockBtn.disabled = false;
    const pinInput = document.querySelector<HTMLInputElement>("#app-lock-pin-input");
    if (pinInput && remaining <= 0 && !pinBusy) pinInput.disabled = false;
    const codeBtn = document.querySelector<HTMLButtonElement>("#app-lock-send-code-btn");
    if (codeBtn) {
      if (codeRemaining > 0) {
        codeBtn.disabled = true;
        codeBtn.textContent = t("{0}秒后重发", codeRemaining);
      } else if (!forgot.codeBusy && !forgot.busy) {
        codeBtn.disabled = false;
        codeBtn.textContent = t("获取验证码");
      }
    }
    if (remaining <= 0 && codeRemaining <= 0 && retryTicker !== null) {
      window.clearInterval(retryTicker);
      retryTicker = null;
    }
  }, 500);
}

export async function lockAppNow(): Promise<void> {
  if (!isEnabled() || isLocked()) return;
  // Lock the UI first so account content leaves the DOM immediately,
  // then tell the backend; a backend failure is surfaced on the lock
  // screen instead of leaving the app visibly unlocked.
  if (status) status = { ...status, locked: true };
  gateView = "pin";
  pinDraft = "";
  pinError = "";
  gateFocusPending = true;
  removeShield();
  ctx?.purgeSensitiveState();
  pushHistorySentinel();
  rerender();
  try {
    const raw = await invoke<unknown>("app_lock_lock_now", {});
    await applyCommandResult(raw);
    if (status && !status.locked) status = { ...status, locked: true };
  } catch (err) {
    if (!isAppLockCommandMissing(err)) {
      pinError = tBackend(appLockErrorText(err)) || t("锁定失败，请重试");
    }
  }
  rerender();
}

async function submitUnlock(): Promise<void> {
  if (pinBusy || retryRemainingSecs() > 0) return;
  const pin = pinDraft;
  if (!pin) {
    pinError = t("请输入 PIN");
    rerender();
    return;
  }
  pinBusy = true;
  pinError = "";
  rerender();
  try {
    const raw = await invoke<unknown>("app_lock_unlock", { pin });
    pinDraft = "";
    await applyCommandResult(raw);
    if (isLocked()) {
      pinError = t("PIN 不正确，请重试");
    } else {
      await finishUnlock();
    }
  } catch (err) {
    const retryMs = parseRetryAfterMs(err);
    if (retryMs > 0) {
      retryUntilMs = Date.now() + retryMs;
      ensureRetryTicker();
    }
    pinDraft = "";
    pinError =
      tBackend(appLockErrorText(err)) || t("PIN 不正确，请重试");
    // The status read carries the authoritative backoff too.
    void refreshStatus().then(() => rerender());
  } finally {
    pinBusy = false;
    gateFocusPending = true;
    rerender();
  }
}

function isValidEmail(raw: string): boolean {
  const email = raw.trim();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function sendForgotEmailCode(): Promise<void> {
  if (forgot.codeBusy || forgot.busy) return;
  const email = forgot.email.trim() || cloudAccount()?.email?.trim() || "";
  if (!isValidEmail(email)) {
    forgot.error = t("请输入正确的邮箱地址");
    rerender();
    return;
  }
  forgot.codeBusy = true;
  forgot.error = "";
  forgot.hint = "";
  rerender();
  try {
    // Same send-code command and purpose as the account login UI.
    const res = await invoke<{ cooldownSeconds?: number }>(
      "account_send_email_code",
      {
        serverUrl: cloudAccount()?.serverUrl?.trim() || null,
        email,
        purpose: "login",
      }
    );
    const cooldownSecs =
      res?.cooldownSeconds && res.cooldownSeconds > 0 ? res.cooldownSeconds : 60;
    forgot.codeCooldownUntilMs = Date.now() + cooldownSecs * 1000;
    forgot.hint = t("验证码已发送到 {0}，请查收邮箱", email);
    ensureRetryTicker();
  } catch (err) {
    forgot.error = tBackend(appLockErrorText(err)) || t("验证码发送失败，请稍后重试");
  } finally {
    forgot.codeBusy = false;
    rerender();
  }
}

async function submitForgotReset(): Promise<void> {
  if (forgot.busy) return;
  const acct = cloudAccount();
  const username = forgot.username.trim() || acct?.username?.trim() || "";
  const email = forgot.email.trim() || acct?.email?.trim() || "";
  if (forgot.method === "password") {
    if (!username) {
      forgot.error = t("请输入云账号用户名");
      rerender();
      return;
    }
    if (!forgot.password) {
      forgot.error = t("请输入云账号密码");
      rerender();
      return;
    }
  } else {
    if (!isValidEmail(email)) {
      forgot.error = t("请输入正确的邮箱地址");
      rerender();
      return;
    }
    if (!forgot.emailCode.trim()) {
      forgot.error = t("请输入邮箱验证码");
      rerender();
      return;
    }
  }
  const pinProblem = validateNewPin(forgot.newPin, forgot.confirmPin);
  if (pinProblem) {
    forgot.error = t(pinProblem);
    rerender();
    return;
  }
  forgot.busy = true;
  forgot.error = "";
  forgot.hint = "";
  rerender();
  try {
    // Superset of the plausible verification fields: the backend
    // picks the method it supports and ignores the rest. Empty
    // strings (not missing keys) keep required-arg commands happy.
    const raw = await invoke<unknown>("app_lock_reset_pin", {
      newPin: forgot.newPin,
      pin: forgot.newPin,
      username,
      password: forgot.method === "password" ? forgot.password : "",
      email: forgot.method === "emailCode" ? email : "",
      emailCode: forgot.method === "emailCode" ? forgot.emailCode.trim() : "",
      code: forgot.method === "emailCode" ? forgot.emailCode.trim() : "",
      serverUrl: acct?.serverUrl?.trim() || "",
    });
    forgot.password = "";
    forgot.emailCode = "";
    forgot.newPin = "";
    forgot.confirmPin = "";
    await applyCommandResult(raw);
    if (isLocked()) {
      forgot.error = t("重置未完成，仍处于锁定状态，请重试");
    } else if (!(await finishUnlock())) {
      forgot.error = pinError;
    }
  } catch (err) {
    forgot.error =
      tBackend(appLockErrorText(err)) || t("云账号验证失败，请检查后重试");
  } finally {
    forgot.busy = false;
    rerender();
  }
}

async function submitClearLocal(): Promise<void> {
  if (clearBusy || !clearConfirmed) return;
  clearBusy = true;
  clearError = "";
  rerender();
  try {
    const raw = await invoke<unknown>("app_lock_clear_local", { confirm: true });
    clearConfirmed = false;
    await applyCommandResult(raw);
    if (isLocked()) {
      clearError = t("清除未完成，仍处于锁定状态，请重试");
    } else if (!(await finishUnlock())) {
      clearError = pinError;
    }
  } catch (err) {
    clearError = tBackend(appLockErrorText(err)) || t("清除本机 PIN 锁失败，请重试");
  } finally {
    clearBusy = false;
    rerender();
  }
}

function pinInputAttrs(autocomplete: string): string {
  // Password-style input that still accepts letters; text keyboard
  // (not numeric-only) so an alphanumeric PIN set on desktop can be
  // typed on mobile too.
  return `type="password" autocomplete="${autocomplete}" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="done"`;
}

function renderForgotHtml(): string {
  const acct = cloudAccount();
  const loggedIn = Boolean(acct?.loggedIn);
  const showForm = loggedIn || forgot.manualCloudVerify;
  const codeRemaining = Math.max(
    0,
    Math.ceil((forgot.codeCooldownUntilMs - Date.now()) / 1000)
  );
  const methodTabs = `
    <div class="account-auth-tabs account-login-method-tabs" role="tablist">
      <button class="account-auth-tab ${forgot.method === "password" ? "active" : ""}" data-app-lock-forgot-method="password" type="button" ${forgot.busy ? "disabled" : ""}>${tHtml("密码登录")}</button>
      <button class="account-auth-tab ${forgot.method === "emailCode" ? "active" : ""}" data-app-lock-forgot-method="emailCode" type="button" ${forgot.busy ? "disabled" : ""}>${tHtml("邮箱验证码登录")}</button>
    </div>`;
  const verifyFields =
    forgot.method === "password"
      ? `
        <label class="app-lock-field">
          <span>${tHtml("云账号用户名")}</span>
          <input id="app-lock-forgot-username" class="modal-input" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="${loggedIn ? tHtml("留空使用本机已登录云账号") : tHtml("云账号用户名")}" value="${escapeHtml(forgot.username)}" ${forgot.busy ? "disabled" : ""} />
        </label>
        <label class="app-lock-field">
          <span>${tHtml("云账号密码")}</span>
          <input id="app-lock-forgot-password" class="modal-input" ${pinInputAttrs("current-password")} placeholder="${tHtml("云账号密码")}" value="${escapeHtml(forgot.password)}" ${forgot.busy ? "disabled" : ""} />
        </label>`
      : `
        <label class="app-lock-field">
          <span>${tHtml("绑定邮箱")}</span>
          <input id="app-lock-forgot-email" class="modal-input" type="email" autocomplete="email" autocapitalize="none" spellcheck="false" placeholder="${loggedIn ? tHtml("留空使用本机已登录云账号") : tHtml("绑定邮箱")}" value="${escapeHtml(forgot.email)}" ${forgot.busy ? "disabled" : ""} />
        </label>
        <label class="app-lock-field">
          <span>${tHtml("邮箱验证码")}</span>
          <span class="app-lock-code-row">
            <input id="app-lock-forgot-code" class="modal-input" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" maxlength="10" placeholder="${tHtml("邮箱验证码")}" value="${escapeHtml(forgot.emailCode)}" ${forgot.busy ? "disabled" : ""} />
            <button id="app-lock-send-code-btn" class="btn email-code-btn" type="button" ${forgot.busy || forgot.codeBusy || codeRemaining > 0 ? "disabled" : ""}>${forgot.codeBusy ? tHtml("发送中...") : codeRemaining > 0 ? tHtml("{0}秒后重发", codeRemaining) : tHtml("获取验证码")}</button>
          </span>
        </label>`;
  return `
    <div class="app-lock-card-title">${tHtml("忘记 PIN")}</div>
    <div class="app-lock-card-sub">${tHtml("用云账号重新验证后，可重置本机 PIN。")}</div>
    ${
      loggedIn
        ? `<div class="modal-hint">${tHtml("本机已登录云账号，验证通过后将重置这台设备的 PIN。")}</div>`
        : `<div class="app-lock-warn-box" role="alert">${tHtml("本机未登录云账号：没有云账号验证就无法重置 PIN。若确实忘记 PIN，只能清除本机 PIN 锁后重新设置；清除前请确认这是你本人的设备。")}</div>`
    }
    ${
      showForm
        ? `
          ${methodTabs}
          ${verifyFields}
          <label class="app-lock-field">
            <span>${tHtml("设置新 PIN")}</span>
            <input id="app-lock-forgot-new-pin" class="modal-input" ${pinInputAttrs("new-password")} placeholder="${tHtml("4 位以上，可用数字和字母")}" value="${escapeHtml(forgot.newPin)}" ${forgot.busy ? "disabled" : ""} />
          </label>
          <label class="app-lock-field">
            <span>${tHtml("再次输入新 PIN")}</span>
            <input id="app-lock-forgot-confirm-pin" class="modal-input" ${pinInputAttrs("new-password")} placeholder="${tHtml("再次输入新 PIN")}" value="${escapeHtml(forgot.confirmPin)}" ${forgot.busy ? "disabled" : ""} />
          </label>
          ${forgot.hint ? `<div class="modal-hint">${escapeHtml(forgot.hint)}</div>` : ""}
          ${forgot.error ? `<div class="update-error-box" role="alert">${escapeHtml(forgot.error)}</div>` : ""}
          <button id="app-lock-forgot-submit-btn" class="btn primary app-lock-main-btn" type="button" ${forgot.busy ? "disabled" : ""}>${forgot.busy ? tHtml("验证中...") : tHtml("验证并重置 PIN")}</button>
        `
        : `
          ${forgot.error ? `<div class="update-error-box" role="alert">${escapeHtml(forgot.error)}</div>` : ""}
          <button id="app-lock-manual-verify-btn" class="btn app-lock-main-btn" type="button">${tHtml("我有云账号，手动验证")}</button>
          <button id="app-lock-goto-clear-btn" class="btn danger app-lock-main-btn" type="button">${tHtml("清除本机 PIN 锁")}</button>
        `
    }
    <button id="app-lock-back-to-pin-btn" class="mini-btn primary-text app-lock-link-btn" type="button" ${forgot.busy ? "disabled" : ""}>${tHtml("返回输入 PIN")}</button>
  `;
}

function renderClearHtml(): string {
  return `
    <div class="app-lock-card-title">${tHtml("清除本机 PIN 锁")}</div>
    <div class="app-lock-warn-box" role="alert">${tHtml("警告：本机未登录云账号，无法用云账号验证身份。清除后这台设备将不再需要 PIN 即可进入应用，请确认这是你本人的设备，并尽快重新设置 PIN 或登录云账号。")}</div>
    <label class="app-lock-confirm-row">
      <input id="app-lock-clear-confirm-checkbox" class="setting-checkbox" type="checkbox" ${clearConfirmed ? "checked" : ""} ${clearBusy ? "disabled" : ""} />
      <span>${tHtml("我已了解，确认清除本机 PIN 锁")}</span>
    </label>
    ${clearError ? `<div class="update-error-box" role="alert">${escapeHtml(clearError)}</div>` : ""}
    <button id="app-lock-clear-submit-btn" class="btn danger app-lock-main-btn" type="button" ${clearBusy || !clearConfirmed ? "disabled" : ""}>${clearBusy ? tHtml("清除中...") : tHtml("确认清除")}</button>
    <button id="app-lock-back-to-pin-btn" class="mini-btn primary-text app-lock-link-btn" type="button" ${clearBusy ? "disabled" : ""}>${tHtml("返回输入 PIN")}</button>
  `;
}

function renderPinHtml(): string {
  const remaining = retryRemainingSecs();
  const waiting = remaining > 0;
  return `
    <div class="app-lock-card-title">${tHtml("应用已锁定")}</div>
    <div class="app-lock-card-sub">${tHtml("输入 PIN 解锁")}</div>
    <input id="app-lock-pin-input" class="modal-input app-lock-pin-input" ${pinInputAttrs("current-password")} placeholder="${tHtml("输入 PIN（可用数字和字母）")}" value="${escapeHtml(pinDraft)}" ${pinBusy || waiting ? "disabled" : ""} aria-label="${tHtml("输入 PIN 解锁")}" />
    <div id="app-lock-retry-countdown" class="modal-hint app-lock-retry" role="status">${waiting ? escapeHtml(t("尝试次数过多，请 {0} 秒后再试", remaining)) : ""}</div>
    ${pinError ? `<div class="update-error-box" role="alert">${escapeHtml(pinError)}</div>` : ""}
    <button id="app-lock-unlock-btn" class="btn primary app-lock-main-btn" type="button" ${pinBusy || waiting ? "disabled" : ""}>${pinBusy ? tHtml("解锁中...") : tHtml("解锁")}</button>
    <button id="app-lock-forgot-btn" class="mini-btn primary-text app-lock-link-btn" type="button" ${pinBusy ? "disabled" : ""}>${tHtml("忘记 PIN？")}</button>
    <div class="modal-hint app-lock-gate-hint">${tHtml("PIN 只保存在这台设备，与云账号无关。")}</div>
  `;
}

// Full-screen gate HTML, or null when the account shell may render.
// While blocking, main.ts renders ONLY this: no account list, no
// unread badges, no chat content in the DOM.
export function renderAppLockGateHtml(): string | null {
  if (!isAppLockBlocking()) return null;
  let body: string;
  if (needsReload) {
    body = `
      <div class="app-lock-card-title">${tHtml("应用已锁定")}</div>
      <div class="update-error-box" role="alert">${escapeHtml(pinError || t("已解锁，但数据加载失败，请重试"))}</div>
      <button id="app-lock-reload-btn" class="btn primary app-lock-main-btn" type="button" ${reloadBusy ? "disabled" : ""}>${reloadBusy ? tHtml("加载中...") : tHtml("重新加载数据")}</button>`;
  } else if (statusState === "loading") {
    body = `
      <div class="app-lock-card-title">${tHtml("应用已锁定")}</div>
      <div class="app-lock-card-sub" role="status">${tHtml("正在检查 PIN 锁状态...")}</div>`;
  } else if (statusState === "error") {
    body = `
      <div class="app-lock-card-title">${tHtml("应用已锁定")}</div>
      <div class="update-error-box" role="alert">${escapeHtml(statusError || t("读取 PIN 锁状态失败"))}</div>
      <button id="app-lock-status-retry-btn" class="btn primary app-lock-main-btn" type="button">${tHtml("重试")}</button>`;
  } else if (gateView === "forgot") {
    body = renderForgotHtml();
  } else if (gateView === "clear") {
    body = renderClearHtml();
  } else {
    body = renderPinHtml();
  }
  return `
    <div class="app-lock-screen" role="dialog" aria-modal="true" aria-label="${tHtml("应用已锁定")}">
      <div class="app-lock-card">
        <div class="app-lock-icon" aria-hidden="true">${LOCK_ICON_SVG}</div>
        ${body}
      </div>
    </div>`;
}

function bindDraftInput(
  selector: string,
  apply: (value: string) => void,
  onEnter?: () => void
): void {
  const input = document.querySelector<HTMLInputElement>(selector);
  if (!input) return;
  input.addEventListener("input", () => apply(input.value));
  if (onEnter) {
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && !ev.isComposing) {
        ev.preventDefault();
        onEnter();
      }
    });
  }
}

export function bindAppLockGateEvents(): void {
  document.querySelector("#app-lock-reload-btn")?.addEventListener("click", () => {
    if (reloadBusy) return;
    reloadBusy = true;
    rerender();
    void finishUnlock().finally(() => {
      reloadBusy = false;
      rerender();
    });
  });
  document
    .querySelector("#app-lock-status-retry-btn")
    ?.addEventListener("click", () => {
      statusState = "loading";
      rerender();
      void refreshStatus().then(async () => {
        if (statusState === "ready" && !isLocked()) {
          // Snapshot may have been purged while the status read was
          // failing; reload the full state before opening the shell.
          await finishUnlock();
        }
        rerender();
      });
    });
  bindDraftInput(
    "#app-lock-pin-input",
    (v) => {
      pinDraft = v;
    },
    () => void submitUnlock()
  );
  document
    .querySelector("#app-lock-unlock-btn")
    ?.addEventListener("click", () => void submitUnlock());
  document.querySelector("#app-lock-forgot-btn")?.addEventListener("click", () => {
    // Do not prefill the cloud username/email on the lock screen:
    // bystanders should not read them. Empty fields fall back to
    // the signed-in account at submit time.
    forgot.error = "";
    forgot.hint = "";
    gateView = "forgot";
    rerender();
  });
  document
    .querySelectorAll<HTMLButtonElement>("[data-app-lock-forgot-method]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        forgot.method =
          btn.dataset.appLockForgotMethod === "emailCode" ? "emailCode" : "password";
        forgot.error = "";
        rerender();
      });
    });
  bindDraftInput("#app-lock-forgot-username", (v) => (forgot.username = v));
  bindDraftInput("#app-lock-forgot-password", (v) => (forgot.password = v), () =>
    void submitForgotReset()
  );
  bindDraftInput("#app-lock-forgot-email", (v) => (forgot.email = v));
  bindDraftInput("#app-lock-forgot-code", (v) => (forgot.emailCode = v));
  bindDraftInput("#app-lock-forgot-new-pin", (v) => (forgot.newPin = v));
  bindDraftInput(
    "#app-lock-forgot-confirm-pin",
    (v) => (forgot.confirmPin = v),
    () => void submitForgotReset()
  );
  document
    .querySelector("#app-lock-send-code-btn")
    ?.addEventListener("click", () => void sendForgotEmailCode());
  document
    .querySelector("#app-lock-forgot-submit-btn")
    ?.addEventListener("click", () => void submitForgotReset());
  document
    .querySelector("#app-lock-manual-verify-btn")
    ?.addEventListener("click", () => {
      forgot.manualCloudVerify = true;
      rerender();
    });
  document.querySelector("#app-lock-goto-clear-btn")?.addEventListener("click", () => {
    clearError = "";
    clearConfirmed = false;
    gateView = "clear";
    rerender();
  });
  document
    .querySelector<HTMLInputElement>("#app-lock-clear-confirm-checkbox")
    ?.addEventListener("change", (ev) => {
      clearConfirmed = (ev.target as HTMLInputElement).checked;
      rerender();
    });
  document
    .querySelector("#app-lock-clear-submit-btn")
    ?.addEventListener("click", () => void submitClearLocal());
  document.querySelector("#app-lock-back-to-pin-btn")?.addEventListener("click", () => {
    gateView = "pin";
    gateFocusPending = true;
    rerender();
  });
  if (gateFocusPending && gateView === "pin" && statusState === "ready") {
    gateFocusPending = false;
    document
      .querySelector<HTMLInputElement>("#app-lock-pin-input")
      ?.focus({ preventScroll: true });
  }
  if (retryRemainingSecs() > 0 || forgot.codeCooldownUntilMs > Date.now()) {
    ensureRetryTicker();
  }
}

// ---- Settings section （应用设置 → 安全与隐私） ----

function resetSettingsForm(mode: SettingsMode): void {
  settingsUi.mode = mode;
  settingsUi.currentPin = "";
  settingsUi.newPin = "";
  settingsUi.confirmPin = "";
  settingsUi.autoMinutesDraft = null;
  settingsUi.error = "";
  settingsUi.hint = "";
}

async function runSettingsCommand(
  run: () => Promise<unknown>,
  successHint: string
): Promise<boolean> {
  if (settingsUi.busy) return false;
  settingsUi.busy = true;
  settingsUi.error = "";
  settingsUi.hint = "";
  rerender();
  try {
    const raw = await run();
    await applyCommandResult(raw);
    resetSettingsForm("idle");
    settingsUi.hint = successHint;
    return true;
  } catch (err) {
    settingsUi.error =
      tBackend(appLockErrorText(err)) || t("操作失败，请重试");
    return false;
  } finally {
    settingsUi.busy = false;
    rerender();
  }
}

async function submitEnable(): Promise<void> {
  const problem = validateNewPin(settingsUi.newPin, settingsUi.confirmPin);
  if (problem) {
    settingsUi.error = t(problem);
    rerender();
    return;
  }
  const pin = settingsUi.newPin;
  const wantedMinutes = settingsUi.autoMinutesDraft;
  await runSettingsCommand(async () => {
    const raw = await invoke<unknown>("app_lock_set_pin", { pin });
    await applyCommandResult(raw);
    // The enable form also picks the auto-lock delay; apply it with
    // the PIN that was just set when it differs from the backend
    // default.
    if (
      wantedMinutes !== null &&
      status &&
      status.autoLockMinutes !== wantedMinutes
    ) {
      return invoke<unknown>("app_lock_set_auto_lock", {
        minutes: wantedMinutes,
        currentPin: pin,
      });
    }
    return raw;
  }, t("PIN 锁已启用"));
}

async function submitChangePin(): Promise<void> {
  if (!settingsUi.currentPin) {
    settingsUi.error = t("请输入当前 PIN");
    rerender();
    return;
  }
  const problem = validateNewPin(settingsUi.newPin, settingsUi.confirmPin);
  if (problem) {
    settingsUi.error = t(problem);
    rerender();
    return;
  }
  const { currentPin, newPin } = settingsUi;
  await runSettingsCommand(
    () =>
      invoke<unknown>("app_lock_set_pin", { pin: newPin, currentPin }),
    t("PIN 已修改")
  );
}

async function submitDisable(): Promise<void> {
  if (!settingsUi.currentPin) {
    settingsUi.error = t("请输入当前 PIN");
    rerender();
    return;
  }
  const { currentPin } = settingsUi;
  await runSettingsCommand(
    () => invoke<unknown>("app_lock_disable", { currentPin }),
    t("PIN 锁已关闭")
  );
}

async function submitAutoLock(): Promise<void> {
  if (settingsUi.autoMinutesDraft === null) return;
  if (!settingsUi.currentPin) {
    settingsUi.error = t("请输入当前 PIN");
    rerender();
    return;
  }
  const minutes = settingsUi.autoMinutesDraft;
  const { currentPin } = settingsUi;
  await runSettingsCommand(
    () =>
      invoke<unknown>("app_lock_set_auto_lock", { minutes, currentPin }),
    t("自动锁定时间已更新")
  );
}

function autoLockSegHtml(selected: number, disabled: boolean): string {
  return `
    <div class="appearance-seg app-lock-auto-seg" role="group" aria-label="${tHtml("切后台后自动锁定")}">
      ${APP_LOCK_AUTO_LOCK_OPTIONS.map(
        (minutes) =>
          `<button class="appearance-seg-btn ${selected === minutes ? "active" : ""}" data-app-lock-auto-minutes="${minutes}" type="button" ${disabled ? "disabled" : ""}>${escapeHtml(t(autoLockLabelKey(minutes), minutes))}</button>`
      ).join("")}
    </div>`;
}

function settingsPinField(
  id: string,
  labelKey: string,
  value: string,
  autocomplete: string
): string {
  return `
    <label class="app-lock-field">
      <span>${escapeHtml(t(labelKey))}</span>
      <input id="${id}" class="modal-input" ${pinInputAttrs(autocomplete)} placeholder="${escapeHtml(t(labelKey))}" value="${escapeHtml(value)}" ${settingsUi.busy ? "disabled" : ""} />
    </label>`;
}

export function renderAppLockSettingsHtml(): string {
  const acct = cloudAccount();
  const loggedIn = Boolean(acct?.loggedIn);
  const enabled = isEnabled();
  const locked = isLocked();
  const statusPill =
    statusState === "loading"
      ? tHtml("读取中...")
      : statusState === "missing"
        ? tHtml("不可用")
        : statusState === "error"
          ? tHtml("读取失败")
          : locked
            ? tHtml("已锁定")
            : enabled
              ? tHtml("已启用")
              : tHtml("未启用");
  let body = "";
  if (statusState === "loading") {
    body = `<div class="modal-hint" role="status">${tHtml("正在读取 PIN 锁状态...")}</div>`;
  } else if (statusState === "missing") {
    body = `<div class="modal-hint">${tHtml("当前版本暂不支持 PIN 锁，请更新应用后重试。")}</div>`;
  } else if (statusState === "error") {
    body = `
      <div class="update-error-box" role="alert">${escapeHtml(statusError || t("读取 PIN 锁状态失败"))}</div>
      <div class="sync-ops-row">
        <button id="app-lock-settings-retry-btn" class="mini-btn" type="button">${tHtml("重试")}</button>
      </div>`;
  } else if (!enabled && settingsUi.mode !== "enable") {
    body = `
      ${
        loggedIn
          ? ""
          : `<div class="app-lock-warn-box" role="alert">${tHtml("你尚未登录云账号：忘记 PIN 后无法用云账号重置，只能清除本机 PIN 锁。建议先登录云账号再启用。")}</div>`
      }
      <div class="sync-ops-row">
        <button id="app-lock-enable-open-btn" class="btn primary" type="button">${tHtml("启用 PIN 锁")}</button>
      </div>`;
  } else if (!enabled && settingsUi.mode === "enable") {
    body = `
      ${settingsPinField("app-lock-set-new-pin", "设置 PIN", settingsUi.newPin, "new-password")}
      ${settingsPinField("app-lock-set-confirm-pin", "再次输入 PIN", settingsUi.confirmPin, "new-password")}
      <div class="app-lock-field">
        <span>${tHtml("切后台后自动锁定")}</span>
        ${autoLockSegHtml(settingsUi.autoMinutesDraft ?? status?.autoLockMinutes ?? 5, settingsUi.busy)}
      </div>
      <div class="sync-ops-row">
        <button id="app-lock-enable-submit-btn" class="btn primary" type="button" ${settingsUi.busy ? "disabled" : ""}>${settingsUi.busy ? tHtml("启用中...") : tHtml("确认启用")}</button>
        <button id="app-lock-settings-cancel-btn" class="btn" type="button" ${settingsUi.busy ? "disabled" : ""}>${tHtml("取消")}</button>
      </div>`;
  } else {
    const currentMinutes = status?.autoLockMinutes ?? 5;
    const segSelected =
      settingsUi.mode === "autoLock" && settingsUi.autoMinutesDraft !== null
        ? settingsUi.autoMinutesDraft
        : currentMinutes;
    body = `
      <div class="app-lock-field">
        <span>${tHtml("切后台后自动锁定")}</span>
        ${autoLockSegHtml(segSelected, settingsUi.busy)}
      </div>
      ${
        settingsUi.mode === "autoLock"
          ? `
            ${settingsPinField("app-lock-auto-current-pin", "当前 PIN", settingsUi.currentPin, "current-password")}
            <div class="sync-ops-row">
              <button id="app-lock-auto-submit-btn" class="btn primary" type="button" ${settingsUi.busy ? "disabled" : ""}>${settingsUi.busy ? tHtml("保存中...") : tHtml("应用")}</button>
              <button id="app-lock-settings-cancel-btn" class="btn" type="button" ${settingsUi.busy ? "disabled" : ""}>${tHtml("取消")}</button>
            </div>`
          : ""
      }
      ${
        settingsUi.mode === "change"
          ? `
            ${settingsPinField("app-lock-change-current-pin", "当前 PIN", settingsUi.currentPin, "current-password")}
            ${settingsPinField("app-lock-change-new-pin", "设置新 PIN", settingsUi.newPin, "new-password")}
            ${settingsPinField("app-lock-change-confirm-pin", "再次输入新 PIN", settingsUi.confirmPin, "new-password")}
            <div class="sync-ops-row">
              <button id="app-lock-change-submit-btn" class="btn primary" type="button" ${settingsUi.busy ? "disabled" : ""}>${settingsUi.busy ? tHtml("保存中...") : tHtml("确认修改")}</button>
              <button id="app-lock-settings-cancel-btn" class="btn" type="button" ${settingsUi.busy ? "disabled" : ""}>${tHtml("取消")}</button>
            </div>`
          : ""
      }
      ${
        settingsUi.mode === "disable"
          ? `
            <div class="app-lock-warn-box" role="alert">${tHtml("关闭后，这台设备打开应用将不再需要 PIN。")}</div>
            ${settingsPinField("app-lock-disable-current-pin", "当前 PIN", settingsUi.currentPin, "current-password")}
            <div class="sync-ops-row">
              <button id="app-lock-disable-submit-btn" class="btn danger" type="button" ${settingsUi.busy ? "disabled" : ""}>${settingsUi.busy ? tHtml("关闭中...") : tHtml("确认关闭 PIN 锁")}</button>
              <button id="app-lock-settings-cancel-btn" class="btn" type="button" ${settingsUi.busy ? "disabled" : ""}>${tHtml("取消")}</button>
            </div>`
          : ""
      }
      ${
        settingsUi.mode === "idle"
          ? `
            <div class="sync-ops-row">
              <button id="app-lock-lock-now-btn" class="btn" type="button">${tHtml("立即锁定")}</button>
              <button id="app-lock-change-open-btn" class="btn" type="button">${tHtml("修改 PIN")}</button>
              <button id="app-lock-disable-open-btn" class="btn" type="button">${tHtml("关闭 PIN 锁")}</button>
            </div>
            ${
              isMobile()
                ? ""
                : `<div class="modal-hint">${escapeHtml(t("快捷键 {0} 可立即锁定。", lockShortcutLabel(platform())))}</div>`
            }`
          : ""
      }`;
  }
  return `
    <div class="setting-field app-lock-settings">
      <div class="setting-field-head">
        <span class="modal-desc">${tHtml("PIN 锁")}</span>
        <span class="shortcut-status-pill ${enabled ? "ok" : ""}">${statusPill}</span>
      </div>
      <div class="modal-hint">${tHtml("防别人顺手点进来，不是磁盘加密；每台设备独立，与云账号无关；忘记 PIN 可用云账号重新验证后重置。")}</div>
      ${
        platform() === "android"
          ? `<div class="modal-hint">${tHtml("安卓上启用后应用内不能截图（防截图），关闭 PIN 锁后恢复。")}</div>`
          : ""
      }
      ${body}
      ${settingsUi.hint ? `<div class="modal-hint">${escapeHtml(settingsUi.hint)}</div>` : ""}
      ${settingsUi.error ? `<div class="update-error-box" role="alert">${escapeHtml(settingsUi.error)}</div>` : ""}
    </div>`;
}

export function bindAppLockSettingsEvents(): void {
  if (!document.querySelector(".app-lock-settings")) return;
  document
    .querySelector("#app-lock-settings-retry-btn")
    ?.addEventListener("click", () => refreshAppLockStatus());
  document.querySelector("#app-lock-enable-open-btn")?.addEventListener("click", () => {
    resetSettingsForm("enable");
    settingsUi.autoMinutesDraft = status?.autoLockMinutes ?? 5;
    rerender();
    document
      .querySelector<HTMLInputElement>("#app-lock-set-new-pin")
      ?.focus({ preventScroll: true });
  });
  document.querySelector("#app-lock-change-open-btn")?.addEventListener("click", () => {
    resetSettingsForm("change");
    rerender();
  });
  document.querySelector("#app-lock-disable-open-btn")?.addEventListener("click", () => {
    resetSettingsForm("disable");
    rerender();
  });
  document
    .querySelector("#app-lock-settings-cancel-btn")
    ?.addEventListener("click", () => {
      resetSettingsForm("idle");
      rerender();
    });
  document
    .querySelector("#app-lock-enable-submit-btn")
    ?.addEventListener("click", () => void submitEnable());
  document
    .querySelector("#app-lock-change-submit-btn")
    ?.addEventListener("click", () => void submitChangePin());
  document
    .querySelector("#app-lock-disable-submit-btn")
    ?.addEventListener("click", () => void submitDisable());
  document
    .querySelector("#app-lock-auto-submit-btn")
    ?.addEventListener("click", () => void submitAutoLock());
  document
    .querySelector("#app-lock-lock-now-btn")
    ?.addEventListener("click", () => void lockAppNow());
  document
    .querySelectorAll<HTMLButtonElement>("[data-app-lock-auto-minutes]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const minutes = Number(btn.dataset.appLockAutoMinutes);
        if (!Number.isFinite(minutes) || settingsUi.busy) return;
        if (!isEnabled()) {
          // Enable form: just record the choice, applied after set_pin.
          settingsUi.autoMinutesDraft = minutes;
          settingsUi.error = "";
          rerender();
          return;
        }
        if (minutes === (status?.autoLockMinutes ?? 5)) {
          resetSettingsForm("idle");
          rerender();
          return;
        }
        const keepHint = settingsUi.hint;
        resetSettingsForm("autoLock");
        settingsUi.autoMinutesDraft = minutes;
        settingsUi.hint = keepHint;
        rerender();
        document
          .querySelector<HTMLInputElement>("#app-lock-auto-current-pin")
          ?.focus({ preventScroll: true });
      });
    });
  bindDraftInput("#app-lock-set-new-pin", (v) => (settingsUi.newPin = v));
  bindDraftInput(
    "#app-lock-set-confirm-pin",
    (v) => (settingsUi.confirmPin = v),
    () => void submitEnable()
  );
  bindDraftInput(
    "#app-lock-change-current-pin",
    (v) => (settingsUi.currentPin = v)
  );
  bindDraftInput("#app-lock-change-new-pin", (v) => (settingsUi.newPin = v));
  bindDraftInput(
    "#app-lock-change-confirm-pin",
    (v) => (settingsUi.confirmPin = v),
    () => void submitChangePin()
  );
  bindDraftInput(
    "#app-lock-disable-current-pin",
    (v) => (settingsUi.currentPin = v),
    () => void submitDisable()
  );
  bindDraftInput(
    "#app-lock-auto-current-pin",
    (v) => (settingsUi.currentPin = v),
    () => void submitAutoLock()
  );
}

// ---- Blur shield + background auto-lock ----

// Opaque cover shown while the desktop window is unfocused (or the
// app is backgrounded) but the auto-lock delay has not elapsed yet.
// Managed as a bare DOM node so showing/hiding it never rebuilds
// the shell or steals input focus.
function showShield(): void {
  if (shieldEl || isLocked() || !isEnabled()) return;
  shieldEl = document.createElement("div");
  shieldEl.className = "app-lock-shield";
  shieldEl.setAttribute("aria-hidden", "true");
  shieldEl.innerHTML = `<div class="app-lock-shield-inner"><div class="app-lock-icon">${LOCK_ICON_SVG}</div><div>${tHtml("应用已隐藏")}</div></div>`;
  document.body.appendChild(shieldEl);
}

function removeShield(): void {
  if (shieldTimer !== null) {
    window.clearTimeout(shieldTimer);
    shieldTimer = null;
  }
  shieldEl?.remove();
  shieldEl = null;
}

function clearAutoLockTimer(): void {
  if (autoLockTimer !== null) {
    window.clearTimeout(autoLockTimer);
    autoLockTimer = null;
  }
}

function onBackgrounded(): void {
  if (!isEnabled() || isLocked()) return;
  if (backgroundSinceMs === null) backgroundSinceMs = Date.now();
  const delayMs = autoLockDelayMs(status?.autoLockMinutes ?? 5);
  if (delayMs <= 0) {
    void lockAppNow();
    return;
  }
  // Short grace so transient focus changes (native dialogs, IME
  // windows) do not flash the shield.
  if (!isMobile() && shieldTimer === null && !shieldEl) {
    shieldTimer = window.setTimeout(() => {
      shieldTimer = null;
      if (backgroundSinceMs !== null) showShield();
    }, 300);
  }
  clearAutoLockTimer();
  const elapsed = Date.now() - backgroundSinceMs;
  autoLockTimer = window.setTimeout(
    () => {
      autoLockTimer = null;
      if (backgroundSinceMs !== null) void lockAppNow();
    },
    Math.max(0, delayMs - elapsed)
  );
}

function onForegrounded(): void {
  if (backgroundSinceMs !== null && isEnabled() && !isLocked()) {
    const delayMs = autoLockDelayMs(status?.autoLockMinutes ?? 5);
    // Mobile OSes suspend timers in the background, so re-check the
    // elapsed time on return instead of trusting the timeout.
    if (Date.now() - backgroundSinceMs >= delayMs) {
      backgroundSinceMs = null;
      clearAutoLockTimer();
      removeShield();
      void lockAppNow();
      return;
    }
  }
  backgroundSinceMs = null;
  clearAutoLockTimer();
  removeShield();
  if (isLocked()) {
    gateFocusPending = true;
    rerender();
  }
}

// Android back / browser back must not drop below the lock screen
// into content. A history sentinel absorbs the back press while
// blocked; from the forgot/clear sub-views it steps back to PIN
// entry. (If the native activity intercepts back before the
// WebView, the gate still holds because content is not rendered
// and the backend stays locked across relaunch.)
function pushHistorySentinel(): void {
  if (historySentinelPushed) return;
  try {
    window.history.pushState({ appLockSentinel: true }, "");
    historySentinelPushed = true;
  } catch {
    // History may be unavailable in some WebView configurations.
  }
}

export function initAppLock(nextCtx: AppLockContext): void {
  ctx = nextCtx;
  if (initialized) return;
  initialized = true;
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") onBackgrounded();
    else if (document.visibilityState === "visible") onForegrounded();
  });
  window.addEventListener("blur", () => {
    if (!isMobile()) onBackgrounded();
  });
  window.addEventListener("focus", () => {
    if (document.visibilityState === "visible") onForegrounded();
  });
  window.addEventListener("pagehide", () => onBackgrounded());
  window.addEventListener("keydown", (ev) => {
    if (isAppLockBlocking()) {
      if (ev.key === "Escape") {
        ev.preventDefault();
        if (gateView !== "pin" && !needsReload) {
          gateView = "pin";
          gateFocusPending = true;
          rerender();
        }
      }
      return;
    }
    if (isEnabled() && isLockShortcut(ev)) {
      ev.preventDefault();
      void lockAppNow();
    }
  });
  window.addEventListener("popstate", () => {
    if (!isAppLockBlocking()) {
      historySentinelPushed = false;
      return;
    }
    historySentinelPushed = false;
    pushHistorySentinel();
    if (gateView !== "pin" && !needsReload) {
      gateView = "pin";
      gateFocusPending = true;
      rerender();
    }
  });
  void refreshStatus().then(() => {
    if (isLocked()) {
      ctx?.purgeSensitiveState();
      pushHistorySentinel();
    }
    rerender();
    // A notification stashed while the status was still loading
    // navigates now if the app turned out not to be locked.
    if (!isAppLockBlocking()) void flushPendingNotification();
  });
}

// Render the gate into the app root, preserving the focused gate
// input (id + selection) across the rebuilds that background state
// events can trigger while locked. Returns false when the shell may
// render normally.
export function renderAppLockGateInto(root: HTMLElement): boolean {
  const html = renderAppLockGateHtml();
  if (html === null) return false;
  // Purge on every locked render so delta state events merged while
  // locked cannot resurrect account/chat content in memory. Not in
  // the loading state: the lock may turn out to be disabled, and
  // the startup snapshot is already desensitized when locked.
  if (isLocked() || needsReload) ctx?.purgeSensitiveState();
  const active = document.activeElement;
  const preserved =
    active instanceof HTMLInputElement && active.closest(".app-lock-screen")
      ? {
          id: active.id,
          start: active.selectionStart,
          end: active.selectionEnd,
        }
      : null;
  root.innerHTML = html;
  bindAppLockGateEvents();
  if (preserved?.id) {
    const input = document.getElementById(preserved.id) as HTMLInputElement | null;
    if (input && document.activeElement !== input) {
      input.focus({ preventScroll: true });
      try {
        input.setSelectionRange(preserved.start, preserved.end);
      } catch {
        // Password inputs may reject selection ranges on some engines.
      }
    }
  }
  return true;
}
