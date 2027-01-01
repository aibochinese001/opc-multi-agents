import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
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
// Backend forgot-PIN contract: email code to the BOUND email
// (app_lock_send_reset_email_code / app_lock_reset_pin), or OAuth
// re-verification when there is no bound email
// (app_lock_reset_pin_oauth). No password verification exists.
type ForgotMethod = "emailCode" | "oauth";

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
  method: "emailCode" as ForgotMethod,
  emailCode: "",
  newPin: "",
  confirmPin: "",
  busy: false,
  codeBusy: false,
  codeCooldownUntilMs: 0,
  oauthProviders: null as string[] | null,
  oauthProvidersLoading: false,
  oauthBusyProvider: "",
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

// Bound email as the lock screen may show it: the locked snapshot
// already masks it (a***@example.com); mask again here in case the
// full address is still in memory from before the lock engaged.
function maskedBoundEmail(): string {
  const email = cloudAccount()?.email?.trim() ?? "";
  const at = email.indexOf("@");
  if (at <= 0) return "";
  const local = email.slice(0, at);
  if (local.includes("*")) return email;
  return `${local.slice(0, 1)}***${email.slice(at)}`;
}

function hasBoundEmail(): boolean {
  return maskedBoundEmail() !== "";
}

async function sendForgotEmailCode(): Promise<void> {
  if (forgot.codeBusy || forgot.busy) return;
  forgot.codeBusy = true;
  forgot.error = "";
  forgot.hint = "";
  rerender();
  try {
    // No address argument: the backend sends to the bound email of
    // the locally signed-in cloud account, never a typed-in address.
    const res = await invoke<{ cooldownSeconds?: number }>(
      "app_lock_send_reset_email_code",
      {}
    );
    const cooldownSecs =
      res?.cooldownSeconds && res.cooldownSeconds > 0 ? res.cooldownSeconds : 60;
    forgot.codeCooldownUntilMs = Date.now() + cooldownSecs * 1000;
    forgot.hint = t("验证码已发送到绑定邮箱 {0}，请查收", maskedBoundEmail());
    ensureRetryTicker();
  } catch (err) {
    forgot.error = tBackend(appLockErrorText(err)) || t("验证码发送失败，请稍后重试");
  } finally {
    forgot.codeBusy = false;
    rerender();
  }
}

async function finishForgotReset(raw: unknown): Promise<void> {
  forgot.emailCode = "";
  forgot.newPin = "";
  forgot.confirmPin = "";
  await applyCommandResult(raw);
  if (isLocked()) {
    forgot.error = t("重置未完成，仍处于锁定状态，请重试");
  } else if (!(await finishUnlock())) {
    forgot.error = pinError;
  }
}

function forgotPinProblem(): boolean {
  const pinProblem = validateNewPin(forgot.newPin, forgot.confirmPin);
  if (pinProblem) {
    forgot.error = t(pinProblem);
    rerender();
    return true;
  }
  return false;
}

async function submitForgotReset(): Promise<void> {
  if (forgot.busy) return;
  if (!forgot.emailCode.trim()) {
    forgot.error = t("请输入邮箱验证码");
    rerender();
    return;
  }
  if (forgotPinProblem()) return;
  forgot.busy = true;
  forgot.error = "";
  forgot.hint = "";
  rerender();
  try {
    const raw = await invoke<unknown>("app_lock_reset_pin", {
      newPin: forgot.newPin,
      emailCode: forgot.emailCode.trim(),
    });
    await finishForgotReset(raw);
  } catch (err) {
    forgot.error =
      tBackend(appLockErrorText(err)) || t("云账号验证失败，请检查后重试");
  } finally {
    forgot.busy = false;
    rerender();
  }
}

async function loadForgotOauthProviders(): Promise<void> {
  if (forgot.oauthProviders !== null || forgot.oauthProvidersLoading) return;
  forgot.oauthProvidersLoading = true;
  try {
    // No serverUrl: while locked the snapshot redacts it; the backend
    // falls back to the signed-in account's server.
    const providers = await invoke<string[]>("account_oauth_providers", {
      serverUrl: cloudAccount()?.serverUrl?.trim() || null,
    });
    forgot.oauthProviders = Array.isArray(providers) ? providers : [];
  } catch {
    forgot.oauthProviders = [];
  } finally {
    forgot.oauthProvidersLoading = false;
    if (gateView === "forgot") rerender();
  }
}

async function submitForgotResetOauth(provider: string): Promise<void> {
  if (forgot.busy) return;
  if (forgotPinProblem()) return;
  forgot.busy = true;
  forgot.oauthBusyProvider = provider;
  forgot.error = "";
  forgot.hint = t("等待浏览器授权…");
  rerender();
  try {
    const raw = await invoke<unknown>("app_lock_reset_pin_oauth", {
      newPin: forgot.newPin,
      provider,
    });
    await finishForgotReset(raw);
  } catch (err) {
    forgot.hint = "";
    forgot.error =
      tBackend(appLockErrorText(err)) || t("云账号验证失败，请检查后重试");
  } finally {
    forgot.busy = false;
    forgot.oauthBusyProvider = "";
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

// Official provider marks (same artwork as the account login UI in
// main.ts; duplicated because that helper is not exported).
function oauthProviderLogoHtml(provider: string): string {
  const attrs = `width="16" height="16" viewBox="0 0 24 24" aria-hidden="true" focusable="false"`;
  if (provider === "google") {
    return `<svg ${attrs}><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/><path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/></svg>`;
  }
  if (provider === "microsoft") {
    return `<svg ${attrs}><rect fill="#F25022" width="11.4" height="11.4"/><rect x="12.6" fill="#7FBA00" width="11.4" height="11.4"/><rect y="12.6" fill="#00A4EF" width="11.4" height="11.4"/><rect x="12.6" y="12.6" fill="#FFB900" width="11.4" height="11.4"/></svg>`;
  }
  return `<svg ${attrs} fill="currentColor"><path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/></svg>`;
}

function oauthProviderName(provider: string): string {
  return provider === "github"
    ? "GitHub"
    : provider === "google"
      ? t("谷歌账号")
      : t("微软账号");
}

function renderForgotHtml(): string {
  const acct = cloudAccount();
  const loggedIn = Boolean(acct?.loggedIn);
  const boundEmail = hasBoundEmail();
  // Without a bound email the only verification is OAuth; with one,
  // email code is primary and OAuth stays reachable via the tabs.
  const method: ForgotMethod = boundEmail ? forgot.method : "oauth";
  const codeRemaining = Math.max(
    0,
    Math.ceil((forgot.codeCooldownUntilMs - Date.now()) / 1000)
  );
  const methodTabs = boundEmail
    ? `
    <div class="account-auth-tabs account-login-method-tabs" role="tablist">
      <button class="account-auth-tab ${method === "emailCode" ? "active" : ""}" data-app-lock-forgot-method="emailCode" type="button" ${forgot.busy ? "disabled" : ""}>${tHtml("邮箱验证码")}</button>
      <button class="account-auth-tab ${method === "oauth" ? "active" : ""}" data-app-lock-forgot-method="oauth" type="button" ${forgot.busy ? "disabled" : ""}>${tHtml("第三方账号验证")}</button>
    </div>`
    : "";
  const newPinFields = `
          <label class="app-lock-field">
            <span>${tHtml("设置新 PIN")}</span>
            <input id="app-lock-forgot-new-pin" class="modal-input" ${pinInputAttrs("new-password")} placeholder="${tHtml("6 位以上，可用数字和字母")}" value="${escapeHtml(forgot.newPin)}" ${forgot.busy ? "disabled" : ""} />
          </label>
          <label class="app-lock-field">
            <span>${tHtml("再次输入新 PIN")}</span>
            <input id="app-lock-forgot-confirm-pin" class="modal-input" ${pinInputAttrs("new-password")} placeholder="${tHtml("再次输入新 PIN")}" value="${escapeHtml(forgot.confirmPin)}" ${forgot.busy ? "disabled" : ""} />
          </label>`;
  const verifyFields =
    method === "emailCode"
      ? `
        <div class="modal-hint">${escapeHtml(t("验证码将发送到绑定邮箱 {0}", maskedBoundEmail()))}</div>
        <label class="app-lock-field">
          <span>${tHtml("邮箱验证码")}</span>
          <span class="app-lock-code-row">
            <input id="app-lock-forgot-code" class="modal-input" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" maxlength="10" placeholder="${tHtml("邮箱验证码")}" value="${escapeHtml(forgot.emailCode)}" ${forgot.busy ? "disabled" : ""} />
            <button id="app-lock-send-code-btn" class="btn email-code-btn" type="button" ${forgot.busy || forgot.codeBusy || codeRemaining > 0 ? "disabled" : ""}>${forgot.codeBusy ? tHtml("发送中...") : codeRemaining > 0 ? tHtml("{0}秒后重发", codeRemaining) : tHtml("获取验证码")}</button>
          </span>
        </label>
        ${newPinFields}
        <button id="app-lock-forgot-submit-btn" class="btn primary app-lock-main-btn" type="button" ${forgot.busy ? "disabled" : ""}>${forgot.busy ? tHtml("验证中...") : tHtml("验证并重置 PIN")}</button>`
      : `
        <div class="modal-hint">${boundEmail ? tHtml("用已绑定的第三方账号重新授权验证。先设置新 PIN，再点选验证方式。") : tHtml("云账号未绑定邮箱，请用已绑定的第三方账号重新授权验证。先设置新 PIN，再点选验证方式。")}</div>
        ${newPinFields}
        ${
          forgot.oauthProvidersLoading || forgot.oauthProviders === null
            ? `<div class="modal-hint" role="status">${tHtml("正在读取可用的验证方式...")}</div>`
            : forgot.oauthProviders.length === 0
              ? `<div class="update-error-box" role="alert">${tHtml("当前服务器没有可用的第三方验证方式，无法重置 PIN。")}</div>`
              : `<div class="app-lock-oauth-row">${forgot.oauthProviders
                  .map(
                    (provider) =>
                      `<button class="btn account-oauth-btn${forgot.oauthBusyProvider === provider ? " is-busy" : ""}" type="button" data-app-lock-oauth-provider="${escapeHtml(provider)}" aria-label="${escapeHtml(oauthProviderName(provider))}" title="${escapeHtml(oauthProviderName(provider))}" ${forgot.busy ? "disabled" : ""}><span class="account-oauth-logo">${oauthProviderLogoHtml(provider)}</span><span class="account-oauth-caption">${escapeHtml(forgot.oauthBusyProvider === provider ? t("等待浏览器授权…") : oauthProviderName(provider))}</span></button>`
                  )
                  .join("")}</div>`
        }`;
  return `
    <div class="app-lock-card-title">${tHtml("忘记 PIN")}</div>
    <div class="app-lock-card-sub">${tHtml("用云账号重新验证后，可重置本机 PIN。")}</div>
    ${
      loggedIn
        ? `<div class="modal-hint">${tHtml("本机已登录云账号，验证通过后将重置这台设备的 PIN。")}</div>`
        : `<div class="app-lock-warn-box" role="alert">${tHtml("本机未登录云账号：没有云账号验证就无法重置 PIN。若确实忘记 PIN，只能清除本机 PIN 锁后重新设置；清除前请确认这是你本人的设备。")}</div>`
    }
    ${
      loggedIn
        ? `
          ${methodTabs}
          ${verifyFields}
          ${forgot.hint ? `<div class="modal-hint">${escapeHtml(forgot.hint)}</div>` : ""}
          ${forgot.error ? `<div class="update-error-box" role="alert">${escapeHtml(forgot.error)}</div>` : ""}
        `
        : `
          ${forgot.error ? `<div class="update-error-box" role="alert">${escapeHtml(forgot.error)}</div>` : ""}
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
    // Verification always targets the locally signed-in cloud
    // account (bound email / bound OAuth); nothing is typed in.
    forgot.error = "";
    forgot.hint = "";
    forgot.method = hasBoundEmail() ? "emailCode" : "oauth";
    gateView = "forgot";
    if (forgot.method === "oauth") void loadForgotOauthProviders();
    rerender();
  });
  document
    .querySelectorAll<HTMLButtonElement>("[data-app-lock-forgot-method]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        forgot.method =
          btn.dataset.appLockForgotMethod === "oauth" ? "oauth" : "emailCode";
        forgot.error = "";
        forgot.hint = "";
        if (forgot.method === "oauth") void loadForgotOauthProviders();
        rerender();
      });
    });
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
    .querySelectorAll<HTMLButtonElement>("[data-app-lock-oauth-provider]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const provider = btn.dataset.appLockOauthProvider;
        if (provider) void submitForgotResetOauth(provider);
      });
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

// Desktop with auto-lock = 立即： any focus loss locks, including
// clicking a system popup / another window — say so where it is set.
function desktopImmediateLockHintHtml(selectedMinutes: number): string {
  if (isMobile() || selectedMinutes > 0) return "";
  return `<div class="modal-hint">${tHtml("桌面端选「立即」时，窗口一失去焦点就会锁定，包括点击系统弹窗或其他窗口。")}</div>`;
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
      <div class="modal-hint">${tHtml("PIN 至少 6 位，只能包含数字和字母")}</div>
      <div class="app-lock-field">
        <span>${tHtml("切后台后自动锁定")}</span>
        ${autoLockSegHtml(settingsUi.autoMinutesDraft ?? status?.autoLockMinutes ?? 5, settingsUi.busy)}
      </div>
      ${desktopImmediateLockHintHtml(settingsUi.autoMinutesDraft ?? status?.autoLockMinutes ?? 5)}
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
      ${desktopImmediateLockHintHtml(segSelected)}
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
            <div class="modal-hint">${tHtml("PIN 至少 6 位，只能包含数字和字母")}</div>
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
  // Backend entry gate: tray / shortcut / single-instance /
  // notification / deep-link surfaced the app while locked, and
  // window focus edges the WebView may not see (desktop popups).
  // Re-read the authoritative status and re-assert the lock screen.
  void listen("app-lock-entry", () => {
    void refreshStatus().then(() => {
      if (isLocked()) {
        ctx?.purgeSensitiveState();
        pushHistorySentinel();
        gateFocusPending = true;
      }
      rerender();
    });
  }).catch(() => {});
  void listen("app-lock-foreground", () => onForegrounded()).catch(() => {});
  void listen("app-lock-background", () => onBackgrounded()).catch(() => {});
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
