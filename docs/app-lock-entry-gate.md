# PIN 应用锁：入口门禁与安卓联动契约

本路只做入口门禁与安卓原生侧；PIN 设置/校验/锁屏 UI/自动锁定时机归后端与前端路。

## 后端必须调用的唯一入口

每次锁状态变化（启用、停用、锁定、解锁，以及启动时读到已启用配置后）
调用一次：

```rust
crate::app_lock_gate::apply_state(&app, enabled, locked).await;
```

- 它更新进程内门禁状态（`app_lock_gate::is_locked()`），并在安卓上经
  account-session 插件命令 `setAppLockState {enabled, locked}` 推送原生侧。
- 启动时若已启用应用锁，应以 `locked = true` 调用（冷启动默认锁定）。
- 不调用则门禁不生效（默认未启用），不会误锁现有用户。

## 前端契约

- 外部入口（托盘/快捷键/单实例/通知点击）在锁定状态下唤起应用时，
  Rust 发出事件 `app-lock-entry`，payload `{ "source": "..." }`
  （`toggle-main-window` / `single-instance` / `notification`）。
  前端收到后应（重新）呈现锁屏，不得做任何内容跳转。
- 锁屏必须覆盖主 WebView 全部内容；托盘/快捷键/单实例唤起只显示主窗口，
  其安全性依赖锁屏覆盖。

## 安卓原生行为（AppLockGate.kt）

- `enabled` 持久化到 SharedPreferences：冷启动/进程被杀后、Rust 尚未
  推送前，FLAG_SECURE 与锁定状态已经成立（新进程默认锁定）。
- 启用时主 Activity、账号网页 Activity、扫码与媒体选择 Activity 均加
  `FLAG_SECURE`（防截图/录屏/最近任务缩略图）；停用时清除。
- 账号网页 Activity 恢复前台时若锁定：不透明遮罩盖住页面、WebView
  保持暂停，「去解锁」回主界面锁屏（账号页保留缓存）。从最近任务
  不能直达账号内容。
- 锁定状态下插件 `openAccountSession` 直接拒绝。

## 入口审计结果

| 入口 | 锁定行为 |
|---|---|
| 托盘菜单「显示/隐藏」/托盘左键 | 只显示主窗口（锁屏）+ `app-lock-entry`；隐藏不受影响 |
| 托盘「退出」 | 保持可用（退出无内容暴露） |
| 全局快捷键（唤起窗口） | 同托盘，经 `toggle_main_window`；注：该快捷键在 slim 版已停用（`apply_global_shortcut_on` 直接返回），急停快捷键保持可用 |
| 单实例再次启动 | 只显示主窗口 + `app-lock-entry` |
| 深链接（桌面 Cue OAuth 回调经单实例参数） | 显示锁屏；回调扣留在门禁内，解锁（`apply_state` 报未锁定）后才处理完成登录 |
| 深链接（安卓 hark-desktop / cue / cuedev，OAuthCallbackActivity，唯一 exported） | 回调扣留（持久化，沿用既有 10 分钟 TTL）、只拉起主界面锁屏，解锁后才投递完成登录；冷启动订阅事件通道时同样不投递；账号页打开被插件拒绝 |
| 通知点击 | 只显示锁屏 + `app-lock-entry`，内容跳转目标丢弃 |
| 通知内容 | 锁定时系统通知与应用内 `ai-reply-notify` 载荷统一脱敏为「智能组织引擎 / 智能组织引擎有新回复」，不带账号名、正文与跳转 id；全部通知汇聚于 `notify_ai_reply` 一处 |
| 安卓最近任务直达账号页 | FLAG_SECURE 无缩略图 + 恢复前台遮罩 |
| 安卓保活前台通知 | 固定文案「智能组织引擎保活运行中」，无账号/正文泄漏；点击拉起主界面锁屏，无需改动 |

## 自动锁挂点（时机策略归后端/前端路）

Rust 在以下时机发出事件，供后端/前端评估是否自动锁定（本路不决定超时）：

- `app-lock-foreground`：移动 `RunEvent::Resumed`、移动/桌面主窗口
  `Focused(true)`、macOS `Reopen` 唤起。
- `app-lock-background`：桌面主窗口 `Focused(false)`、关窗到托盘隐藏、
  托盘/快捷键隐藏窗口。

未覆盖/待真机：FLAG_SECURE 在各厂商 ROM 的录屏/投屏表现、最近任务
缩略图、遮罩下 WebView 暂停与解锁后恢复、通知点击拉起主界面。
