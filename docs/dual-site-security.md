# 双站安全基线（运营服务 ai.opcgrow.org / 个人 diehao.opcgrow.org）

- 身份验证器（TOTP）：双站禁用。`totp_instance_enabled()` 恒为 false，
  `/v1/auth/totp/*` 返回 403 `totp_disabled`，登录与管理员校验不触发
  动态码挑战，客户端状态探活失败后不显示入口。账号安全靠邮箱验证码
  与 GitHub/谷歌/微软授权登录。旧 DB 列仅兼容保留。
- 限流：双站 nginx 对 `/v1/auth/` 20r/m（burst 10）、`/v1/admin/` 与
  `/admin` 120r/m（burst 30），超限 429；访问日志用无 query string
  的 safe 格式，避免令牌/签名入日志。
- 登录锁定：服务端账号+IP 计数，5 次失败起锁定 30 秒指数退避，
  上限 15 分钟，成功清零（管理员同机制）。
- 存量账号：未绑定邮箱不锁死，密码登录照常；客户端引导绑定邮箱
  （可稍后，入口常驻），绑定后可用邮箱验证码登录。注册强制邮箱验证
  仅在运营服务站且 SMTP 配置可用时生效，个人 first_only 不强制。
