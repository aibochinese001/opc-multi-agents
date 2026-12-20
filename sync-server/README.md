# Diehao Sync Server (`diehao-sync-server`)

Self-hosted, zero-knowledge multi-device sync backend for **Diehao (Multi-Agent Account Manager)**.
Supports user/device authentication, optimistic-locked encrypted snapshots, incremental encrypted event logs (group chats, direct chats, notes), WebSocket realtime push, and encrypted blob storage.

## Quick Start (Docker)

Uses prebuilt multi-arch image `ghcr.io/ldjx7/diehao-sync-server:latest` (`linux/amd64`, `linux/arm64`):

```bash
cd sync-server
docker compose up -d
```

Server listens on `http://0.0.0.0:8787` by default. Put Nginx / Caddy / Cloudflare Tunnel with HTTPS in front for public access.

## One-Click Deploy (Cloudflare Workers)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ldjx7/multi-agent-account-manager/tree/main/sync-server-cf)

After deploying, adjust `ALLOW_REGISTER` / `INVITE_CODE` or bind a custom domain in the Cloudflare Dashboard (`sync-server-cf/`).

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `BIND_ADDR` | `0.0.0.0:8787` | Listen address |
| `DATA_DIR` | `./data` | Directory for `sync.db` and `blobs/` |
| `ALLOW_REGISTER` | `first_only` | `first_only` (auto-lock after first user), `true`, or `false` |
| `INVITE_CODE` | *(empty)* | Optional invite code required by `/v1/auth/register` |
| `MAX_SNAPSHOT_BYTES` | `16777216` | Maximum snapshot JSON size (16 MiB) |
| `MAX_BLOB_BYTES` | `20971520` | Maximum encrypted blob size (20 MiB) |
| `ADMIN_TOKEN` | *(empty)* | Enables the `/admin` panel and `/v1/admin/*` API (Bearer token). Empty = admin disabled |
| `PUBLIC_BASE_URL` | *(empty)* | Public origin (e.g. `https://ai.opcgrow.org`) used for epay notify/return URLs; falls back to Host/X-Forwarded-Proto |
| `SETTINGS_ENCRYPTION_KEY` | *(empty)* | Base64/hex 32-byte key for AES-256-GCM encryption of secrets at rest (epay and OAuth credentials). Empty = stored plaintext (legacy compatibility) |

| `SETTINGS_ENCRYPTION_KEY` | *(empty)* | Key material (PBKDF2-derived) for AES-256-GCM encryption of secrets in settings, currently the SMTP password. Empty = admin API refuses to save an SMTP password; changing it requires re-entering the password |
| `EMAIL_DEV_ECHO_CODE` | *(empty)* | Dev only: `1` makes send-code return the code in the response instead of mailing it. Never enable in production |

## Commerce (trial / buyout / epay)

Open registration (`ALLOW_REGISTER=true`) gives new accounts a trial
(default 1 day, admin-configurable); after expiry, sync endpoints return
`403 trial_expired` while profile and payment endpoints stay usable, and
login returns the same restricted error with a token in the body.
Buyout (default ¥99) is permanent via epay: `GET /v1/pay/config`,
`POST /v1/pay/orders`, `GET /v1/pay/orders/:id`, `GET|POST /v1/pay/notify`.
The `first_only` personal mode is unaffected: pre-commerce users are
grandfathered to buyout at migration and the first user is exempt from
entitlement checks. Trial days, price, epay credentials and payment
methods (wxpay/alipay/ecny/usdt, each with an epay `type`) are managed in
the `/admin` panel; the epay key is stored server-side and never echoed.

## Authenticator-app TOTP (disabled)

Authenticator-app TOTP is retired on both personal and commercial
instances. Legacy `/v1/auth/totp/*` and `/v1/admin/totp/*` endpoints return
`403 totp_disabled`, login never asks for an authenticator code, and
`TOTP_ENABLED` no longer enables the feature. Use email verification codes
or GitHub/Google/Microsoft OAuth for account security.

## Email verification codes (register / login / bind)

`POST /v1/auth/email/code` `{email, purpose: register|login|bind}` sends a
6-digit code (10 min TTL, 60s resend cooldown, 10/day per email, 5 verify
attempts; only a salted PBKDF2 hash is stored). `bind` requires a session.
Register accepts `email` + `nickname` + `emailCode`; once SMTP is
configured and registration is open, email verification is mandatory for
new accounts, while legacy accounts without email keep password login and
can bind later via `POST /v1/auth/email/bind`. `POST /v1/auth/email/login`
`{email, code}` issues a session. Profile/login/register responses carry
`email`, `nickname`, `emailBound`; `PUT /v1/auth/profile` `{nickname}`
updates the nickname. SMTP (host/port/username/password/from/security
`ssl|starttls|none`) is managed in the `/admin` 授权登录 → 邮箱 SMTP sub-tab (QQ prefilled: smtp.qq.com:465 SSL; only the QQ mailbox + authorization code need filling) with a test
send (`POST /v1/admin/smtp/test`); until it is configured, send-code
returns `503 smtp_not_configured` instead of pretending success.
`GET /health` reports `emailAuth.{smtpConfigured,devEchoCode,emailRequiredForRegister}`.
