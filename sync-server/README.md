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
| `TOTP_ENABLED` | *(auto)* | Two-factor (TOTP) switch. Unset = enabled only on the personal `first_only` instance, disabled on commercial instances. `true`/`false` forces it either way |
| `SETTINGS_ENCRYPTION_KEY` | *(empty)* | Base64/hex 32-byte key for AES-256-GCM encryption of secrets at rest (epay key, TOTP secrets). Empty = stored plaintext (legacy compatibility) |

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

## Two-factor authentication (TOTP, personal instance only)

Enabled by default only when `ALLOW_REGISTER=first_only` (see `TOTP_ENABLED`); commercial instances return `403 totp_disabled` for all TOTP endpoints and never gate login. User endpoints (Bearer): `POST /v1/auth/totp/setup` (pending secret + otpauth URL + 8 one-time recovery codes), `POST /v1/auth/totp/enable` `{totpCode}`, `POST /v1/auth/totp/disable` `{password, totpCode}`, `GET /v1/auth/totp/status`. Login with TOTP enabled: without `totpCode` returns `401 {error:"totp_required", totpRequired:true}` and no token; `totpCode` accepts a 6-digit RFC 6238 code (SHA-1, 30s, +/-1 step) or a recovery code (consumed on use). Admin TOTP is optional and unbound by default: `POST /v1/admin/totp/setup|enable|disable`, `GET /v1/admin/totp/status`; once enabled every `/v1/admin/*` call must carry `X-Admin-Totp` (missing -> `401 admin_totp_required`).
