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

> **Snapshot size (32 MiB):** clients may upload encrypted snapshot
> envelopes up to 32 MiB. Existing deployments must raise the limit
> explicitly — set `MAX_SNAPSHOT_BYTES=33554432` in the compose
> environment (both the commercial and personal instances) and
> recreate the container, and raise the reverse-proxy body limit
> for the API, e.g. nginx `location /v1/ { client_max_body_size 40m; }`
> (the PUT body wraps the envelope in JSON, so allow headroom).
> Without this, oversize snapshots fail with HTTP 413 even though
> the client accepts them.

> **Large chunked snapshot (`snapshotLargeV1`):** snapshots beyond the
> core cap upload as content-addressed chunks plus a manifest. Upload
> each chunk with `PUT /v1/blobs/:sha256` and header
> `X-Blob-Kind: snapshot-chunk` (each chunk still bounded by
> `MAX_BLOB_BYTES`; no header means `media`, the legacy kind), then
> commit with `PUT /v1/snapshot/large`
> `{manifest:{chunkSha256s,totalBytes,sha256,exportedAtMs},expectedRevision}`
> (the flat shape without the `manifest` wrapper is also accepted).
> At most 256 chunks and 1 GiB total; every chunk must already be a
> blob of the same account and `totalBytes` must equal the sum of
> chunk sizes (duplicates count per occurrence), otherwise the commit
> fails (`400 chunk_missing` / `total_bytes_mismatch`, `409
> revision_conflict` on a stale `expectedRevision`, `413` over 1 GiB).
> `GET /v1/snapshot/large` returns `{exists,revision,updatedAtMs,
> chunkSha256s,totalBytes,sha256,exportedAtMs,manifest:{...}}`.
> Committing garbage-collects `snapshot-chunk` blobs referenced by
> neither the new nor the previous manifest once they are older than
> 1 hour (superseded chunks get a fresh 1-hour grace); `media` blobs
> are never garbage-collected, and content used as both stays `media`.
> `GET /health` advertises `features.snapshotLargeV1` plus
> `snapshotLarge.{maxChunks,maxTotalBytes,maxBlobBytes}`; WebSocket
> pushes `{"type":"snapshot_updated","kind":"large",...}` (core pushes
> carry `"kind":"core"`) and the welcome frame carries
> `snapshotLargeRevision`. The core `/v1/snapshot` path is unchanged.
> Reverse proxies only need the existing `/v1/` body limit to cover a
> single chunk (e.g. 40m for 20 MiB chunks); the manifest is tiny.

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
| `MAX_SNAPSHOT_BYTES` | `33554432` | Maximum snapshot JSON size (32 MiB) |
| `MAX_BLOB_BYTES` | `20971520` | Maximum encrypted blob size (20 MiB) |
| `ADMIN_TOKEN` | *(empty)* | Enables the `/admin` panel and `/v1/admin/*` API (Bearer token). Empty = admin disabled |
| `PUBLIC_BASE_URL` | *(empty)* | Public origin (e.g. `https://ai.opcgrow.org`) used for epay notify/return URLs; falls back to Host/X-Forwarded-Proto |
| `SETTINGS_ENCRYPTION_KEY` | *(empty)* | Base64/hex 32-byte key for AES-256-GCM encryption of secrets at rest (epay and OAuth credentials). Empty = stored plaintext (legacy compatibility) |

| `SETTINGS_ENCRYPTION_KEY` | *(empty)* | Key material (PBKDF2-derived) for AES-256-GCM encryption of secrets in settings, currently the SMTP password. Empty = admin API refuses to save an SMTP password; changing it requires re-entering the password |
| `EMAIL_DEV_ECHO_CODE` | *(empty)* | Dev only: `1` makes send-code return the code in the response instead of mailing it. Never enable in production |

## Hosted-service commerce (trial / service period / epay)

Open registration (`ALLOW_REGISTER=true`) gives new accounts a trial
(default 1 day, admin-configurable); after expiry, sync endpoints return
`403 trial_expired` while profile and payment endpoints stay usable, and
login returns the same restricted error with a token in the body.
The software is free and open source; payment is only for an operator's
hosted account/data-management service (server, storage, bandwidth, security
and operations), never for the software itself. The OPCGROW hosted service is
¥99 for a 3-year service period (regular ¥280) via epay:
`GET /v1/pay/config`, `POST /v1/pay/orders`, `GET /v1/pay/orders/:id`,
`GET|POST /v1/pay/notify`. The `first_only` personal/self-hosted mode is
unaffected and the first user is exempt from entitlement checks. Trial days, price, epay credentials and payment
methods (wxpay/alipay/ecny/usdt, each with an epay `type`) are managed in
the `/admin` panel; the epay key is stored server-side and never echoed.

## Authenticator-app TOTP (disabled)

Authenticator-app TOTP is retired on both personal and commercial
instances. Legacy `/v1/auth/totp/*` and `/v1/admin/totp/*` endpoints return
`403 totp_disabled`, login never asks for an authenticator code, and
`TOTP_ENABLED` no longer enables the feature. Use email verification codes
or GitHub/Google/Microsoft OAuth for account security.

## Email verification codes (register / login / bind / reset_password)

`POST /v1/auth/email/code` `{email, purpose: register|login|bind|reset_password}` sends a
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

## User center (OAuth binding state, bind/unbind, password)

`GET /v1/auth/profile` (Bearer) additionally returns `oauthIdentities`
(one entry per provider `github|google|microsoft`:
`{provider,label,bound,configured,email,nickname,avatarUrl,boundAtMs,lastLoginAtMs}`)
and `passwordSet`/`hasPassword` (false for OAuth-created accounts, whose
stored password hash is random and unusable). Bind an authorized account
to the logged-in user: `POST /v1/auth/oauth/bind/start` `{provider}`
(Bearer) returns `{authorizeUrl,pollToken,expiresInSeconds,mode:"bind"}`;
open the URL and poll `POST /v1/auth/oauth/poll` as with login — a
finished bind returns `{status:"done",auth:{ok:true,mode:"bind",provider,alreadyBound,identity,oauthIdentities}}`
and issues no session. Binding an identity already attached to another
account, or a second identity of the same provider, is rejected in the
callback. Unbind: `POST /v1/auth/oauth/unbind` `{provider}` (or
`DELETE /v1/auth/oauth/:provider`); it refuses with
`409 last_login_method` when no other usable login method would remain
(password only if set, bound email only while codes are deliverable,
each other OAuth identity). Change password while logged in:
`POST /v1/auth/password/change` `{oldPassword?,emailCode?,newPassword}`
— old password or a `reset_password` code sent to the bound email
(the only way for OAuth-created accounts to set a first password);
other device sessions are revoked. Forgot password:
`POST /v1/auth/email/code` `{email,purpose:"reset_password"}` (anonymous:
registered emails only; with a session: own bound email only), then
`POST /v1/auth/password/reset` `{email,code,newPassword}`, which revokes
all device sessions.


## Landing page deploy (ai.opcgrow.org)

The landing page in `landing/` is served by nginx as static files from
`/www/wwwroot/ai.opcgrow.org` (the sync-server container only handles
`/v1/*`, `/health`, `/account`, `/admin`). Deploy it with
`sync-server/deploy-landing.sh` — do not `cp -a` by hand: assets created on
the server may carry mode 640, which nginx (user `www`) cannot read, breaking
images such as the pricing payment icons (`pay-wxpay.png`, `pay-ecny.png`
returned 403). The script normalizes deployed files to world-readable and
verifies the payment icons return 200. Use `--logos-only` to refresh icons
without touching the live `index.html`.
