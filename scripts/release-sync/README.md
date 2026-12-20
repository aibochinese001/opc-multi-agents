# Release download sync

Every tagged release build (`v*`) automatically mirrors its installers
from GitHub Actions to the commerce server and updates the admin
settings, so the landing page and the in-client update check point at
`https://ai.opcgrow.org/downloads/...` direct links.

## How it works

1. `.github/workflows/release.yml` publish job builds the APK + Windows + macOS (universal dmg)
   installer and creates the GitHub Release as before.
2. The same job then requests a GitHub Actions OIDC token
   (audience `ai.opcgrow.org-release-sync`, `id-token: write`) and
   `PUT`s the APK, installer, dmg and `latest.json` to
   `https://ai.opcgrow.org/release-sync/v<version>/<filename>` with an
   `X-Content-Sha256` header, then `POST`s `.../finalize` with the
   changelog and file hashes. No shared secret exists anywhere.
3. `release_sync_server.py` (systemd `maam-release-sync`, bound to
   127.0.0.1:18789 behind nginx) verifies the JWT against GitHub's
   JWKS and checks issuer, audience, expiry, repository
   (`aibochinese001/opc-multi-agents`), tag ref and workflow path.
   Uploads are hash-checked and atomically renamed into
   `/www/wwwroot/ai.opcgrow.org/downloads/v<version>/`.
4. Finalize re-checks both installers, writes a per-version
   `index.html`, copies `latest.json` to `downloads/latest.json`,
   updates the commerce DB settings (`latest_version`, `download_url`,
   `download_url_android`, `download_url_windows`,
   `download_url_macos`, `update_changelog`)
   and prunes version directories beyond the newest 5.

Only the exact expected filenames for that version are accepted, file
size is capped (600 MB), and non-version directories are never pruned.

## Server install (already done on the cloud server)

```bash
install -d /www/wwwroot/ai-sync/release-sync /www/wwwroot/ai.opcgrow.org/downloads
cp scripts/release-sync/release_sync_server.py /www/wwwroot/ai-sync/release-sync/
cp scripts/release-sync/maam-release-sync.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now maam-release-sync
# nginx ai.opcgrow.org 443 server block:
#   location /release-sync/ {
#       client_max_body_size 600m;
#       proxy_pass http://127.0.0.1:18789;
#       proxy_set_header Host $host;
#       proxy_request_buffering off;
#       proxy_read_timeout 600s;
#       proxy_send_timeout 600s;
#   }
nginx -t && nginx -s reload
curl https://ai.opcgrow.org/release-sync/health
```

## Tests

```bash
python3 -m unittest discover -s scripts/release-sync
```
