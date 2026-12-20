#!/usr/bin/env python3
"""Release download sync endpoint for ai.opcgrow.org.

GitHub Actions (release.yml publish job, tag builds only) uploads the
Android APK, Windows installer, macOS dmg and latest.json here using a GitHub
Actions OIDC token. This service verifies the JWT against GitHub's
JWKS (no shared secret to store or rotate), writes the files under
<downloads-root>/v<version>/, updates the commerce settings in the
sync-server SQLite DB (latest_version + download links + changelog),
and prunes old version directories, keeping the newest KEEP_VERSIONS.

Endpoints (behind nginx location /release-sync/):
  GET  /release-sync/health
  PUT  /release-sync/v<version>/<filename>     (OIDC, X-Content-Sha256)
  POST /release-sync/v<version>/finalize       (OIDC, JSON body)
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import re
import shutil
import sqlite3
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

# ----- configuration (env overridable for tests) -----
DOWNLOADS_ROOT = Path(os.environ.get(
    "RELEASE_SYNC_DOWNLOADS_ROOT", "/www/wwwroot/ai.opcgrow.org/downloads"))
DB_PATH = Path(os.environ.get(
    "RELEASE_SYNC_DB_PATH", "/www/wwwroot/ai-sync/data/sync.db"))
PUBLIC_BASE = os.environ.get(
    "RELEASE_SYNC_PUBLIC_BASE", "https://ai.opcgrow.org").rstrip("/")
KEEP_VERSIONS = int(os.environ.get("RELEASE_SYNC_KEEP_VERSIONS", "5"))
BIND_HOST = os.environ.get("RELEASE_SYNC_HOST", "127.0.0.1")
BIND_PORT = int(os.environ.get("RELEASE_SYNC_PORT", "18789"))
MAX_FILE_BYTES = int(os.environ.get(
    "RELEASE_SYNC_MAX_FILE_BYTES", str(600 * 1024 * 1024)))

OIDC_ISSUER = "https://token.actions.githubusercontent.com"
OIDC_JWKS_URL = OIDC_ISSUER + "/.well-known/jwks"
OIDC_AUDIENCE = os.environ.get(
    "RELEASE_SYNC_OIDC_AUDIENCE", "ai.opcgrow.org-release-sync")
EXPECTED_REPOSITORY = os.environ.get(
    "RELEASE_SYNC_REPOSITORY", "aibochinese001/opc-multi-agents")
EXPECTED_WORKFLOW = ".github/workflows/release.yml"

VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def expected_filenames(version: str) -> dict[str, str]:
    return {
        "android": f"smart-organization-engine-android-release-v{version}.apk",
        "windows": f"smart-organization-engine-windows-x64-setup-v{version}.exe",
        "macos": f"smart-organization-engine-macos-universal-v{version}.dmg",
        "latest": "latest.json",
    }


def parse_version_dir(name: str) -> tuple[int, int, int] | None:
    m = VERSION_RE.match(name)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def valid_upload_name(version: str, filename: str) -> bool:
    return filename in expected_filenames(version).values()


# ----- GitHub Actions OIDC verification -----
_jwks_cache: dict = {"keys": {}, "fetched_at": 0.0}
_jwks_lock = threading.Lock()


def _fetch_jwks() -> dict:
    req = urllib.request.Request(
        OIDC_JWKS_URL, headers={"User-Agent": "maam-release-sync"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    keys = {}
    for jwk in data.get("keys", []):
        if jwk.get("kty") != "RSA" or not jwk.get("kid"):
            continue
        n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
        keys[jwk["kid"]] = RSAPublicNumbers(e, n).public_key()
    return keys


def _get_signing_key(kid: str):
    with _jwks_lock:
        fresh = time.time() - _jwks_cache["fetched_at"] < 3600
        if kid in _jwks_cache["keys"] and fresh:
            return _jwks_cache["keys"][kid]
        keys = _fetch_jwks()
        _jwks_cache["keys"] = keys
        _jwks_cache["fetched_at"] = time.time()
        return keys.get(kid)


def _b64url_decode(segment: str) -> bytes:
    segment += "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment.encode("ascii"))


class AuthError(Exception):
    pass


def verify_oidc_token(token: str, version: str, key_lookup=None) -> dict:
    """Verify a GitHub Actions OIDC JWT for a tag release of `version`.

    Raises AuthError on any mismatch. `key_lookup` is injectable for tests.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError("malformed token")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        claims = json.loads(_b64url_decode(parts[1]))
        signature = _b64url_decode(parts[2])
    except Exception as exc:  # noqa: BLE001
        raise AuthError("undecodable token") from exc
    if header.get("alg") != "RS256" or not header.get("kid"):
        raise AuthError("unexpected alg/kid")
    lookup = key_lookup or _get_signing_key
    public_key = lookup(header["kid"])
    if public_key is None:
        raise AuthError("unknown signing key")
    try:
        public_key.verify(
            signature,
            f"{parts[0]}.{parts[1]}".encode("ascii"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise AuthError("bad signature") from exc

    now = int(time.time())
    if claims.get("iss") != OIDC_ISSUER:
        raise AuthError("bad issuer")
    aud = claims.get("aud")
    if aud != OIDC_AUDIENCE and OIDC_AUDIENCE not in (aud or []):
        raise AuthError("bad audience")
    if int(claims.get("exp", 0)) <= now:
        raise AuthError("token expired")
    if int(claims.get("nbf", 0)) > now + 60:
        raise AuthError("token not yet valid")
    if claims.get("repository") != EXPECTED_REPOSITORY:
        raise AuthError("bad repository")
    expected_ref = f"refs/tags/v{version}"
    if claims.get("ref") != expected_ref:
        raise AuthError("bad ref")
    workflow_ref = claims.get("workflow_ref", "")
    if workflow_ref != f"{EXPECTED_REPOSITORY}/{EXPECTED_WORKFLOW}@{expected_ref}":
        raise AuthError("bad workflow")
    if claims.get("event_name") not in ("push", "workflow_dispatch"):
        raise AuthError("bad event")
    return claims


# ----- storage / settings -----
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def update_settings(version: str, changelog: str, db_path: Path = DB_PATH,
                    public_base: str = PUBLIC_BASE) -> dict:
    names = expected_filenames(version)
    urls = {
        "download_url": f"{public_base}/downloads/v{version}/",
        "download_url_android":
            f"{public_base}/downloads/v{version}/{names['android']}",
        "download_url_windows":
            f"{public_base}/downloads/v{version}/{names['windows']}",
        "download_url_macos":
            f"{public_base}/downloads/v{version}/{names['macos']}",
    }
    now_ms = int(time.time() * 1000)
    conn = sqlite3.connect(str(db_path), timeout=30)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        with conn:
            rows = [
                ("latest_version", version),
                ("download_url", urls["download_url"]),
                ("download_url_android", urls["download_url_android"]),
                ("download_url_windows", urls["download_url_windows"]),
                ("download_url_macos", urls["download_url_macos"]),
            ]
            if names.get("macos"):
                urls["download_url_macos"] = (
                    f"{public_base}/downloads/v{version}/{names['macos']}")
                rows.append(("download_url_macos", urls["download_url_macos"]))
            if changelog.strip():
                rows.append(("update_changelog", changelog.strip()[:4000]))
            for key, value in rows:
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at_ms) "
                    "VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET "
                    "value = excluded.value, "
                    "updated_at_ms = excluded.updated_at_ms",
                    (key, value, now_ms),
                )
    finally:
        conn.close()
    return urls


def prune_old_versions(root: Path = DOWNLOADS_ROOT,
                       keep: int = KEEP_VERSIONS,
                       current: str | None = None) -> dict:
    """Keep the newest `keep` vX.Y.Z dirs; delete the rest.

    The just-published `current` version is always kept.
    """
    if not root.exists():
        return {"kept": [], "removed": []}
    dirs = []
    for child in root.iterdir():
        parsed = parse_version_dir(child.name)
        if parsed is not None and child.is_dir() and not child.is_symlink():
            dirs.append((parsed, child))
    dirs.sort(key=lambda item: item[0], reverse=True)
    kept, removed = [], []
    for index, (_, child) in enumerate(dirs):
        if index < keep or child.name == f"v{current}":
            kept.append(child.name)
        else:
            shutil.rmtree(child)
            removed.append(child.name)
    return {"kept": kept, "removed": removed}


def write_version_index(version_dir: Path, version: str) -> None:
    names = expected_filenames(version)
    rows = "".join(
        f'<li><a href="{html.escape(names[key])}">{html.escape(names[key])}</a></li>'
        for key in ("android", "windows", "macos", "latest")
        if (version_dir / names[key]).exists()
    )
    page = (
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        f"<title>智能组织引擎 v{html.escape(version)} 下载</title></head>"
        f"<body><h1>智能组织引擎 v{html.escape(version)}</h1>"
        f"<ul>{rows}</ul></body></html>\n"
    )
    (version_dir / "index.html").write_text(page, encoding="utf-8")


def finalize_release(version: str, changelog: str,
                     root: Path = DOWNLOADS_ROOT,
                     db_path: Path = DB_PATH,
                     public_base: str = PUBLIC_BASE,
                     keep: int = KEEP_VERSIONS) -> dict:
    version_dir = root / f"v{version}"
    names = expected_filenames(version)
    missing = [names[key] for key in ("android", "windows", "macos")
               if not (version_dir / names[key]).is_file()]
    if missing:
        raise FileNotFoundError(f"missing assets: {', '.join(missing)}")
    for key in ("android", "windows", "macos"):
        if (version_dir / names[key]).stat().st_size == 0:
            raise ValueError(f"empty asset: {names[key]}")
    write_version_index(version_dir, version)
    latest = version_dir / names["latest"]
    if latest.is_file():
        shutil.copyfile(latest, root / "latest.json")
    urls = update_settings(version, changelog, db_path, public_base)
    pruned = prune_old_versions(root, keep, current=version)
    return {"version": version, "urls": urls, **pruned}


# ----- HTTP handler -----
class Handler(BaseHTTPRequestHandler):
    server_version = "maam-release-sync/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep journal readable
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorize(self, version: str) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_json(401, {"error": "missing bearer token"})
            return False
        try:
            verify_oidc_token(auth[len("Bearer "):].strip(), version)
        except AuthError as exc:
            self._send_json(403, {"error": f"oidc: {exc}"})
            return False
        except Exception as exc:  # noqa: BLE001 - JWKS fetch failure etc.
            self._send_json(502, {"error": f"oidc verify unavailable: {exc}"})
            return False
        return True

    def _parse_path(self):
        parts = [p for p in self.path.split("?")[0].split("/") if p]
        if parts[:1] != ["release-sync"] or len(parts) != 3:
            return None
        m = VERSION_RE.match(parts[1])
        if not m:
            return None
        version = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
        return version, parts[2]

    def do_GET(self):
        if self.path.split("?")[0] == "/release-sync/health":
            self._send_json(200, {"ok": True, "keepVersions": KEEP_VERSIONS})
        else:
            self._send_json(404, {"error": "not found"})

    def do_PUT(self):
        parsed = self._parse_path()
        if not parsed:
            self._send_json(404, {"error": "not found"})
            return
        version, filename = parsed
        if not valid_upload_name(version, filename):
            self._send_json(400, {"error": "unexpected filename"})
            return
        expected_sha = (self.headers.get("X-Content-Sha256") or "").strip().lower()
        if not SHA256_RE.match(expected_sha):
            self._send_json(400, {"error": "missing/invalid X-Content-Sha256"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "")
        except ValueError:
            self._send_json(411, {"error": "Content-Length required"})
            return
        if length <= 0 or length > MAX_FILE_BYTES:
            self._send_json(413, {"error": "file size out of range"})
            return
        if not self._authorize(version):
            return
        version_dir = DOWNLOADS_ROOT / f"v{version}"
        version_dir.mkdir(parents=True, exist_ok=True)
        tmp = version_dir / f".tmp-{filename}-{os.getpid()}-{threading.get_ident()}"
        digest = hashlib.sha256()
        remaining = length
        try:
            with tmp.open("wb") as fh:
                while remaining > 0:
                    chunk = self.rfile.read(min(1024 * 256, remaining))
                    if not chunk:
                        raise ConnectionError("upload truncated")
                    fh.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                fh.flush()
                os.fsync(fh.fileno())
            if digest.hexdigest() != expected_sha:
                tmp.unlink(missing_ok=True)
                self._send_json(400, {"error": "sha256 mismatch"})
                return
            os.replace(tmp, version_dir / filename)
        except Exception as exc:  # noqa: BLE001
            tmp.unlink(missing_ok=True)
            self._send_json(500, {"error": str(exc)})
            return
        self._send_json(200, {"ok": True, "version": version,
                              "filename": filename, "size": length,
                              "sha256": expected_sha})

    def do_POST(self):
        parsed = self._parse_path()
        if not parsed or parsed[1] != "finalize":
            self._send_json(404, {"error": "not found"})
            return
        version = parsed[0]
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length < 0 or length > 1024 * 1024:
            self._send_json(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length) if length else b"{}"
        if not self._authorize(version):
            return
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            self._send_json(400, {"error": "invalid json"})
            return
        if str(body.get("version", version)).lstrip("vV") != version:
            self._send_json(400, {"error": "version mismatch"})
            return
        # Optional per-file hash re-check before publishing settings.
        version_dir = DOWNLOADS_ROOT / f"v{version}"
        names = expected_filenames(version)
        for key, field in (("android", "androidSha256"),
                           ("windows", "windowsSha256"),
                           ("macos", "macosSha256")):
            want = str(body.get(field) or "").strip().lower()
            if want:
                path = version_dir / names[key]
                if not path.is_file() or sha256_file(path) != want:
                    self._send_json(409, {"error": f"{key} hash mismatch"})
                    return
        try:
            result = finalize_release(
                version, str(body.get("changelog") or ""))
        except FileNotFoundError as exc:
            self._send_json(409, {"error": str(exc)})
            return
        except Exception as exc:  # noqa: BLE001
            self._send_json(500, {"error": str(exc)})
            return
        self._send_json(200, {"ok": True, **result})


def main() -> None:
    DOWNLOADS_ROOT.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    print(f"release-sync listening on {BIND_HOST}:{BIND_PORT}, "
          f"downloads={DOWNLOADS_ROOT}, keep={KEEP_VERSIONS}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
