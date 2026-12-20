#!/usr/bin/env python3
"""Unit tests for release_sync_server (no network, temp dirs only)."""
import base64
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import release_sync_server as rs  # noqa: E402

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_token(private_key, claims, kid="test-key"):
    header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
    signing_input = (
        b64url(json.dumps(header).encode()) + "." +
        b64url(json.dumps(claims).encode())
    )
    signature = private_key.sign(
        signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64url(signature)


def good_claims(version="0.9.17"):
    return {
        "iss": rs.OIDC_ISSUER,
        "aud": rs.OIDC_AUDIENCE,
        "exp": int(time.time()) + 600,
        "nbf": int(time.time()) - 10,
        "repository": rs.EXPECTED_REPOSITORY,
        "ref": f"refs/tags/v{version}",
        "workflow_ref": (
            f"{rs.EXPECTED_REPOSITORY}/{rs.EXPECTED_WORKFLOW}"
            f"@refs/tags/v{version}"),
        "event_name": "push",
    }


class OidcTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.lookup = staticmethod(lambda kid: cls.key.public_key() if kid == "test-key" else None)

    def test_valid_token(self):
        token = make_token(self.key, good_claims())
        claims = rs.verify_oidc_token(token, "0.9.17", key_lookup=self.lookup)
        self.assertEqual(claims["repository"], rs.EXPECTED_REPOSITORY)

    def test_wrong_version_ref_rejected(self):
        token = make_token(self.key, good_claims("0.9.16"))
        with self.assertRaises(rs.AuthError):
            rs.verify_oidc_token(token, "0.9.17", key_lookup=self.lookup)

    def test_wrong_repository_rejected(self):
        claims = good_claims()
        claims["repository"] = "evil/repo"
        claims["workflow_ref"] = claims["workflow_ref"].replace(
            rs.EXPECTED_REPOSITORY, "evil/repo")
        token = make_token(self.key, claims)
        with self.assertRaises(rs.AuthError):
            rs.verify_oidc_token(token, "0.9.17", key_lookup=self.lookup)

    def test_tampered_signature_rejected(self):
        token = make_token(self.key, good_claims())
        head, payload, sig = token.split(".")
        bad = head + "." + payload + "." + b64url(b"\x00" * 256)
        with self.assertRaises(rs.AuthError):
            rs.verify_oidc_token(bad, "0.9.17", key_lookup=self.lookup)


class StorageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "downloads"
        self.root.mkdir()
        self.db = Path(self.tmp.name) / "sync.db"
        conn = sqlite3.connect(str(self.db))
        conn.execute(
            "CREATE TABLE settings (key TEXT PRIMARY KEY, "
            "value TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)")
        conn.commit()
        conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def make_version(self, version):
        names = rs.expected_filenames(version)
        d = self.root / f"v{version}"
        d.mkdir(parents=True)
        (d / names["android"]).write_bytes(b"apk-" + version.encode())
        (d / names["windows"]).write_bytes(b"exe-" + version.encode())
        (d / names["macos"]).write_bytes(b"dmg-" + version.encode())
        (d / names["latest"]).write_text('{"version":"%s"}' % version)
        return d

    def test_finalize_updates_settings_and_prunes_to_five(self):
        for v in ["0.9.12", "0.9.13", "0.9.14", "0.9.15", "0.9.16"]:
            self.make_version(v)
        self.make_version("0.9.17")
        # Non-version dirs must never be pruned.
        (self.root / "misc").mkdir()
        result = rs.finalize_release(
            "0.9.17", "- fix things", root=self.root, db_path=self.db,
            public_base="https://ai.opcgrow.org", keep=5)
        self.assertEqual(result["removed"], ["v0.9.12"])
        self.assertEqual(len(result["kept"]), 5)
        self.assertTrue((self.root / "misc").exists())
        self.assertTrue((self.root / "latest.json").exists())
        self.assertTrue((self.root / "v0.9.17" / "index.html").exists())
        conn = sqlite3.connect(str(self.db))
        settings = dict(conn.execute("SELECT key, value FROM settings"))
        conn.close()
        self.assertEqual(settings["latest_version"], "0.9.17")
        self.assertEqual(
            settings["download_url_android"],
            "https://ai.opcgrow.org/downloads/v0.9.17/"
            "smart-organization-engine-android-release-v0.9.17.apk")
        self.assertEqual(
            settings["download_url_windows"],
            "https://ai.opcgrow.org/downloads/v0.9.17/"
            "smart-organization-engine-windows-x64-setup-v0.9.17.exe")
        self.assertEqual(
            settings["download_url_macos"],
            "https://ai.opcgrow.org/downloads/v0.9.17/"
            "smart-organization-engine-macos-universal-v0.9.17.dmg")
        self.assertEqual(settings["download_url"],
                         "https://ai.opcgrow.org/downloads/v0.9.17/")
        self.assertEqual(settings["update_changelog"], "- fix things")

    def test_finalize_missing_asset_fails(self):
        d = self.root / "v0.9.17"
        d.mkdir()
        with self.assertRaises(FileNotFoundError):
            rs.finalize_release("0.9.17", "", root=self.root, db_path=self.db)

    def test_upload_name_allowlist(self):
        self.assertTrue(rs.valid_upload_name(
            "0.9.17", "smart-organization-engine-android-release-v0.9.17.apk"))
        self.assertTrue(rs.valid_upload_name(
            "0.9.17", "smart-organization-engine-macos-universal-v0.9.17.dmg"))
        self.assertFalse(rs.valid_upload_name("0.9.17", "../evil.apk"))
        self.assertFalse(rs.valid_upload_name(
            "0.9.17", "smart-organization-engine-android-release-v0.9.16.apk"))


if __name__ == "__main__":
    unittest.main()
