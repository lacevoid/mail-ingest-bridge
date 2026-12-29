#!/usr/bin/env python3
"""Hermetic selftest for mail-ingest service logic and HTTP handler.

Covers signature valid/tampered/stale, recipient allowlist, size cap,
bad path, LMTP refusal mapping, and health endpoint. Fake injector;
no network beyond loopback test server, no real mailbox.
"""
import importlib.util
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("mail_ingest", HERE / "mail-ingest.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

SECRET = b"test-ingest-secret"
RAW = b"From: a@example.net\r\nTo: aira@rooty.id\r\nSubject: bridge test\r\n\r\nbody\r\n"


def signed_headers(raw=RAW, secret=SECRET, ts=None, sender="a@example.net",
                   to="aira@rooty.id"):
    import time
    ts = str(int(time.time()) if ts is None else ts)
    return {
        "Content-Type": "message/rfc822",
        "X-Envelope-From": sender,
        "X-Envelope-To": to,
        "X-Ingest-Timestamp": ts,
        "X-Ingest-Signature": mod.compute_signature(secret, ts, raw),
    }


class SignatureTest(unittest.TestCase):
    def test_valid_signature(self):
        import time
        now = int(time.time())
        sig = mod.compute_signature(SECRET, now, RAW)
        self.assertTrue(mod.verify_signature(SECRET, now, RAW, sig, now=now))
        self.assertTrue(mod.verify_signature(
            SECRET, now, RAW, "sha256=" + sig.upper(), now=now))

    def test_tampered_body_refused(self):
        import time
        now = int(time.time())
        sig = mod.compute_signature(SECRET, now, RAW)
        self.assertFalse(mod.verify_signature(SECRET, now, RAW + b"x", sig, now=now))

    def test_stale_timestamp_refused(self):
        sig = mod.compute_signature(SECRET, 1000, RAW)
        self.assertFalse(mod.verify_signature(SECRET, 1000, RAW, sig, now=2000))

    def test_wrong_secret_and_garbage_refused(self):
        import time
        now = int(time.time())
        sig = mod.compute_signature(b"other", now, RAW)
        self.assertFalse(mod.verify_signature(SECRET, now, RAW, sig, now=now))
        self.assertFalse(mod.verify_signature(SECRET, "soon", RAW, sig, now=now))
        self.assertFalse(mod.verify_signature(SECRET, now, RAW, "", now=now))


class HttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.captured = []
        cls.refused = {}

        def injector(raw, sender, recipients):
            cls.captured.append((raw, sender, recipients))
            return cls.refused

        import tempfile
        fd, cls.users_file = tempfile.mkstemp()
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write("aira@rooty.id:$6$hash\npostmaster@rooty.id:$6$hash\n")
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), mod.IngestHandler)
        cls.server.ingest_config = mod.IngestConfig(
            SECRET, "rooty.id", 1024, injector, users_file=cls.users_file)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.captured.clear()
        type(self).refused = {}

    def post(self, path="/ingest", raw=RAW, headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(url, data=raw, method="POST",
                                       headers=headers or signed_headers(raw))
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_valid_delivery(self):
        code, payload = self.post()
        self.assertEqual(code, 200)
        self.assertEqual(payload["recipients"], ["aira@rooty.id"])
        self.assertEqual(len(self.captured), 1)
        self.assertEqual(self.captured[0][1], "a@example.net")

    def test_bad_signature_401_and_no_inject(self):
        headers = signed_headers()
        headers["X-Ingest-Signature"] = "0" * 64
        code, _ = self.post(headers=headers)
        self.assertEqual(code, 401)
        self.assertEqual(self.captured, [])

    def test_wrong_domain_recipient_550_and_no_inject(self):
        code, _ = self.post(headers=signed_headers(to="victim@other.example"))
        self.assertEqual(code, 550)
        self.assertEqual(self.captured, [])

    def test_oversize_413(self):
        big = b"x" * 2048
        code, _ = self.post(raw=big, headers=signed_headers(raw=big))
        self.assertEqual(code, 413)

    def test_wrong_path_404(self):
        code, _ = self.post(path="/elsewhere")
        self.assertEqual(code, 404)

    def test_unknown_account_550_and_no_inject(self):
        code, payload = self.post(headers=signed_headers(to="tidakada@rooty.id"))
        self.assertEqual(code, 550)
        self.assertEqual(self.captured, [])
        self.assertIn("tidakada@rooty.id", payload.get("refused", []))

    def test_lmtp_refusal_is_permanent_550(self):
        type(self).refused = {"aira@rooty.id": (550, b"no")}
        code, payload = self.post()
        self.assertEqual(code, 550)
        self.assertIn("aira@rooty.id", payload.get("refused", []))

    def test_healthz(self):
        url = f"http://127.0.0.1:{self.port}/healthz"
        with urllib.request.urlopen(url, timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read()), {"ok": True})


if __name__ == "__main__":
    unittest.main(verbosity=2)
