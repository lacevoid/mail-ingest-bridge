#!/usr/bin/env python3
"""Selftest wrapper for the mail ingest bridge Worker.

Runs the syntax check and the Node test suite of
scripts/cloudflare/workers/mail-ingest-bridge/src/index.mjs
(signature verification against an independent HMAC computation,
fallback forwarding, recipient/size rejections). Hermetic: the
Worker's fetch is stubbed inside the Node tests; no network.
"""
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2] / "cloudflare" / "workers" / "mail-ingest-bridge"
SRC = PROJECT / "src" / "index.mjs"
TEST = PROJECT / "src" / "index.test.mjs"


@unittest.skipUnless(shutil.which("node"), "node not available")
class MailIngestBridgeWorkerTest(unittest.TestCase):
    def test_worker_files_exist(self):
        self.assertTrue(SRC.is_file(), SRC)
        self.assertTrue(TEST.is_file(), TEST)
        self.assertTrue((PROJECT / "wrangler.jsonc").is_file())

    def test_syntax_and_node_tests(self):
        check = subprocess.run(["node", "--check", str(SRC)],
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(check.returncode, 0, check.stderr)
        run = subprocess.run(["node", "--test", str(TEST)],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("fail 0", run.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
