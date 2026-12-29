#!/usr/bin/env python3
"""Mail ingest service: authenticated LMTP injection inside the mail container.

Deployed standalone into the mail container (no repository imports by
design: this is the rule-30 small single-consumer utility exception,
a daemon whose only job is receiving already-routed mail from the
Cloudflare Email Worker bridge and injecting it through LMTP).
The public path is: Cloudflare MX -> Email Routing -> Worker ->
POST https://mailingests1.rooty.id/ingest (tunnel -> nginx loopback
device) -> this service -> LMTP 127.0.0.1:24 -> Dovecot mailbox.

Authentication: HMAC-SHA256 over "<timestamp>.<raw bytes>" with the
shared secret from --secret-file, header X-Ingest-Signature, plus a
freshness window (default 300s). Envelope recipients must be in the
allowlist. Passwords/secrets are read from the secret file at
startup and never printed. Standard library only.
"""
import argparse
import hashlib
import hmac
import json
import smtplib
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_CLOCK_SKEW_SECONDS = 300


def compute_signature(secret, timestamp, raw):
    msg = str(timestamp).encode() + b"." + raw
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_signature(secret, timestamp, raw, signature, now=None):
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = int(time.time()) if now is None else int(now)
    if abs(current - ts) > MAX_CLOCK_SKEW_SECONDS:
        return False
    given = (signature or "").removeprefix("sha256=").strip().lower()
    if not given:
        return False
    return hmac.compare_digest(given, compute_signature(secret, ts, raw))


def lmtp_inject(raw, sender, recipients, host="127.0.0.1", port=24,
                factory=None):
    factory = factory or smtplib.LMTP
    client = factory(host, port, timeout=30)
    try:
        refused = client.sendmail(sender, list(recipients), raw)
        return dict(refused)
    finally:
        try:
            client.quit()
        except Exception:
            pass


def load_known_users(path):
    users = set()
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return users
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#"):
            addr = line.split(":", 1)[0].strip().lower()
            if "@" in addr:
                users.add(addr)
    return users


class IngestConfig:
    def __init__(self, secret, domain, max_bytes, injector,
                 users_file="/etc/dovecot/users"):
        self.secret = secret
        self.domain = domain
        self.max_bytes = max_bytes
        self.injector = injector  # callable(raw, sender, recipients) -> refused dict
        self.users_file = users_file
        self._users = set()
        self._users_mtime = None

    def known_users(self):
        # Dovecot LMTP auto-creates mailboxes for unknown localparts,
        # so existence is enforced here against the passwd-file,
        # reloaded when the file changes (account admin edits it).
        try:
            mtime = Path(self.users_file).stat().st_mtime_ns
        except OSError:
            return self._users
        if mtime != self._users_mtime:
            self._users = load_known_users(self.users_file)
            self._users_mtime = mtime
        return self._users


class IngestHandler(BaseHTTPRequestHandler):
    server_version = "mail-ingest/1"

    def log_message(self, fmt, *args):  # keep logs one-line, no bodies
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send_json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self._send_json(200, {"ok": True})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        cfg = self.server.ingest_config
        if self.path != "/ingest":
            self._send_json(404, {"error": "not found"})
            return
        length = self.headers.get("Content-Length", "")
        try:
            size = int(length)
        except ValueError:
            size = -1
        if size < 0 or size > cfg.max_bytes:
            self._send_json(413, {"error": "message size out of range"})
            return
        raw = self.rfile.read(size)
        if len(raw) != size:
            self._send_json(400, {"error": "truncated body"})
            return
        timestamp = self.headers.get("X-Ingest-Timestamp", "")
        signature = self.headers.get("X-Ingest-Signature", "")
        if not verify_signature(cfg.secret, timestamp, raw, signature):
            self._send_json(401, {"error": "bad signature"})
            return
        sender = (self.headers.get("X-Envelope-From") or "").strip().lower()
        recipients = [r.strip().lower() for r in
                      (self.headers.get("X-Envelope-To") or "").split(",") if r.strip()]
        if "@" not in sender or not recipients:
            self._send_json(400, {"error": "missing envelope"})
            return
        known = cfg.known_users()
        invalid = [r for r in recipients
                   if not _valid_recipient(r, cfg.domain) or r not in known]
        if invalid:
            self._send_json(550, {"error": "recipient refused", "refused": invalid})
            return
        try:
            refused = cfg.injector(raw, sender, recipients)
        except Exception as exc:
            self._send_json(502, {"error": f"lmtp delivery failed: {type(exc).__name__}"})
            return
        if refused:
            # Permanent: the local mail store does not have this account.
            # The Worker propagates 550 to the sender instead of falling back.
            self._send_json(550, {"error": "recipient refused",
                                   "refused": sorted(refused)})
            return
        self._send_json(200, {"ok": True, "recipients": recipients, "size": len(raw)})


_LOCALPART_RE = __import__("re").compile(r"[a-z0-9][a-z0-9._-]*")


def _valid_recipient(address, domain):
    local, sep, suffix = address.partition("@")
    return bool(sep and suffix == domain and _LOCALPART_RE.fullmatch(local)
                and ".." not in local)


def build_server(bind, port, secret_file, allowed_domain, max_bytes, lmtp_host, lmtp_port,
                 users_file="/etc/dovecot/users"):
    secret = Path(secret_file).read_bytes().strip()
    if not secret:
        raise SystemExit("secret file is empty")
    domain = allowed_domain.strip().lower().lstrip("@")
    if "." not in domain:
        raise SystemExit("allowed domain must be a dotted domain")

    def injector(raw, sender, recipients):
        return lmtp_inject(raw, sender, recipients, lmtp_host, lmtp_port)

    server = ThreadingHTTPServer((bind, port), IngestHandler)
    server.ingest_config = IngestConfig(secret, domain, int(max_bytes), injector,
                                        users_file=users_file)
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=18086)
    parser.add_argument("--secret-file", default="/etc/mail-ingest/secret")
    parser.add_argument("--allowed-domain", default="rooty.id",
                        help="only recipients at this domain are injected; "
                             "unknown localparts are refused by LMTP")
    parser.add_argument("--max-bytes", type=int, default=20 * 1024 * 1024)
    parser.add_argument("--users-file", default="/etc/dovecot/users",
                        help="dovecot passwd-file; recipients not listed are refused")
    parser.add_argument("--lmtp-host", default="127.0.0.1")
    parser.add_argument("--lmtp-port", type=int, default=24)
    args = parser.parse_args()
    server = build_server(args.bind, args.port, args.secret_file,
                          args.allowed_domain, args.max_bytes,
                          args.lmtp_host, args.lmtp_port,
                          users_file=args.users_file)
    print(f"mail-ingest listening on {args.bind}:{args.port}", file=sys.stderr)
    server.serve_forever()


if __name__ == "__main__":
    main()
