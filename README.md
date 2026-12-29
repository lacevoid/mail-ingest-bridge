# mail-ingest-bridge

Delivers internet mail for a domain into local Dovecot mailboxes
through Cloudflare's port 25 edge — no public port 25, no provider
port forwarding, and no SMTP submission account needed on the mail
server for inbound mail.

## How it works

```text
sender
  -> MX lookup -> Cloudflare edge :25
  -> Email Routing catch-all rule
  -> Worker "mail-ingest-bridge" (email handler)
  -> POST https://mailingests1.rooty.id/ingest  (HMAC-signed raw MIME)
  -> Cloudflare Tunnel -> nginx -> loopback proxy device (18086)
  -> mail-ingest service (in the mail container)
  -> LMTP 127.0.0.1:24 -> Dovecot mailbox
```

1. **Edge acceptance.** MX records point at Cloudflare, so any
   internet sender can deliver to the domain on the standard port 25.
   The catch-all Email Routing rule sends every message for the
   domain to the Worker. The catch-all is enabled in the dashboard:
   the API returns `409 Invalid rule operation` for catch-all
   update/delete, so toggling it from the CLI does not work.
2. **Worker validation and signing.** The Worker checks the
   recipient is at the allowed domain with a well-formed localpart,
   enforces a size cap, reads the raw MIME stream once, and POSTs it
   to the ingest service with headers for envelope sender/recipient,
   a timestamp, and an HMAC-SHA256 signature over
   `<timestamp>.<raw>` made with the shared secret binding.
3. **Ingest verification.** The ingest service re-checks signature
   and timestamp freshness (300s window), recipient domain, message
   size, and — critically — that each recipient is a *known account*
   in the Dovecot passwd-file. Dovecot LMTP otherwise auto-creates a
   mailbox for any localpart, so unknown accounts are refused here,
   before LMTP is touched.
4. **Delivery decision.**
   - Known account -> LMTP injection -> delivered locally.
   - Unknown account -> ingest answers `550` -> the Worker calls
     `setReject`, and the sender receives a permanent rejection.
   - Transient failure (ingest unreachable, 5xx) -> the Worker falls
     back to forwarding the message to a verified destination
     address, so mail is not lost because the bridge is down.

## Components

| Piece | Path | Role |
| --- | --- | --- |
| Worker | `scripts/cloudflare/workers/mail-ingest-bridge/src/index.mjs` | Email handler: validation, HMAC signing, fallback policy |
| Ingest service | `scripts/mail/python/mail-ingest.py` | Standalone stdlib daemon in the mail container; LMTP injection |
| Deploy wrapper | `scripts/cloudflare/shell/cf-mail-ingest-bridge.sh` | `deploy` / `secret` / `rules` subcommands, dry-run by default |
| Worker tests | `.../src/index.test.mjs`, `scripts/cloudflare/python/cf-mail-ingest-selftest.py` | Node suite + hermetic wrapper |
| Ingest tests | `scripts/mail/python/mail-ingest-selftest.py` | Signature, freshness, allowlist, size, HTTP handler with fake LMTP injector |

## Configuration

Worker environment (set in `cloudflare.config.ts` / `wrangler.jsonc`;
replace the placeholder fallback with your own verified destination
before deploying):

| Variable | Meaning |
| --- | --- |
| `INGEST_URL` | Ingest endpoint, e.g. `https://mailingests1.rooty.id/ingest` |
| `ALLOWED_DOMAIN` | Only recipients at this domain are signed and forwarded |
| `FALLBACK_ADDRESS` | Verified Email Routing destination for transient failures |
| `MAX_BYTES` | Worker-side message size cap (default 20971520) |
| `MAIL_INGEST_SECRET` | Shared HMAC secret — Worker secret binding only, never in git |

Ingest service flags: `--bind`, `--port` (18086), `--secret-file`,
`--allowed-domain`, `--users-file` (Dovecot passwd-file used for the
known-account check), `--max-bytes`, `--lmtp-host`, `--lmtp-port`.

## Deploy sketch

1. **Ingest service** (in the mail container): copy
   `mail-ingest.py` to `/usr/local/lib/`, write the shared secret to
   `/etc/mail-ingest/secret` (mode `0600`), run it under your init
   system on the loopback-routed port, and publish that port through
   your tunnel + nginx loopback device chain.
2. **Worker**: in `scripts/cloudflare/workers/mail-ingest-bridge/`
   run `npm install` once (dev-only: wrangler + cf build tooling;
   `node_modules/` is not committed), set `FALLBACK_ADDRESS` to a
   verified destination, then
   `scripts/cloudflare/shell/cf-mail-ingest-bridge.sh deploy --execute`.
3. **Secret**: generate a long random token, store it in your
   password manager, inject it into the deploy shell from the
   environment (never as a CLI argument), and run
   `cf-mail-ingest-bridge.sh secret --execute`. Put the same value in
   the ingest secret file.
4. **Routing**: in the Cloudflare dashboard, enable the catch-all
   Email Routing rule with action *Send to a Worker* →
   `mail-ingest-bridge`. Remove older per-address rules with
   `cf-mail-ingest-bridge.sh rules --execute` if present.

## Security notes

- Unauthenticated POSTs get `401`; signature and timestamp are both
  checked, so captured requests expire.
- Unknown accounts are refused permanently (`550`) before LMTP, so
  the bridge cannot be used to create mailboxes or probe account
  existence beyond the permanent/temporary distinction.
- Size caps exist at every layer (Worker, ingest, reverse proxy).
- The secret exists in exactly two places: the Worker secret binding
  and the ingest secret file. It is injected from the environment at
  deploy time and is never committed.

## Tests

```sh
python3 scripts/mail/python/mail-ingest-selftest.py
python3 scripts/cloudflare/python/cf-mail-ingest-selftest.py
# inside the worker directory, after npm install:
node --test src/index.test.mjs
```

## Troubleshooting

- `409 Invalid rule operation` on catch-all update/delete: the
  catch-all rule is dashboard-managed; set/activate it in the UI.
- Sender receives `550`/`555 recipient not found`: the account does
  not exist in the Dovecot passwd-file (by design).
- Sender receives `421 Upstream error`: the Worker threw before
  accepting (check Worker logs; a common cause is a handler
  signature mistake, since Cloudflare passes `ctx` as third arg).
- `413` at the proxy: raise the reverse-proxy body limit above the
  ingest cap (the fleet nginx default here is 25m).
