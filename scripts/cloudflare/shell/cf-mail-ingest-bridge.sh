#!/usr/bin/env bash
# Deploy the mail ingest bridge Worker and its Email Routing rules.
#
# The Worker (scripts/cloudflare/workers/mail-ingest-bridge/) receives
# mail at the Cloudflare MX edge (port 25), signs the raw message with
# HMAC-SHA256, and POSTs it to https://mailingests1.rooty.id/ingest
# (tunnel -> nginx loopback device -> mail-ingest service -> LMTP).
# The server drops unknown localparts via LMTP refusal (550); only
# transient ingest failures fall back to a verified destination.
#
# Subcommands (mutations are dry-run unless --execute is given):
#   deploy   cf deploy in the Worker project (--dry-run by default)
#   secret   set MAIL_INGEST_SECRET from the environment (value is
#            taken from $MAIL_INGEST_SECRET, normally injected by
#            `secret-vault run`; dry-run prints the plan only and
#            never sends the value to a dry-run request body)
#   rules    delete the older per-address mail-ingest-* rules and
#            report the catch-all rule state (dry-run default). The
#            catch-all rule itself is pointed at the Worker in the
#            dashboard: the API returns 409 for catch-all update or
#            delete. Direct `wrangler deploy` with the addresses
#            field in wrangler.jsonc also reconciles it.
# Usage: cf-mail-ingest-bridge.sh [--execute] [--zone-id ID] <deploy|secret|rules>
set -euo pipefail

EXECUTE=0
ZONE_ID="880e7c1f8ae1c6e45af866d5f8e22246"
COMMAND=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --execute) EXECUTE=1 ;;
    --zone-id) ZONE_ID="${2:?--zone-id needs a value}"; shift ;;
    deploy|secret|rules) COMMAND="$1" ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [[ -z "$COMMAND" ]]; then
  echo "usage: cf-mail-ingest-bridge.sh [--execute] [--zone-id ID] <deploy|secret|rules>" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$SCRIPT_DIR/../workers/mail-ingest-bridge"
WORKER_NAME="mail-ingest-bridge"

dry_flag() {
  if [[ "$EXECUTE" -ne 1 ]]; then printf '%s' "--dry-run"; fi
}

case "$COMMAND" in
  deploy)
    cd "$PROJECT"
    echo "cf deploy (worker: $WORKER_NAME, execute: $EXECUTE)"
    # shellcheck disable=SC2046
    cf deploy $(dry_flag)
    ;;
  secret)
    if [[ -z "${MAIL_INGEST_SECRET:-}" ]]; then
      echo "error: MAIL_INGEST_SECRET is not set (inject it via secret-vault run)" >&2
      exit 1
    fi
    if [[ "$EXECUTE" -ne 1 ]]; then
      echo "DRY-RUN plan: cf workers secrets update MAIL_INGEST_SECRET --worker $WORKER_NAME (value from env, not shown)"
      exit 0
    fi
    cf workers secrets update MAIL_INGEST_SECRET \
      --worker "$WORKER_NAME" --type secret_text \
      --text "$MAIL_INGEST_SECRET"
    echo "secret MAIL_INGEST_SECRET set on $WORKER_NAME (value not shown)"
    ;;
  rules)
    tmp_rules="$(mktemp)"
    trap 'rm -f "$tmp_rules"' EXIT
    cf email-routing rules list-account -z "$ZONE_ID" > "$tmp_rules"
    python3 - "$tmp_rules" <<'PYEOF_INNER'
import json, sys
text = open(sys.argv[1], encoding="utf-8").read()
rules = json.loads(text[text.index("["):])
for rule in rules:
    if any(m.get("type") == "all" for m in rule.get("matchers", [])):
        print("catch-all rule: enabled=%s actions=%s (set/activated in the dashboard)" % (rule.get("enabled"), rule.get("actions")))
        break
PYEOF_INNER
    specific_ids="$(python3 - "$tmp_rules" <<'PYEOF_INNER'
import json, sys
text = open(sys.argv[1], encoding="utf-8").read()
rules = json.loads(text[text.index("["):])
for rule in rules:
    matchers = rule.get("matchers", [])
    if str(rule.get("name", "")).startswith("mail-ingest-") and any(m.get("type") == "literal" for m in matchers):
        print(rule["id"])
PYEOF_INNER
)"
    if [[ -z "$specific_ids" ]]; then
      echo "no per-address mail-ingest rules to delete"
    fi
    for rule_id in $specific_ids; do
      echo "delete per-address rule $rule_id (execute: $EXECUTE)"
      if [[ "$EXECUTE" -eq 1 ]]; then
        cf email-routing rules delete "$rule_id" -z "$ZONE_ID" --force >/dev/null
      else
        cf email-routing rules delete "$rule_id" -z "$ZONE_ID" --dry-run >/dev/null
      fi
    done
    ;;
esac
