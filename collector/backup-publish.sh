#!/bin/bash
# The BACKUP collector: a second machine, in another place and on another network, that keeps the
# same files ready from its own validator node and hands them to the data Worker only when the
# main collector is silent or stuck. Run every 2 minutes by launchd
# (casa.nua.6529-backup-data). It never writes to GitHub and holds no GitHub credential.
#
# It signs with ITS OWN key (signing-key.pem in this folder, made here by backup-install.sh and
# never copied anywhere). Installed OUTSIDE any git work tree, like the main collector.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
# The Python backup-install.sh chose: python.org's or Apple's, nothing else.
PYBIN="$(cat "$HERE/python-path" 2>/dev/null || echo /usr/bin/python3)"
case "$PYBIN" in
  /usr/bin/python3) ;;
  /Library/Frameworks/Python.framework/Versions/3.*/bin/python3) case "$PYBIN" in *" "*|*..*) echo "refusing: python-path" >&2; exit 1 ;; esac ;;
  *) echo "refusing: python-path" >&2; exit 1 ;;
esac
PY="$PYBIN -I -B"
export SSL_CERT_FILE="${SSL_CERT_FILE:-/etc/ssl/cert.pem}"
WORKER_URL="https://monitor6529-data.casanua.workers.dev/v1/data"
export TZ=UTC
unset PYTHONPATH PYTHONSTARTUP PYTHONHOME || true
for f in backup-publish.sh backup.py collect.py sign.py signing-key.pem; do
  if [ -L "$HERE/$f" ] || [ ! -f "$HERE/$f" ]; then
    echo "refusing: $HERE/$f must be a real file" >&2; exit 1
  fi
done
STATE="$HERE/state/data"
mkdir -p "$STATE"
find "$STATE" \( -name '*.tmp' -o -name '.DS_Store' \) -type f -delete
LOG="$HERE/backup.log"
if [ -f "$LOG" ] && [ "$(stat -f %z "$LOG")" -gt 2000000 ]; then tail -c 200000 "$LOG" > "$LOG.tmp" && cat "$LOG.tmp" > "$LOG"; rm -f "$LOG.tmp"; fi

# What this machine missed (it was off), from the main collector: once an hour, only verified files.
H="$HERE/state/synced"
if [ ! -f "$H" ] || [ $(( $(date +%s) - $(stat -f %m "$H") )) -ge 3600 ]; then
  $PY "$HERE/backup.py" sync --data "$STATE" --state "$HERE/state/collector-state.json" || true
  touch "$H"
fi

$PY "$HERE/collect.py" --out "$STATE" --state "$HERE/state/collector-state.json"
$PY "$HERE/sign.py" --data "$STATE" --key "$HERE/signing-key.pem" >/dev/null

KEY_ID="$(tr -cd '0-9a-f' < "$HERE/key-id")"
BODY="$HERE/state/worker-body.json"
POSTED="$HERE/state/worker-posted.json"
rm -f "$BODY" "$POSTED.next"
rc=0
$PY "$HERE/backup.py" needed --data "$STATE" --key-id "$KEY_ID" || rc=$?
if [ "$rc" = 3 ]; then
  rm -f "$POSTED"                      # next time everything is sent: the Worker holds main's files
  echo "ready, main collector alive $(date -u +%Y-%m-%dT%H:%MZ)"; exit 0
fi
[ "$rc" = 0 ] || { echo "cannot reach the data Worker $(date -u +%Y-%m-%dT%H:%MZ)"; exit 0; }
out="$($PY "$HERE/sign.py" --data "$STATE" --batch "$BODY" --posted "$POSTED")"
[ -s "$BODY" ] || { echo "nothing to send ($out)"; exit 0; }
code="$(/usr/bin/curl -q -sS --proto '=https' --noproxy '*' --connect-timeout 5 --max-time 60 \
  -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' \
  --data-binary "@$BODY" "$WORKER_URL" 2>/dev/null)" || true
if [ "$code" = "204" ]; then
  mv -f "$POSTED.next" "$POSTED"
  echo "PUBLISHED as backup: ${out%% *} files $(date -u +%Y-%m-%dT%H:%MZ)"
elif [ "$code" = "423" ]; then
  rm -f "$POSTED"
  echo "main collector is back $(date -u +%Y-%m-%dT%H:%MZ)"
else
  echo "worker: POST failed (${code:-000}) $(date -u +%Y-%m-%dT%H:%MZ)"
fi
rm -f "$BODY" "$POSTED.next"
