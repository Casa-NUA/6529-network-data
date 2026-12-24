#!/bin/bash
# Installs the BACKUP collector on a second Mac (Intel or Apple silicon, macOS 11 or newer) that
# already runs a 6529 Validator. In Terminal:   bash backup-install.sh
# It asks for no password and reads none of the validator's keys. Running it again updates the
# scripts and keeps this machine's key and data. "bash backup-install.sh --remove" stops it.
# Messages are in Portuguese: the person installing it reads Portuguese.
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd -P)"
DEST="$HOME/Library/Application Support/6529-network-data-backup"
AGENTS="$HOME/Library/LaunchAgents"
JOBS="casa.nua.6529-backup-data casa.nua.6529-backup-live"
U="gui/$(id -u)"
say() { printf '\n%s\n' "$*"; }
stop() { printf '\nPAROU: %s\n' "$*"; exit 1; }

if [ "${1:-}" = "--remove" ]; then
  for j in $JOBS; do launchctl bootout "$U/$j" 2>/dev/null || true; rm -f "$AGENTS/$j.plist"; done
  say "Backup desligado. A pasta continua em: $DEST"; exit 0
fi

[ "$(uname -s)" = Darwin ] || stop "isto é só para Mac."
[ "$(id -u)" != 0 ] || stop "rode sem sudo."
if [ -f "$AGENTS/casa.nua.6529-network-data.plist" ]; then
  stop "este Mac é o coletor PRINCIPAL. O backup tem de ficar em outro Mac."
fi
say "1/6  Conferindo o Mac ($(uname -m), macOS $(sw_vers -productVersion))"
# Python: the one from python.org if it is installed, else Apple's. Apple's /usr/bin/python3 is only
# a stub that opens an install window when the Command Line Tools are missing, so it is not touched then.
PYBIN=""
for p in /Library/Frameworks/Python.framework/Versions/3.*/bin/python3 /usr/bin/python3; do
  [ -x "$p" ] || continue
  if [ "$p" = /usr/bin/python3 ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then continue; fi
  if "$p" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1; then PYBIN="$p"; break; fi
done
[ -n "$PYBIN" ] || stop "falta o Python neste Mac. Não precisa do Xcode: baixe o instalador para macOS em https://www.python.org/downloads/ , instale e rode este comando de novo."
echo "     Python: $PYBIN ($("$PYBIN" --version 2>&1))"
# python.org's Python brings no list of certificate authorities; macOS keeps one here.
[ -f /etc/ssl/cert.pem ] || stop "falta o arquivo /etc/ssl/cert.pem do macOS."
export SSL_CERT_FILE=/etc/ssl/cert.pem

say "2/6  Copiando os programas"
umask 077
mkdir -p "$DEST/state/data" "$DEST/tmp-live" "$AGENTS"
chmod 700 "$DEST"
# Not with git: on a Mac without the Command Line Tools that command opens Apple's install window.
d="$DEST"
while [ "$d" != / ] && [ -n "$d" ]; do
  [ ! -e "$d/.git" ] || stop "a pasta de destino está dentro de um repositório git."
  d="$(dirname "$d")"
done
# From here to the end the jobs are off; if anything below stops this script, the ones that were
# installed before come back on.
DONE=0
again() {
  [ "$DONE" = 1 ] && return 0
  for j in $JOBS; do [ -f "$AGENTS/$j.plist" ] && { launchctl bootstrap "$U" "$AGENTS/$j.plist" 2>/dev/null || true; }; done
  return 0
}
trap again EXIT
for j in $JOBS; do launchctl bootout "$U/$j" 2>/dev/null || true; done
printf '%s\n' "$PYBIN" > "$DEST/python-path"
for f in backup-publish.sh backup.py collect.py live.py sign.py; do
  [ -f "$SRC/$f" ] || stop "falta o arquivo $f ao lado deste."
  cp "$SRC/$f" "$DEST/$f.new" && mv -f "$DEST/$f.new" "$DEST/$f"
done
xattr -dr com.apple.quarantine "$DEST" 2>/dev/null || true
if [ -f "$SRC/seed.tgz" ] && [ ! -f "$DEST/state/collector-state.json" ]; then
  tar -xzf "$SRC/seed.tgz" -C "$DEST/state"
fi

say "3/6  Chave própria deste Mac"
if [ ! -f "$DEST/signing-key.pem" ]; then
  /usr/bin/openssl ecparam -name prime256v1 -genkey -noout -out "$DEST/signing-key.pem"
fi
chmod 600 "$DEST/signing-key.pem"
SPKI="$(/usr/bin/openssl ec -in "$DEST/signing-key.pem" -pubout -outform DER 2>/dev/null | /usr/bin/openssl base64 -A)"
ID="$(printf '%s' "$SPKI" | /usr/bin/openssl base64 -d -A | /usr/bin/openssl dgst -sha256 | sed 's/^.*= *//' | cut -c1-16)"
[ ${#ID} = 16 ] && [ ${#SPKI} = 124 ] || stop "a chave não saiu no formato esperado."
printf '%s\n' "$ID" > "$DEST/key-id"

say "4/6  Lendo o validador deste Mac"
api="$("$PYBIN" -I -B - "$DEST" <<'EOF'
import sys
sys.path.insert(0, sys.argv[1])
import collect
api = collect.detect_api()
if not api:
    print("NAO " + ("o validador pede login na página dele (Settings > Access)" if collect.DETECT_NOTE else "não achei o validador rodando: abra o 6529 Validator"))
else:
    s = collect.get(api, "status", timeout=15)
    try:
        c = collect.get(api, "chain", timeout=15)
    except Exception:
        c = {}
    up = s.get("update") or {}
    print("OK versão %s (mínima %s), chain %s" % (up.get("current"), up.get("min_supported"), c.get("state")))
EOF
)" || api="NAO o validador não respondeu"
echo "     $api"
case "$api" in OK*) ;; *) stop "${api#NAO }. Resolva isso e rode este comando de novo." ;; esac

say "5/6  Primeira coleta (pode levar uns 2 minutos)"
if ! /bin/bash "$DEST/backup-publish.sh" > "$DEST/first-run.log" 2>&1; then
  tail -5 "$DEST/first-run.log"
  stop "a primeira coleta falhou. Se o validador ainda está sincronizando, espere ele ficar em dia e rode de novo."
fi
tail -1 "$DEST/first-run.log"

say "6/6  Ligando (a cada 2 minutos, e sempre que o Mac iniciar sessão)"
"$PYBIN" -I - "$DEST" "$AGENTS" "$PYBIN" <<'EOF'
import os, plistlib, sys
dest, agents, py = sys.argv[1:]
env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TZ": "UTC", "COLLECTOR_ROLE": "backup",
       "SSL_CERT_FILE": "/etc/ssl/cert.pem"}
def job(label, args, every, log, more):
    d = {"Label": label, "ProgramArguments": args, "RunAtLoad": True, "StartInterval": every,
         "StandardOutPath": log, "StandardErrorPath": log, "EnvironmentVariables": dict(env, **more)}
    with open(os.path.join(agents, label + ".plist"), "wb") as f:
        plistlib.dump(d, f)
job("casa.nua.6529-backup-data", ["/bin/bash", dest + "/backup-publish.sh"], 120, dest + "/backup.log", {})
live = dest + "/live.log"
job("casa.nua.6529-backup-live", [py, "-I", "-B", dest + "/live.py"], 30, live,
    {"LIVE_LOG": live, "LIVE_URL": "https://monitor6529-live.casanua.workers.dev/v1/live", "TMPDIR": dest + "/tmp-live/"})
EOF
for j in $JOBS; do launchctl bootstrap "$U" "$AGENTS/$j.plist"; done
DONE=1

if pmset -g 2>/dev/null | awk '$1=="sleep" && $2!="0" {f=1} END {exit !f}'; then
  say "ATENÇÃO: este Mac entra em repouso sozinho. Em Ajustes > Energia, ligue \"Impedir repouso automático quando a tela estiver desligada\" e \"Iniciar automaticamente após falha de energia\"."
fi
printf '%s %s\n' "$ID" "$SPKI" | pbcopy 2>/dev/null || true
say "PRONTO. Mande esta linha para o Claude (é a chave PÚBLICA, pode mandar; já está copiada):"
printf '\n%s %s\n\n' "$ID" "$SPKI"
