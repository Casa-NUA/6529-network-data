#!/usr/bin/env python3
"""The backup collector's two questions, asked of the public data Worker (GETs only).

    python3 -I -B backup.py needed --data state/data --key-id <this machine's key id>
        exit 0: this machine should publish now; exit 3: the main collector is doing its job.
    python3 -I -B backup.py sync --data state/data --state state/collector-state.json
        while the MAIN collector is the one publishing, takes from it what this machine may have
        missed while it was off: past days (days/<day>.json) and each account's signed days and
        streak. Only from files whose signature by main's key (or its reserve) verified.

"needed" only saves traffic: the Worker makes the same decision itself, from signed facts
(data-worker/data.js, DataStore), and refuses the backup while the main one is alive.
Python 3.9+, standard library and `openssl`.
"""
import argparse
import base64
import json
import os
import re
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)        # python -I leaves the script's folder out of sys.path
import collect                  # noqa: E402  (fetch_public: https, no proxy, no redirects, capped)
import sign                     # noqa: E402  (verify, write_text)

BASE = "https://monitor6529-data.casanua.workers.dev/v1/data/"
MAIN_SILENT_S = 600             # as in data-worker/data.js
HEAD_BEHIND_S = 600
MAX = 4 * 1024 * 1024
MOST_DAYS = 60                  # what the Worker keeps
# The keys trusted for past days: the main collector's and its reserve (as the apps pin them).
PINNED = {
    "9fc874c0f34c3d51": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbrnqtEOB9jtiry03n6Z3xJU3lTKapz1ONhc1Ayyw+pu5zhqVK1tgKL9u+988A6xEJB6AMk8VY/rOhNIDLd6AIQ==",
    "04f3b06b89f126a7": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEASwFg+OUTtwfCWFHY8zlhpCF+imNGvigUAyNCzcKUc71DYtiXk1GFt7oXNyS1RJoI5ks3N3bh8cFF/4rITOM9g==",
}


def envelope(name, fetch=None):
    raw = (fetch or collect.fetch_public)(BASE + name, MAX, 10)
    e = json.loads(raw.decode("utf-8"))
    if not isinstance(e, dict) or e.get("name") != name or not isinstance(e.get("payload"), str):
        raise ValueError("not an envelope of %s" % name)
    return e


class Untrusted(ValueError):
    pass


def trusted(e):
    """The payload text, only if one of PINNED signed it under its name."""
    spki = PINNED.get(e.get("key"))
    if not spki or e.get("format") != 2 or e.get("alg") != sign.ALG:
        raise Untrusted("not signed by the main collector")
    fd, pem = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n"
                    % "\n".join(spki[i:i + 64] for i in range(0, len(spki), 64)))
        msg = (e["name"] + "\n" + e["payload"]).encode("utf-8")
        if not sign.verify(pem, msg, base64.b64decode(e["sig"], validate=True)):
            raise ValueError("bad signature")
    finally:
        os.unlink(pem)
    return e["payload"]


def head_ms(chain):
    t = ((chain or {}).get("head") or {}).get("time")
    return t if isinstance(t, int) and not isinstance(t, bool) and t > 0 else None


def needed(net, chain, own_head, own_id, now):
    """True when the Worker's files are this machine's own (keep going until it says 423), are
    over MAIN_SILENT_S old, or show a chain over HEAD_BEHIND_S behind this machine's. Never while
    this machine's own node is catching up: its head must be recent, or at least as new as the one
    in the Worker (the whole chain may have halted)."""
    theirs = head_ms(json.loads(chain["payload"])) if chain else None
    if not own_head or (now * 1000 - own_head > HEAD_BEHIND_S * 1000 and (not theirs or own_head < theirs)):
        return False
    if net.get("key") == own_id:
        return True
    gen = json.loads(net["payload"]).get("generated_unix")
    if not isinstance(gen, int) or now - gen > MAIN_SILENT_S:
        return True
    return bool(theirs and own_head - theirs > HEAD_BEHIND_S * 1000)


def history(data, fetch=None):
    """Past days from main: the ones missing here, and the two newest whatever is here (a day
    this machine saw only in part was closed from what it had seen; main's copy wins)."""
    try:
        index = json.loads(trusted(envelope("days/index.json", fetch)))
    except Untrusted:
        return 0                       # still the backup's own copy: main has not rewritten it yet
    days = index.get("days") if isinstance(index, dict) else None
    if not isinstance(days, list):
        raise ValueError("odd days/index.json")
    folder = os.path.join(data, "days")
    os.makedirs(folder, exist_ok=True)
    today, got = int(time.time() // 86400), 0
    for d in [d for d in days if isinstance(d, int) and not isinstance(d, bool) and 10000 <= d < today][-MOST_DAYS:]:
        path = os.path.join(folder, "%d.json" % d)
        if os.path.lexists(path) and d < today - 2:
            continue
        try:
            text = trusted(envelope("days/%d.json" % d, fetch))
        except Untrusted:
            continue                   # the backup's own copy, from a time it was publishing
        try:
            with open(path, encoding="utf-8") as f:
                if f.read() == text:
                    continue
        except OSError:
            pass
        rec = json.loads(text)
        if not isinstance(rec, dict) or rec.get("day") != d or not isinstance(rec.get("accounts"), list):
            raise ValueError("odd day file %d" % d)
        sign.write_text(path, text)
        got += 1
    return got


def counts(state_path, fetch=None, now=None):
    """Each account's signed days and streak as main has them (collect.py "sign_counts"), through
    yesterday. Only from main's validator list of today, published in the last MAIN_SILENT_S."""
    now = int(time.time()) if now is None else now
    net = json.loads(trusted(envelope("network.json", fetch)))
    gen = net.get("generated_unix")
    if not isinstance(gen, int) or now - gen > MAIN_SILENT_S:
        return 0
    vals = json.loads(trusted(envelope("validators.json", fetch)))
    day = vals.get("cycle_day")
    if not collect._req_int(day) or day != net.get("today"):
        return 0
    with open(state_path, encoding="utf-8") as f:
        state = json.load(f)
    have = state.get("sign_counts")
    have = have if isinstance(have, dict) else {}
    n = 0
    for a in vals.get("accounts") or []:
        w = collect.clean(a.get("wallet"), collect.WALLET)
        days, streak = a.get("signed_days"), a.get("streak")
        if w in (collect._BAD, None) or not collect._req_int(days) or not collect._req_int(streak):
            continue
        t = 1 if collect._day_signed(a, day) else 0
        if days < t or streak < t or streak > days:
            continue
        e = {"days": days - t, "streak": streak - t, "through": day - 1}
        if have.get(w.lower()) != e:
            have[w.lower()] = e
            n += 1
    if n:
        state["sign_counts"] = have
        sign.write_text(state_path, json.dumps(state))
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=("needed", "sync"))
    ap.add_argument("--data", required=True)
    ap.add_argument("--key-id")
    ap.add_argument("--state")
    a = ap.parse_args()
    if a.what == "sync":
        if envelope("network.json").get("key") not in PINNED:
            return 0                   # this machine is the one publishing: nothing to take
        n = history(a.data)
        c = counts(a.state) if a.state and os.path.exists(a.state) else 0
        if n or c:
            print("sync: %d past days, %d accounts' counts" % (n, c))
        return 0
    if not re.match(r"^[0-9a-f]{16}\Z", a.key_id or ""):
        ap.error("needed takes --key-id")
    try:
        with open(os.path.join(a.data, "chain.json")) as f:
            own = head_ms(json.load(f))
    except (OSError, ValueError):
        own = None
    net = envelope("network.json")
    try:
        chain = envelope("chain.json")
    except Exception:                  # noqa: BLE001  (then only the age decides)
        chain = None
    return 0 if needed(net, chain, own, a.key_id, int(time.time())) else 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:             # noqa: BLE001  never a traceback in the log
        print("backup: %s %s" % (type(e).__name__, str(e)[:120]), file=sys.stderr)
        sys.exit(1)
