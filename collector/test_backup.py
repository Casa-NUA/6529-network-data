#!/usr/bin/env python3
"""Offline tests of backup.py (python3 -I -B test_backup.py). Needs openssl."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import backup  # noqa: E402
import sign    # noqa: E402

n = 0


def ok(what, cond):
    global n
    assert cond, what
    n += 1


with tempfile.TemporaryDirectory() as tmp:
    def key(name):
        p = os.path.join(tmp, name)
        subprocess.run([sign.OPENSSL, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", p], check=True)
        kid, pub = sign.public_key(p)
        with open(p + ".pub", "wb") as f:
            f.write(pub)
        spki = b"".join(pub.split(b"\n")[1:-2]).decode()
        return p, kid, spki
    main, mid, mspki = key("main")
    other, oid, _ = key("other")

    def env(name, obj, k=main, kid=mid):
        return sign.sign_envelope(k, kid, k + ".pub", name, json.dumps(obj).encode())
    e = lambda *a, **k: json.loads(env(*a, **k))
    now = 1798000000
    net = lambda age, **k: e("network.json", {"generated_unix": now - age}, **k)
    chain = lambda lag: e("chain.json", {"head": {"time": (now - lag) * 1000}})
    own = now * 1000
    ok("main alive", not backup.needed(net(120), chain(60), own, oid, now))
    ok("main silent at 601 s", backup.needed(net(601), chain(661), own, oid, now))
    ok("not at 600 s", not backup.needed(net(600), chain(600), own, oid, now))
    ok("main stuck", backup.needed(net(60), chain(700), own, oid, now))
    ok("both stuck", not backup.needed(net(60), chain(7000), own - 7000 * 1000, oid, now))
    ok("no chain file: the age decides", not backup.needed(net(60), None, own, oid, now))
    ok("already publishing: goes on", backup.needed(net(60, k=other, kid=oid), chain(60), own, oid, now))

    ok("main silent, but this node is 5 hours behind", not backup.needed(net(700), chain(760), own - 5 * 3600 * 1000, oid, now))
    ok("main silent, no head of its own", not backup.needed(net(700), chain(760), None, oid, now))
    ok("main silent, the whole chain halted", backup.needed(net(700), chain(9000), own - 9000 * 1000, oid, now))
    ok("publishing, then its node falls back", not backup.needed(net(60, k=other, kid=oid), chain(700), own - 5000 * 1000, oid, now))

    backup.PINNED = {mid: mspki}
    today = int(time.time() // 86400)
    day = lambda d: {"day": d, "accounts": []}
    files = {"days/index.json": env("days/index.json", {"days": [today - 3, today - 2, today - 1, today]}),
             "days/%d.json" % (today - 2): env("days/%d.json" % (today - 2), day(today - 2)),
             "days/%d.json" % (today - 1): env("days/%d.json" % (today - 1), day(today - 1))}
    asked = []

    def fetch(url, most, timeout):
        name = url[len(backup.BASE):]
        asked.append(name)
        return files[name].encode()
    data = os.path.join(tmp, "data")
    os.makedirs(data + "/days")
    mine = data + "/days/%d.json" % (today - 3)
    with open(mine, "w") as f:
        f.write("mine")
    ok("two missing days copied", backup.history(data, fetch) == 2)
    ok("nothing left to copy", backup.history(data, fetch) == 0)
    half = data + "/days/%d.json" % (today - 1)
    with open(half, "w") as f:
        f.write('{"half": 1}')
    ok("yesterday, closed here from half a day, is replaced by main's", backup.history(data, fetch) == 1)
    ok("own day kept", open(mine).read() == "mine")
    ok("today never asked", "days/%d.json" % today not in asked)
    ok("copied text is the signed payload",
       open(data + "/days/%d.json" % (today - 1)).read() == json.dumps(day(today - 1)))

    def refused(name, text):
        p = data + "/days/%d.json" % (today - 1)
        if os.path.exists(p):
            os.unlink(p)
        saved, files[name] = files[name], text
        try:
            backup.history(data, fetch)
        except ValueError:
            pass
        else:
            return not os.path.exists(p)
        try:
            return not os.path.exists(p)
        finally:
            files[name] = saved
        return False
    y = "days/%d.json" % (today - 1)
    ok("another key refused", refused(y, env(y, day(today - 1), other, oid)))
    ok("another key under the main id refused", refused(y, env(y, day(today - 1), other, mid)))
    ok("renamed file refused", refused(y, files["days/%d.json" % (today - 2)]))
    t = json.loads(files[y])
    t["payload"] = t["payload"].replace("[]", "[1]")
    ok("changed payload refused", refused(y, json.dumps(t)))
    ok("wrong day inside refused", refused(y, env(y, day(today - 9))))

    # Signed days and streak from main.
    W1, W2, W3 = ("0x" + c * 40 for c in "abc")
    acc = lambda w, d, s, last: {"wallet": w, "signed_days": d, "streak": s,
                                 "machines": [{"code": "0000000" + w[2], "last_signed_day": last,
                                               "today": "SIGNED" if last == today else "NOT_YET"}]}
    files["network.json"] = env("network.json", {"generated_unix": now - 60, "today": today})
    files["validators.json"] = env("validators.json", {"cycle_day": today, "accounts": [
        acc(W1, 47, 45, today), acc(W2, 47, 45, today - 1), acc(W3, None, None, None)]})
    st = os.path.join(tmp, "state.json")
    with open(st, "w") as f:
        json.dump({"sign_counts": {W1: {"days": 40, "streak": 1, "through": today - 5}}, "other": 1}, f)
    ok("counts of two accounts taken", backup.counts(st, fetch, now) == 2)
    got = json.load(open(st))
    ok("signed today is not counted twice", got["sign_counts"][W1] == {"days": 46, "streak": 44, "through": today - 1})
    ok("not signed yet today", got["sign_counts"][W2] == {"days": 47, "streak": 45, "through": today - 1})
    ok("the rest of the state stays", got["other"] == 1 and W3 not in got["sign_counts"])
    ok("again: nothing to change", backup.counts(st, fetch, now) == 0)
    ok("main silent: nothing taken", backup.counts(st, fetch, now + 601) == 0)
    files["validators.json"] = env("validators.json", {"cycle_day": today, "accounts": []}, other, oid)
    try:
        backup.counts(st, fetch, now)
        ok("another key refused", False)
    except backup.Untrusted:
        ok("another key refused", True)
print("%d checks passed" % n)
