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
print("%d checks passed" % n)
