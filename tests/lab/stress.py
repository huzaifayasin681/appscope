"""Rough treatment of the real helper: bad input, fast changes, a second copy, many connections."""
import json
import subprocess
import time

import run as lab
from run import SRV, bg, check, ex, phone


def body():
    before = lab.firewall()
    h = lab.Helper()
    h.wait(lambda e: e["ev"] == "ready")
    h.send(cmd="start", mode="attach", iface='eth0"; flush ruleset')
    check("bad interface name is refused", h.wait(lambda e: e["ev"] == "error"))
    h.start()
    for line in ("not json", "[]", "5", '{"cmd":"rules"}', '{"cmd":"rules","rules":[{"kind":"host","value":"x\\" }"}]}',
                 '{"cmd":"nope"}', '{"cmd":"start","mode":"attach","iface":"eth0"}'):
        h.p.stdin.write(line + "\n")
    h.p.stdin.flush()
    h.rules()
    check("still works after bad commands", phone("tls", "api.lab.test") == "ok")

    second = subprocess.run(["docker", "exec", "-i", f"{lab.TAG}-laptop", "python3", "-I", "/app/appscope/helper.py"],
                            input="", capture_output=True, text=True, timeout=20).stdout
    check("second copy is refused", "already running" in second, second)
    check("first copy survives that", phone("tls", "api.lab.test") == "ok")

    t = time.time()
    for i in range(60):
        h.rules(*([("host", "api.lab.test", None)] if i % 2 == 0 else []))
    print(f"     60 rule changes in {time.time() - t:.1f} s")
    check("ends unblocked after 60 fast changes", phone("tls", "api.lab.test") == "ok")
    h.rules(*[("host", f"h{i}.example.com", None) for i in range(3000)], *[("ip", f"11.{i}.0.0/16", 443) for i in range(200)],
            ("host", "api.lab.test", None))
    check("3,200 rules: blocked host refused", phone("tls", "api.lab.test", SRV).startswith("fail"))
    check("3,200 rules: other host works", phone("tls", "cdn.lab.test") == "ok")

    # Overlapping ranges, and allow-only applied to a live connection
    h.rules(("ip", f"{lab.WAN}.0/24", None), ("ip", SRV, None), ("ip", f"{lab.WAN}.8/29", 443))
    check("overlapping IP rules work", phone("tls", "cdn.lab.test").startswith("fail"))
    h.rules()
    s = [bg("stream", "keep.lab.test", SRV, 5), bg("stream", "drop.lab.test", SRV, 5)]
    for p in s:
        p.stdout.readline()
    time.sleep(0.8)
    h.rules(("host", "keep.lab.test", None), mode="allow")
    out = [p.communicate(timeout=20)[0].strip() for p in s]
    check("allow-only keeps the listed open connection", out[0] == "ok", out[0])
    check("allow-only cuts the unlisted open connection", out[1].startswith("fail"), out[1])
    h.rules(("host", "drop.lab.test", None))

    # Many connections at once, blocked and allowed mixed
    code = ("import sys;sys.argv=['x','none'];exec(open('/app/tests/lab/phone.py').read());"
            "from concurrent.futures import ThreadPoolExecutor as P\n"
            "def one(i):\n"
            " try: return tls(['drop.lab.test','cdn.lab.test'][i%2],'" + SRV + "').startswith(b'HTTP')\n"
            " except Exception: return False\n"
            "r=list(P(40).map(one,range(600)));import json;print(json.dumps([sum(r[0::2]),sum(r[1::2])]))")
    t = time.time()
    got = json.loads(ex("phone", "python3", "-c", code).splitlines()[-1])
    print(f"     600 connections, 40 at a time, in {time.time() - t:.1f} s")
    check("under load: no blocked connection gets through", got[0] == 0, got)
    check("under load: every allowed connection works", got[1] == 300, got)
    check("no helper errors except the bad commands",
          not [e for e in h.events if e["ev"] == "warning"], [e for e in h.events if e["ev"] == "warning"][:3])
    h.p.stdin.close()
    h.p.wait(15)
    check("closing the window's pipe restores the firewall", lab.firewall() == before)


lab.main(body)
