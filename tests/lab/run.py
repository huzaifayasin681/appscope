"""End-to-end test of the real root helper in throwaway containers. Needs only Docker."""
import json
import os
import re
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TAG = f"aslab{os.getpid()}"
IMG = "appscope-lab"
NET = f"10.{100 + os.getpid() % 100}"
HOT, WAN = f"{NET}.71", f"{NET}.72"
SRV, SRV2, LAP = f"{WAN}.10", f"{WAN}.11", f"{HOT}.2"
results = []


def sh(*c, check=True):
    p = subprocess.run(c, capture_output=True, text=True, timeout=90)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(c)}\n{p.stderr}")
    return p.stdout.strip()


def ex(box, *c, check=True):
    return sh("docker", "exec", f"{TAG}-{box}", *c, check=check)


def phone(*a):
    return ex("phone", "python3", "/app/tests/lab/phone.py", *map(str, a))


def bg(*a):
    return subprocess.Popen(["docker", "exec", f"{TAG}-phone", "python3", "/app/tests/lab/phone.py", *map(str, a)],
                            stdout=subprocess.PIPE, text=True)


def check(name, good, detail=""):
    results.append(bool(good))
    print(("PASS " if good else "FAIL ") + name + (f"   [{detail}]" if detail and not good else ""), flush=True)


class Helper:
    def __init__(self):
        self.p = subprocess.Popen(["docker", "exec", "-i", f"{TAG}-laptop", "python3", "-I", "/app/appscope/helper.py"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.events, self.flows, self.dns, self.seq = [], {}, [], 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            e = json.loads(line)
            self.events.append(e)
            if e["ev"] == "flows":
                self.flows.update({f["id"]: f for f in e["items"]})
            elif e["ev"] == "dns":
                self.dns += e["items"]
            elif e["ev"] in ("error", "warning"):
                print("HELPER", e, flush=True)

    def send(self, **c):
        self.p.stdin.write(json.dumps(c) + "\n")
        self.p.stdin.flush()

    def wait(self, cond, sec=10):
        end = time.time() + sec
        while time.time() < end:
            for e in list(self.events):
                if cond(e):
                    return e
            time.sleep(0.05)
        raise RuntimeError(f"helper did not answer; last events: {self.events[-3:]}")

    def start(self):
        self.send(cmd="start", mode="attach", iface="eth0", dns=[SRV])
        self.wait(lambda e: e["ev"] == "status" and e["state"] == "running")

    def rules(self, *rules, mode="block"):
        self.seq += 1
        n = self.seq
        self.send(cmd="rules", seq=n, mode=mode, stop_bypass=True,
                  rules=[dict(kind=k, value=v, port=p) for k, v, p in rules])
        self.wait(lambda e: e["ev"] == "rules_applied" and e["seq"] == n)

    def flow(self, sec=4, **want):
        end = time.time() + sec
        while time.time() < end:
            for f in list(self.flows.values()):
                if all(f[k] == v for k, v in want.items()):
                    return f
            time.sleep(0.1)


def firewall():
    dump = ex("laptop", "sh", "-c", "nft list tables; iptables -S; iptables -t nat -S")
    return re.sub(r"\[\d+:\d+\]", "", dump)


def setup():
    sh("docker", "network", "create", "--subnet", f"{HOT}.0/24", f"{TAG}-hot")
    sh("docker", "network", "create", "--subnet", f"{WAN}.0/24", f"{TAG}-wan")
    base = ["docker", "run", "-d", "--rm", "--init", "-v", f"{ROOT}:/app:ro", "-e", "PYTHONDONTWRITEBYTECODE=1",
            "--cap-add", "NET_ADMIN"]
    sh(*base, "--name", f"{TAG}-laptop", "--cap-add", "NET_RAW", "--sysctl", "net.ipv4.ip_forward=1", "--sysctl",
       "net.netfilter.nf_conntrack_acct=1", "--network", f"{TAG}-hot", "--ip", LAP, IMG, "sleep", "900")
    sh("docker", "network", "connect", "--ip", f"{WAN}.2", f"{TAG}-wan", f"{TAG}-laptop")
    sh(*base, "--name", f"{TAG}-server", "--network", f"{TAG}-wan", "--ip", SRV, IMG, "sh", "-c",
       f"ip addr add {SRV2}/24 dev eth0; exec python3 /app/tests/lab/server.py {SRV} {SRV2}")
    sh(*base, "--name", f"{TAG}-phone", "--dns", "9.9.9.9", "--network", f"{TAG}-hot", "--ip", f"{HOT}.50", IMG,
       "sleep", "900")
    # resolv.conf aims at a public server: the tool must catch hard-coded DNS.
    ex("phone", "sh", "-c", f"ip route replace default via {LAP}; echo nameserver 9.9.9.9 > /etc/resolv.conf")
    # Stand-in for NetworkManager's sharing plus Docker's default-drop policy.
    ex("laptop", "sh", "-c", f"iptables -t nat -A POSTROUTING -s {HOT}.0/24 -o eth1 -j MASQUERADE; iptables -P FORWARD DROP")
    for _ in range(100):
        if "up" in sh("docker", "logs", f"{TAG}-server", check=False):
            return
        time.sleep(0.1)
    raise RuntimeError("server did not start: " + sh("docker", "logs", f"{TAG}-server", check=False))


def tests():
    before = firewall()
    h = Helper()
    h.wait(lambda e: e["ev"] == "ready")
    h.start()

    # Normal use
    check("hard-coded DNS server is intercepted", phone("dns", "api.lab.test") == f"ok {SRV}")
    check("TLS works", phone("tls", "api.lab.test") == "ok")
    check("QUIC works", phone("quic", "video.lab.test", SRV) == "ok")
    check("raw TCP works", phone("raw", "mqtt.lab.test", 1883) == "ok")
    check("HTTP works", phone("get", "http://web.lab.test/some/page?id=7").startswith("ok"))
    check("TLS host captured", h.flow(name="api.lab.test", source="tls"))
    check("QUIC host captured", h.flow(name="video.lab.test", source="quic"))
    check("raw TCP host captured from DNS", h.flow(name="mqtt.lab.test", source="dns"))
    f = h.flow(name="web.lab.test", source="http")
    check("full HTTP URL captured", f and f["urls"] == ["GET http://web.lab.test/some/page?id=7"], f)
    r = phone("get", "https://big.lab.test/b60000000")
    time.sleep(1.5)
    f = h.flow(name="big.lab.test")
    check("byte count is accurate (60 MB, within 6%)", f and 60e6 <= f["down"] <= 63.6e6, f)
    print(f"     60 MB download while capturing: {r}")

    # Host block
    streams = [bg("stream", "live.lab.test", SRV, 7), bg("stream", "other.lab.test", SRV, 7),
               bg("quic", "qlive.lab.test", SRV, 7), bg("stream", "idle.lab.test", SRV, 7, "/idle")]
    for i in (0, 1, 3):
        streams[i].stdout.readline()
    time.sleep(1)
    t0 = time.time()
    h.rules(("host", "api.lab.test", None), ("host", "video.lab.test", None), ("host", "live.lab.test", None),
            ("host", "qlive.lab.test", None), ("host", "idle.lab.test", None), ("host", "mqtt.lab.test", None))
    check("blocked host: DNS refused", phone("dns", "api.lab.test").startswith("fail"))
    check("blocked host: refused with cached IP (TLS)", "Reset" in phone("tls", "api.lab.test", SRV))
    check("blocked host: refused when hello is split", "Reset" in phone("split", "api.lab.test", SRV, 90))
    check("blocked host: refused with cached IP (QUIC)", phone("quic", "video.lab.test", SRV).startswith("fail"))
    check("same IP, other host still works (TLS)", phone("tls", "cdn.lab.test") == "ok")
    check("same IP, other host still works (QUIC)", phone("quic", "cdn.lab.test", SRV) == "ok")
    out = [s.communicate(timeout=20)[0].strip() for s in streams]
    cut = float(out[0].split()[1]) - t0 if out[0].startswith("fail") else 99
    check("open TLS connection is cut within 2 s", cut < 2, out[0])
    idle = float(out[3].split()[1]) - t0 if out[3].startswith("fail") else 99
    check("idle connection is cut within 2 s", idle < 2, out[3])
    check("open QUIC connection is cut", out[2].startswith("fail"), out[2])
    check("unrelated open connection survives", out[1] == "ok", out[1])
    f = h.flow(name="api.lab.test", reason="api.lab.test")
    check("block hits are reported", f and f["failure"] is None, f)

    # Unblock
    h.rules()
    check("unblock restores TLS", phone("tls", "api.lab.test") == "ok")
    check("unblock restores QUIC", phone("quic", "video.lab.test", SRV) == "ok")

    # Domain, IP and port
    h.rules(("domain", "lab.test", None))
    check("domain block covers subdomains", phone("tls", "a.b.lab.test", SRV).startswith("fail"))
    h.rules(("ip", SRV2, None))
    check("IP block refuses that IP", phone("tls", "second.lab.test").startswith("fail"))
    check("IP block leaves other IPs", phone("tls", "api.lab.test") == "ok")
    h.rules(("ip", f"{WAN}.8/30", 1883))
    check("range:port block refuses the port", phone("raw", SRV, 1883).startswith("fail"))
    check("range:port block leaves other ports", phone("tls", "api.lab.test") == "ok")

    # Encrypted DNS and allow-only mode
    h.rules()
    check("DNS-over-TLS port refused", phone("raw", SRV, 853).startswith("fail"))
    check("DNS-over-HTTPS host refused", phone("tls", "dns.google", SRV).startswith("fail"))
    h.rules(("host", "api.lab.test", None), mode="allow")
    check("allow-only: listed host works", phone("tls", "api.lab.test") == "ok")
    check("allow-only: other host refused", phone("tls", "cdn.lab.test", SRV).startswith("fail"))
    h.rules()

    # Failures that are not ours
    phone("dns", "nx.lab.test")
    phone("raw", SRV, 9999)
    p = bg("raw", f"{WAN}.99", 443)
    time.sleep(0.8)
    check("DNS failure reported", any(d["name"] == "nx.lab.test" and d["status"] == "nxdomain" for d in h.dns))
    check("refused connection reported", h.flow(dport=9999, failure="Connection refused"))
    check("timeout reported", h.flow(sec=11, dst=f"{WAN}.99", failure="No answer (timeout)"))
    p.communicate()

    # Undo
    h.send(cmd="stop")
    h.wait(lambda e: e["ev"] == "status" and e["state"] == "stopped")
    check("stop restores the firewall exactly", firewall() == before)
    h.events.clear()
    h.start()
    check("can start again", phone("tls", "api.lab.test") == "ok")
    ex("laptop", "sh", "-c", "kill -9 $(cat /run/appscope.pid 2>/dev/null || pgrep -o -f appscope/helper.py)")
    time.sleep(2)
    check("kill -9 still restores the firewall", firewall() == before)


def teardown():
    for b in ("phone", "server", "laptop"):
        subprocess.run(["docker", "rm", "-f", f"{TAG}-{b}"], capture_output=True)
    for n in ("hot", "wan"):
        subprocess.run(["docker", "network", "rm", f"{TAG}-{n}"], capture_output=True)


def main(body):
    t = time.time()
    try:
        setup()
        body()
    finally:
        teardown()
    print(f"{sum(results)}/{len(results)} passed in {time.time() - t:.0f} s")
    sys.exit(not all(results) or not results)


if __name__ == "__main__":
    main(tests)
