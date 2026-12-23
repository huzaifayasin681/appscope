"""Groups connections into one row per (app, host) and works out which app owns them."""
import re
import time
from collections import Counter, defaultdict

CONFIRMED, LIKELY, SESSION, GUESS, UNKNOWN = "Confirmed", "Likely", "Session", "Guess", ""
RANK = {CONFIRMED: 4, LIKELY: 3, SESSION: 2, GUESS: 1, UNKNOWN: 0}
TAGS = [
    ("Ads", r"doubleclick|googlesyndication|googleadservices|admob|adservice|applovin|unityads|vungle|inmobi|"
            r"adcolony|ironsrc|supersonicads|mopub|criteo|taboola|outbrain|pubmatic|rubiconproject|adnxs|liftoff"),
    ("Analytics", r"app-measurement|google-analytics|analytics|crashlytics|firebaselogging|appsflyer|adjust\.(com|io)|"
                  r"branch\.io|mixpanel|amplitude|segment\.(io|com)|sentry|bugsnag|newrelic|nr-data|datadog|clarity\.ms|"
                  r"telemetry|metrics|moengage|clevertap|braze|kochava|singular"),
    ("Push", r"^mtalk\.google|^alt\d.*mtalk|fcm|push|onesignal|pusher"),
    ("Login", r"accounts\.google|login|auth|oauth|sso|identity|securetoken"),
    ("CDN", r"cloudfront|akamai|akadns|edgekey|edgesuite|fastly|cdn|gstatic|googleusercontent|twimg|fbcdn|"
            r"azureedge|cloudflare|jsdelivr|unpkg|static|images?\.|img\.|media\.|assets"),
    ("Google", r"(^|\.)(google|googleapis|gvt\d|ggpht|android|firebaseio)\.com$"),
    ("API", r"(^|[.\-])(api|gateway|gw|graphql|rest|backend|service|services|ws|socket|mqtt)\d*[.\-]"),
]
TAGS = [(n, re.compile(p)) for n, p in TAGS]
IP = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


def tag_for(host):
    if IP.match(host):
        return "IP only"
    return next((n for n, p in TAGS if p.search(host)), "Other")


class Row:
    def __init__(self, app, host):
        self.app, self.host, self.tag = app, host, tag_for(host)
        self.flows, self.dns = {}, None
        self.refresh()

    def refresh(self):
        fl = self.flows.values()
        self.up, self.down = sum(f["up"] for f in fl), sum(f["down"] for f in fl)
        self.conns = len(self.flows)
        self.hits = sum(1 for f in fl if f["reason"])
        self.failed = [f for f in fl if f["failure"]]
        self.good = sum(1 for f in fl if not f["reason"] and not f["failure"] and f["down"])
        self.ips = sorted({f["dst"] for f in fl if f["dst"]})
        self.ports = sorted({f"{f['proto']} {f['dport']}" for f in fl})
        self.sources = {f["source"] for f in fl}
        self.urls = list(dict.fromkeys(u for f in fl for u in f["urls"]))[-50:]
        self.first = min((f["first"] for f in fl), default=0)
        self.last = max((f["last"] for f in fl), default=0)
        self.match = max((f["match"] for f in fl), key=RANK.get, default=UNKNOWN)
        self.failure = self.failed[-1]["failure"] if self.failed else ""
        self.dns_only = not self.flows
        if self.dns:
            d = self.dns
            self.hits += d["blocked"]
            self.ips = sorted(set(self.ips) | d["ips"])
            self.first = min(self.first or d["first"], d["first"])
            self.last = max(self.last, d["last"])
            if RANK[d["match"]] > RANK[self.match]:
                self.match = d["match"]
            if d["failure"]:
                self.failure = self.failure or d["failure"]

    def status(self, rules):
        if rules.check_dns(self.host) if not IP.match(self.host) else False:
            return "Blocked"
        if self.ips and self.ports and all(
                rules.check_flow(None if IP.match(self.host) else self.host, ip, int(p.split()[1]))
                for ip in self.ips for p in self.ports):
            return "Blocked"
        if self.failure:
            return "Some fail" if self.good else "Failing"
        return "DNS only" if self.dns_only else "OK"


DNS_FAIL = {"nxdomain": "DNS: name not found", "servfail": "DNS: server error", "timeout": "DNS: no answer",
            "sinkhole": "DNS: blocked by your network's DNS"}


class Live:
    SOCKET_TTL = 40

    def __init__(self):
        self.session_app, self.foreground, self.adb = "", "", False
        self.background = set()
        self.reset()

    def reset(self):
        self.rows, self.flows, self.dns = {}, {}, {}
        self.tcp, self.udp = {}, {}
        self.owners = defaultdict(Counter)
        self.dirty = set()
        self.since = time.time()

    # -------------------------------------------------------- ownership
    def set_sockets(self, socks, now=None):
        now = now or time.time()
        for proto, lport, rip, rport, app in socks:
            if proto == "TCP":
                self.tcp[(lport, rip, rport)] = (app, now)
            else:
                self.udp[lport] = (app, now)
        if len(self.tcp) + len(self.udp) > 4000:
            for d in (self.tcp, self.udp):
                for k in [k for k, v in d.items() if now - v[1] > self.SOCKET_TTL]:
                    del d[k]
        for f in [f for f in self.flows.values() if f["match"] != CONFIRMED and now - f["last"] < self.SOCKET_TTL]:
            self._own(f)

    def _socket_owner(self, f):
        hit = self.tcp.get((f["sport"], f["dst"], f["dport"])) if f["proto"] == "TCP" else self.udp.get(f["sport"])
        # The sighting must belong to this connection, not to an earlier one on the same port.
        if hit and f["first"] - 1.5 <= hit[1] <= f["last"] + self.SOCKET_TTL:
            return hit[0]
        return None

    def _best(self, host, first):
        owners = self.owners.get(host)
        if owners:
            for pref in (self.session_app, self.foreground):
                if pref in owners:
                    return pref, LIKELY
            return owners.most_common(1)[0][0], LIKELY
        if host in self.background:
            return "", UNKNOWN
        if self.adb:
            return (self.foreground, GUESS) if self.foreground else ("", UNKNOWN)
        return (self.session_app, SESSION) if self.session_app else ("", UNKNOWN)

    def _own(self, f):
        host = f["host"]
        app = self._socket_owner(f)
        if app:
            new_owner = app not in self.owners[host]
            self.owners[host][app] += 1
            self._place(f, app, CONFIRMED)
            if new_owner:
                for g in [g for g in self.flows.values() if g["host"] == host and g["match"] != CONFIRMED]:
                    self._place(g, *self._best(host, g["first"]))
                if host in self.dns:
                    self._place_dns(host)
        elif f.get("row") is None:
            self._place(f, *self._best(host, f["first"]))

    def _row(self, app, host):
        key = (app, host)
        if key not in self.rows:
            self.rows[key] = Row(app, host)
        self.dirty.add(key)
        return self.rows[key]

    def _place(self, f, app, match):
        old = f.get("row")
        if old and old != (app, f["host"]) and old in self.rows:
            self.rows[old].flows.pop(f["id"], None)
            self.dirty.add(old)
        f["row"], f["match"] = (app, f["host"]), match
        self._row(app, f["host"]).flows[f["id"]] = f

    def _place_dns(self, host):
        d = self.dns[host]
        homes = [k for k in self.rows if k[1] == host and self.rows[k].flows]
        app, match = self._best(host, d["first"])
        if homes and (app, host) not in homes:
            app, match = homes[0][0], self.rows[homes[0]].match
        old = d.get("row")
        if old and old != (app, host) and old in self.rows:
            self.rows[old].dns = None
            self.dirty.add(old)
        d["row"], d["match"] = (app, host), match
        self._row(app, host).dns = d

    # -------------------------------------------------------- input
    def add_flows(self, items):
        for f in items:
            if f["last"] < self.since:
                continue
            old = self.flows.get(f["id"])
            f["host"] = f["name"] or f["dst"]
            f["match"], f["row"] = UNKNOWN, None
            if old:
                if old["host"] == f["host"]:
                    f["match"], f["row"] = old["match"], old["row"]
                elif old["row"] in self.rows:
                    self.rows[old["row"]].flows.pop(f["id"], None)
                    self.dirty.add(old["row"])
            self.flows[f["id"]] = f
            if f["row"]:
                self._row(*f["row"]).flows[f["id"]] = f
            if f["match"] != CONFIRMED:
                self._own(f)
            if f["host"] in self.dns:
                self._place_dns(f["host"])

    def add_dns(self, items):
        for e in items:
            if e["t"] < self.since:
                continue
            d = self.dns.setdefault(e["name"], {"first": e["t"], "last": e["t"], "blocked": 0, "ips": set(),
                                                "failure": "", "match": UNKNOWN, "blocked_at": 0})
            d["last"] = e["t"]
            d["ips"] |= {ip for ip in e["ips"] if not ip.startswith(("0.", "127."))}
            if e["status"].startswith("blocked:"):
                d["blocked"] += 1
                d["blocked_at"] = e["t"]
            else:
                d["failure"] = DNS_FAIL.get(e["status"], "")
            self._place_dns(e["name"])

    def take_dirty(self):
        """Refresh changed rows and drop empty ones."""
        for key in self.dirty:
            r = self.rows.get(key)
            if r is None:
                continue
            if not r.flows and not r.dns:
                del self.rows[key]
            else:
                r.refresh()
        changed, self.dirty = self.dirty, set()
        return changed

    def sharing(self, ip, host):
        """Other hosts seen on the same address: what an IP block would also hit."""
        return sorted({r.host for r in self.rows.values() if ip in r.ips and r.host not in (host, ip)})
