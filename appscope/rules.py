"""Blocking rules shared by the GUI and the root helper."""
import ipaddress
import re
from dataclasses import asdict, dataclass

BLOCK, ALLOW = "block", "allow"

# Encrypted-DNS services. Reaching them would hide lookups from the tool.
DOH_HOSTS = {
    "dns.google", "dns.google.com", "dns64.dns.google", "cloudflare-dns.com", "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com", "chrome.cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "security.cloudflare-dns.com", "family.cloudflare-dns.com", "dns.quad9.net", "dns9.quad9.net",
    "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com", "dns.opendns.com", "dns.nextdns.io",
    "dns.adguard.com", "dns.adguard-dns.com", "unfiltered.adguard-dns.com",
    "doh.cleanbrowsing.org", "dns.controld.com", "freedns.controld.com", "doh.mullvad.net",
    "dns.mullvad.net", "dns.alidns.com", "doh.pub",
}
DOH_IPS = [
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "9.9.9.11", "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15", "223.5.5.5", "223.6.6.6",
]
# Android leaves a Wi-Fi network that fails these checks, which would spoil an allow-only test.
ANDROID_CHECKS = {
    "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com",
    "www.google.com", "time.android.com",
}
_TWO_PART = {"co", "com", "net", "org", "gov", "edu", "ac", "gob", "gop"}


@dataclass(frozen=True)
class Rule:
    kind: str           # host | domain | ip
    value: str
    port: int | None = None

    @property
    def label(self):
        text = "*." + self.value if self.kind == "domain" else self.value
        return f"{text}:{self.port}" if self.port else text

    def to_dict(self):
        return asdict(self)


def base_domain(host):
    parts = host.split(".")
    if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in _TWO_PART:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def make_rule(kind, value, port=None):
    if port is not None:
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535")
    if kind == "ip":
        net = ipaddress.ip_network(value, strict=False)
        if net.version != 4:
            raise ValueError("The hotspot is IPv4 only, so use an IPv4 address")
        if net.prefixlen == 0:
            raise ValueError("That range covers the whole internet")
        text = str(net.network_address) if net.prefixlen == 32 else str(net)
        return Rule("ip", text, port)
    if kind not in ("host", "domain"):
        raise ValueError("Unknown rule type")
    value = value.strip().rstrip(".").lower()
    if not re.fullmatch(r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?)*", value):
        raise ValueError(f"Not a valid hostname: {value or '(empty)'}")
    return Rule(kind, value, port)


def parse_rule(text):
    """Accept a URL, host, *.domain, IP or CIDR, each with an optional :port."""
    text = text.strip().lower()
    bare = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", text)
    is_url, text = bare != text, bare
    m = None if is_url else re.match(r"^(\d+\.\d+\.\d+\.\d+/\d+)(?::(\d+))?$", text)
    if m:
        return make_rule("ip", m.group(1), m.group(2))
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    host, _, port = text.split("@")[-1].partition(":")
    port = port or None
    if re.fullmatch(r"[\d.]+", host):
        return make_rule("ip", host, port)
    if host.startswith("*."):
        return make_rule("domain", host[2:], port)
    if host and "." not in host:
        raise ValueError(f"Not a full hostname: {host}")
    return make_rule("host", host, port)


class RuleSet:
    def __init__(self, rules=(), mode=BLOCK, stop_bypass=True):
        self.rules = [r if isinstance(r, Rule) else make_rule(**r) for r in rules]
        self.mode = mode
        self.stop_bypass = stop_bypass
        self._ips = [(ipaddress.ip_network(r.value), r) for r in self.rules if r.kind == "ip"]
        self._names = {}
        for r in self.rules:
            if r.kind != "ip":
                self._names.setdefault((r.kind, r.value), []).append(r)

    def match_name(self, name, port=None):
        """port=None asks about the name as a whole (DNS), so port-only rules are skipped."""
        if not name:
            return None
        parts = name.split(".")
        keys = [("host", name)] + [("domain", ".".join(parts[i:])) for i in range(len(parts))]
        for key in keys:
            for r in self._names.get(key, ()):
                if r.port is None or r.port == port:
                    return r
        return None

    def match_ip(self, ip, port=None):
        if not self._ips:
            return None
        addr = ipaddress.ip_address(ip)
        for net, r in self._ips:
            if addr in net and (r.port is None or r.port == port):
                return r
        return None

    def bypass(self, name=None, ip=None, port=None):
        if not self.stop_bypass:
            return None
        if port == 853:
            return "Encrypted DNS (port 853)"
        if name in DOH_HOSTS or (ip in DOH_IPS and port == 443):
            return "Encrypted DNS service"
        return None

    def check_dns(self, name):
        """Reason to refuse a lookup, or None."""
        why = self.bypass(name=name)
        if why:
            return why
        if self.mode == BLOCK:
            r = self.match_name(name)
            return r.label if r else None
        if name in ANDROID_CHECKS or self.match_name(name):
            return None
        # A port-specific or IP rule can still need this lookup; the connection check decides.
        if self._ips or any(r.port and self._covers(r, name) for r in self.rules):
            return None
        return "Not on allow list"

    @staticmethod
    def _covers(r, name):
        return r.kind != "ip" and (name == r.value or (r.kind == "domain" and name.endswith("." + r.value)))

    def check_ip(self, ip, port):
        """Reason to block that is known from the address alone (before any name is seen)."""
        why = self.bypass(ip=ip, port=port)
        if why:
            return why
        if self.mode == BLOCK:
            r = self.match_ip(ip, port)
            return r.label if r else None
        return None

    def check_flow(self, name, ip, port):
        """Full decision once the name (or its absence) is known."""
        why = self.bypass(name, ip, port)
        if why:
            return why
        hit = self.match_name(name, port) or self.match_ip(ip, port)
        if self.mode == BLOCK:
            return hit.label if hit else None
        return None if hit or name in ANDROID_CHECKS else "Not on allow list"
