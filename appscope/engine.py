"""Connection tracking and block decisions. No I/O, so it can be tested directly."""
import ipaddress
import re
import struct
import threading
import time

from . import parsers as P
from .rules import RuleSet

TCP, UDP = 6, 17
BLOCK_MARK = 0x00A5B10C
MAX_BUFFER = 16384
IDLE_DROP = 600


class Flow:
    __slots__ = ("id", "client", "proto", "sport", "dst", "dport", "name", "source", "up", "down",
                 "first", "last", "syns", "synack", "payload_down", "failure", "reason", "urls",
                 "dirty", "decided", "segs", "isn", "quic", "in_set", "ech", "ack")

    def __init__(self, fid, key, now):
        self.id = fid
        self.client, self.proto, self.sport, self.dst, self.dport = key
        self.name = self.source = self.failure = self.reason = None
        self.up = self.down = self.syns = self.payload_down = 0
        self.first = self.last = now
        self.synack = self.decided = self.in_set = self.ech = False
        self.dirty = True
        self.urls = []
        self.segs, self.isn, self.quic, self.ack = {}, None, None, None

    def to_dict(self):
        return {"id": self.id, "client": self.client, "proto": "TCP" if self.proto == TCP else "UDP",
                "sport": self.sport, "dst": self.dst, "dport": self.dport, "name": self.name,
                "source": self.source or "ip", "up": self.up, "down": self.down,
                "first": self.first, "last": self.last, "failure": self.failure,
                "reason": self.reason, "urls": self.urls[-20:], "ech": self.ech}


def parse_ip(pkt):
    """Return (proto, src, dst, sport, dport, tcp flags, tcp seq, payload) or None."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 15) * 4
    proto = pkt[9]
    if proto not in (TCP, UDP) or int.from_bytes(pkt[6:8], "big") & 0x1FFF or len(pkt) < ihl + 8:
        return None
    total = int.from_bytes(pkt[2:4], "big") or len(pkt)
    src, dst = ".".join(map(str, pkt[12:16])), ".".join(map(str, pkt[16:20]))
    sport, dport = int.from_bytes(pkt[ihl:ihl + 2], "big"), int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
    if proto == UDP:
        return proto, src, dst, sport, dport, 0, 0, pkt[ihl + 8:total]
    if len(pkt) < ihl + 20:
        return None
    off = ihl + (pkt[ihl + 12] >> 4) * 4
    return proto, src, dst, sport, dport, pkt[ihl + 13], int.from_bytes(pkt[ihl + 4:ihl + 8], "big"), pkt[off:total]


def tcp_reset(src, sport, dst, dport, seq):
    """A complete IPv4 RST packet; the kernel fills in the IP checksum."""
    a, b = bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, 4, 0, 0, 0)
    pseudo = a + b + struct.pack("!BBH", 0, TCP, len(tcp)) + tcp
    total = sum(struct.unpack(f"!{len(pseudo) // 2}H", pseudo))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    tcp = tcp[:16] + struct.pack("!H", ~total & 0xFFFF) + tcp[18:]
    return struct.pack("!BBHHHBBH", 0x45, 0, 40, 0, 0, 64, TCP, 0) + a + b + tcp


class Engine:
    def __init__(self, network, clock=time.time):
        self.net = ipaddress.ip_network(network)
        self._prefix = {str(h) for h in self.net.hosts()} if self.net.prefixlen >= 22 else None
        self.clock = clock
        self.lock = threading.RLock()
        self.rules = RuleSet()
        self.flows = {}
        self.next_id = 1
        self.dns_map = {}      # (client, ip) -> name last resolved to that address
        self.dns_events = []
        self.new_blocks = []   # flows the firewall still has to cut
        self.clients = {}

    # ------------------------------------------------------------ helpers
    def is_client(self, ip):
        return ip in self._prefix if self._prefix is not None else ipaddress.ip_address(ip) in self.net

    def _flow(self, key, now, syn=False):
        f = self.flows.get(key)
        if f is not None and syn and (f.synack or f.failure or now - f.last > 30) and now - f.first > 1:
            f = None           # the phone reused the port for a new connection
        if f is None:
            f = Flow(self.next_id, key, now)
            self.next_id += 1
            self.flows[key] = f
            f.name = self.dns_map.get((key[0], key[3]))
            f.source = "dns" if f.name else None
            self._block(f, self.rules.check_ip(f.dst, f.dport))
        return f

    def _block(self, f, reason):
        if reason and f.reason != reason:
            f.reason, f.dirty, f.failure = reason, True, None
        if reason and not f.in_set:
            f.in_set = True
            self.new_blocks.append((f.dst, f.proto, f.dport, f.sport))

    # ------------------------------------------------------------ packet queue
    def inspect(self, pkt):
        """Called for each early packet from the phone. True means refuse it."""
        parsed = parse_ip(pkt)
        if not parsed:
            return False
        proto, src, dst, sport, dport, flags, seq, payload = parsed
        with self.lock:
            now = self.clock()
            f = self._flow((src, proto, sport, dst, dport), now, bool(flags & 2 and not flags & 16))
            if proto == TCP and flags & 2:
                f.isn = (seq + 1) & 0xFFFFFFFF
            if f.reason:
                return True
            if payload and not f.decided:
                res = self._tcp_name(f, seq, payload) if proto == TCP else self._udp_name(f, payload)
                if res != P.NEED_MORE:
                    self._decide(f, res)
            return bool(f.reason)

    def _decide(self, f, res):
        f.decided, f.segs, f.quic, f.dirty = True, {}, None, True
        if isinstance(res, dict):
            f.ech = res.get("ech", False)
            name = res.get("sni") or res.get("host")
            if name:
                f.name = name
                f.source = "http" if "host" in res else ("quic" if f.proto == UDP else "tls")
            if "path" in res and f.name:
                self._url(f, res)
        self._block(f, self.rules.check_flow(f.name, f.dst, f.dport))

    def _url(self, f, res):
        url = f"{res['method']} http://{res['host'] or f.name}{'' if f.dport == 80 else ':%d' % f.dport}{res['path']}"
        if url not in f.urls:
            f.urls = (f.urls + [url])[-50:]
            f.dirty = True

    def _tcp_name(self, f, seq, payload):
        if f.isn is None:
            f.isn = seq
        off = (seq - f.isn) & 0xFFFFFFFF
        if off < MAX_BUFFER and len(payload) > len(f.segs.get(off, b"")):
            f.segs[off] = payload
        buf = bytearray()
        for o in sorted(f.segs):
            if o > len(buf):
                break
            buf[o:o + len(f.segs[o])] = f.segs[o]
        data = bytes(buf)
        if not data:
            return P.NEED_MORE
        res = P.parse_tls_stream(data) if data[0] == 22 else P.parse_http(data)
        return P.NOT_MATCH if res == P.NEED_MORE and len(data) >= MAX_BUFFER else res

    @staticmethod
    def _udp_name(f, payload):
        if f.quic is None:
            if not P.looks_like_quic(payload):
                return P.NOT_MATCH
            f.quic = P.QuicInspector()
        return f.quic.feed(payload)

    # ------------------------------------------------------------ passive capture
    def observe(self, pkt, size):
        parsed = parse_ip(pkt)
        if not parsed:
            return
        proto, src, dst, sport, dport, flags, _, payload = parsed
        up = self.is_client(src)
        if up == self.is_client(dst):
            return
        remote = dst if up else src
        first = int(remote.split(".", 1)[0])
        if first >= 224 or first == 127 or (dport if up else sport) == 53:
            return
        key = (src, proto, sport, dst, dport) if up else (dst, proto, dport, src, sport)
        with self.lock:
            now = self.clock()
            syn = bool(up and flags & 2)
            if not up and key not in self.flows:
                return
            f = self._flow(key, now, syn)
            if not up and f.reason:
                return          # our own refusal, or leftovers from the server: not activity by the phone
            f.last, f.dirty = now, True
            self.clients[key[0]] = now
            if up:
                f.up += size
                f.syns += syn
                if proto == TCP and flags & 16:
                    ihl = (pkt[0] & 15) * 4
                    f.ack = int.from_bytes(pkt[ihl + 8:ihl + 12], "big")
                if f.decided and f.source == "http" and payload:
                    res = P.parse_http(payload)
                    if isinstance(res, dict):
                        self._url(f, res)
                return
            f.down += size
            if flags & 18 == 18:
                f.synack = True
            if payload:
                if not f.payload_down and payload[0] == 21 and len(payload) >= 7 and payload[5] == 2:
                    f.failure = f"TLS refused by server (alert {payload[6]})"
                f.payload_down += len(payload)
            if flags & 4 and not f.reason and not f.payload_down:
                f.failure = "Connection reset" if f.synack else "Connection refused"

    def dns_done(self, client, name, status, ips=()):
        with self.lock:
            now = self.clock()
            self.clients[client] = now
            for ip in ips:
                self.dns_map[(client, ip)] = name
            if len(self.dns_map) > 50000:
                for k in list(self.dns_map)[:10000]:
                    del self.dns_map[k]
            self.dns_events.append({"client": client, "name": name, "status": status,
                                    "ips": list(ips), "t": now})
            del self.dns_events[:-5000]

    # ------------------------------------------------------------ rules and reporting
    def set_rules(self, rules):
        """Apply rules to live connections too. Returns every flow that must stay cut."""
        with self.lock:
            self.rules = rules
            self.new_blocks = []
            for f in self.flows.values():
                known = f.decided or f.payload_down
                why = rules.check_flow(f.name, f.dst, f.dport) if known else rules.check_ip(f.dst, f.dport)
                f.in_set = False
                if why:
                    self._block(f, why)
                elif f.reason:
                    f.reason, f.dirty = None, True
            cut, self.new_blocks = self.new_blocks, []
            return cut

    def resets(self, cut):
        """Where each cut TCP connection stands, so the phone can be told at once that it is closed.

        Without this, a connection that is idle or only downloading would hang instead of failing."""
        with self.lock:
            wanted = set(cut)
            return [(f.dst, f.dport, f.client, f.sport, f.ack) for f in self.flows.values()
                    if f.proto == TCP and f.ack is not None and (f.dst, f.proto, f.dport, f.sport) in wanted]

    def take_blocks(self):
        with self.lock:
            out, self.new_blocks = self.new_blocks, []
            return out

    def snapshot(self):
        with self.lock:
            now = self.clock()
            flows = []
            for key, f in list(self.flows.items()):
                if not f.reason and not f.failure and not f.payload_down and now - f.first > 6:
                    if f.proto == TCP and f.syns and not f.synack:
                        f.failure, f.dirty = "No answer (timeout)", True
                    elif f.synack and f.decided and now - f.first > 12:
                        f.failure, f.dirty = "Server went silent after connect", True
                    elif f.proto == UDP and f.source == "quic" and not f.down:
                        f.failure, f.dirty = "No answer (QUIC)", True
                elif f.failure and f.payload_down and not f.failure.startswith("TLS"):
                    f.failure, f.dirty = None, True
                if f.dirty:
                    flows.append(f.to_dict())
                    f.dirty = False
                if now - f.last > IDLE_DROP:
                    del self.flows[key]
            dns, self.dns_events = self.dns_events, []
            return flows, dns


def dns_status(rcode, ips):
    if rcode == 3:
        return "nxdomain"
    if rcode:
        return "servfail"
    if any(re.match(r"0\.0\.0\.0$|127\.", ip) for ip in ips):
        return "sinkhole"
    return "ok" if ips else "empty"
