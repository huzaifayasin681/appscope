"""Pure parsers for DNS, TLS ClientHello, QUIC Initial and plain HTTP."""
import hashlib
import hmac
import re
import struct

NEED_MORE = "need_more"
NOT_MATCH = "not_match"


def clean_host(raw):
    """Return a safe lower-case hostname, or None when it is not one."""
    try:
        name = raw.decode("ascii") if isinstance(raw, (bytes, bytearray)) else raw
    except UnicodeDecodeError:
        return None
    name = name.strip().rstrip(".").lower()
    if 0 < len(name) <= 253 and re.fullmatch(r"[a-z0-9_\-.]+", name):
        return name
    return None


# ---------------------------------------------------------------- TLS
def parse_client_hello(hs):
    """Parse a handshake message. Returns NEED_MORE, NOT_MATCH or a dict."""
    if len(hs) < 4:
        return NEED_MORE if not hs or hs[0] == 1 else NOT_MATCH
    if hs[0] != 1:
        return NOT_MATCH
    total = 4 + int.from_bytes(hs[1:4], "big")
    out = {"sni": None, "alpn": [], "ech": False}
    p = 4 + 2 + 32
    try:
        p += 1 + hs[p]
        p += 2 + int.from_bytes(_take(hs, p, 2), "big")
        p += 1 + hs[p]
        if p >= total:
            return out
        end = p + 2 + int.from_bytes(_take(hs, p, 2), "big")
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", _take(hs, p, 4))
            body = _take(hs, p + 4, elen)
            p += 4 + elen
            if etype == 0 and len(body) >= 5 and body[2] == 0:
                n = int.from_bytes(body[3:5], "big")
                out["sni"] = clean_host(body[5:5 + n])
            elif etype == 16:
                q = 2
                while q < len(body):
                    out["alpn"].append(body[q + 1:q + 1 + body[q]].decode("latin1"))
                    q += 1 + body[q]
            elif etype == 0xFE0D:
                out["ech"] = True
    except IndexError:
        # The name is enough to decide; the rest of the message may still be on its way.
        if out["sni"]:
            return out
        return NEED_MORE if len(hs) < total else NOT_MATCH
    return out


def _take(buf, off, n):
    if off + n > len(buf):
        raise IndexError
    return buf[off:off + n]


def parse_tls_stream(data):
    """Parse the first bytes a client sent on a TCP connection."""
    hs = bytearray()
    p = 0
    while p < len(data):
        if data[p] != 22:
            return NOT_MATCH
        if p + 5 > len(data):
            break
        if data[p + 1] != 3:
            return NOT_MATCH
        n = int.from_bytes(data[p + 3:p + 5], "big")
        hs += data[p + 5:p + 5 + n]
        p += 5 + n
        res = parse_client_hello(bytes(hs))
        if res != NEED_MORE:
            return res
    return NEED_MORE


# ---------------------------------------------------------------- HTTP
_HTTP = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) (\S{1,2048}) HTTP/1\.[01]\r\n")
_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_http(data):
    m = _HTTP.match(data)
    if not m:
        if any(data.startswith(x) or x.startswith(data[:len(x)]) for x in _METHODS) \
                and len(data) < 8192 and b"\r\n" not in data:
            return NEED_MORE
        return NOT_MATCH
    h = re.search(rb"\r\nhost:[ \t]*([^\r\n]+)\r\n", data, re.I)
    if not h:
        return NEED_MORE if b"\r\n\r\n" not in data and len(data) < 8192 else NOT_MATCH
    host = clean_host(re.sub(rb":\d+$", b"", h.group(1)))
    path = m.group(2).decode("latin1")
    return {"host": host, "method": m.group(1).decode(), "path": path}


# ---------------------------------------------------------------- QUIC
_QUIC = {
    1: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), "quic", 0),
    0x6B3343CF: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), "quicv2", 1),
}


def _expand(secret, label, n):
    label = b"tls13 " + label.encode()
    info = struct.pack("!HB", n, len(label)) + label + b"\0"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:n]


def _varint(b, p):
    n = 1 << (_take(b, p, 1)[0] >> 6)
    v = int.from_bytes(_take(b, p, n), "big") & ((1 << (8 * n - 2)) - 1)
    return v, p + n


def quic_keys(version, dcid):
    salt, prefix, _ = _QUIC[version]
    initial = hmac.new(salt, dcid, hashlib.sha256).digest()
    client = _expand(initial, "client in", 32)
    return (_expand(client, prefix + " key", 16), _expand(client, prefix + " iv", 12),
            _expand(client, prefix + " hp", 16))


def looks_like_quic(data):
    return len(data) >= 1200 and data[0] & 0x80 and int.from_bytes(data[1:5], "big") in _QUIC


class QuicInspector:
    """Collects CRYPTO data from a client's Initial packets until the SNI is known."""

    def __init__(self):
        self.dcids = []
        self.frags = {}

    def feed(self, data):
        p = 0
        try:
            while p < len(data) and data[p] & 0x80:
                p = self._packet(data, p)
        except IndexError:
            pass
        buf = bytearray()
        for off in sorted(self.frags):
            chunk = self.frags[off]
            if off > len(buf):
                break
            buf[off:off + len(chunk)] = chunk
        return parse_client_hello(bytes(buf))

    def _packet(self, d, start):
        version = int.from_bytes(_take(d, start + 1, 4), "big")
        if version not in _QUIC:
            raise IndexError
        initial_type = _QUIC[version][2]
        p = start + 5
        n = _take(d, p, 1)[0]
        dcid = _take(d, p + 1, n)
        p += 1 + n
        p += 1 + _take(d, p, 1)[0]
        is_initial = (d[start] >> 4) & 3 == initial_type
        if is_initial:
            n, p = _varint(d, p)
            p += n
        length, p = _varint(d, p)
        end = p + length
        if is_initial and end <= len(d):
            if dcid not in self.dcids and len(self.dcids) < 4:
                self.dcids.append(dcid)
            for cand in self.dcids:
                plain = self._decrypt(d[start:end], p - start, version, cand)
                if plain is not None:
                    self._frames(plain)
                    break
        return end

    @staticmethod
    def _decrypt(pkt, pn_off, version, dcid):
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key, iv, hp = quic_keys(version, dcid)
        sample = pkt[pn_off + 4:pn_off + 20]
        if len(sample) < 16:
            return None
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(sample)
        head = bytearray(pkt)
        head[0] ^= mask[0] & 0x0F
        pn_len = (head[0] & 3) + 1
        for i in range(pn_len):
            head[pn_off + i] ^= mask[1 + i]
        pn = int.from_bytes(head[pn_off:pn_off + pn_len], "big")
        nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
        try:
            return AESGCM(key).decrypt(nonce, pkt[pn_off + pn_len:], bytes(head[:pn_off + pn_len]))
        except InvalidTag:
            return None

    def _frames(self, b):
        p = 0
        try:
            while p < len(b):
                t = b[p]
                p += 1
                if t in (0, 1):
                    continue
                if t in (2, 3):
                    _, p = _varint(b, p)
                    _, p = _varint(b, p)
                    count, p = _varint(b, p)
                    _, p = _varint(b, p)
                    for _ in range(count * 2 + (3 if t == 3 else 0)):
                        _, p = _varint(b, p)
                elif t == 6:
                    off, p = _varint(b, p)
                    n, p = _varint(b, p)
                    if off < 65536 and len(self.frags) < 256:
                        chunk = _take(b, p, n)
                        if len(chunk) > len(self.frags.get(off, b"")):
                            self.frags[off] = chunk
                    p += n
                else:
                    return
        except IndexError:
            return


# ---------------------------------------------------------------- DNS
A, CNAME, AAAA, SVCB, HTTPS = 1, 5, 28, 64, 65


def _dns_name(b, p):
    labels, end, hops = [], None, 0
    while True:
        n = _take(b, p, 1)[0]
        if n & 0xC0 == 0xC0:
            ptr = int.from_bytes(_take(b, p, 2), "big") & 0x3FFF
            end = end if end is not None else p + 2
            p = ptr
            hops += 1
            if hops > 20:
                raise ValueError("compression loop")
        elif n == 0:
            return b".".join(labels).decode("latin1").lower(), end if end is not None else p + 1
        else:
            labels.append(_take(b, p + 1, n))
            p += 1 + n


def dns_question(b):
    """Return (name, qtype, end offset of the question) or raise ValueError."""
    try:
        if len(b) < 12 or int.from_bytes(b[4:6], "big") != 1:
            raise ValueError("unsupported question count")
        name, p = _dns_name(b, 12)
        return name, int.from_bytes(_take(b, p, 2), "big"), p + 4
    except IndexError:
        raise ValueError("truncated") from None


def dns_answers(b, max_ttl=None):
    """Return (rcode, IPv4 list, message). TTLs above max_ttl are lowered in the message."""
    msg = bytearray(b)
    ips = []
    try:
        _, _, p = dns_question(b)
        for _ in range(int.from_bytes(b[6:8], "big")):
            _, p = _dns_name(b, p)
            rtype, _, ttl, n = struct.unpack("!HHIH", _take(b, p, 10))
            if max_ttl is not None and ttl > max_ttl:
                msg[p + 4:p + 8] = struct.pack("!I", max_ttl)
            data = _take(b, p + 10, n)
            if rtype == A and n == 4:
                ips.append(".".join(map(str, data)))
            p += 10 + n
    except (IndexError, ValueError, struct.error):
        pass
    return b[3] & 15, ips, bytes(msg)


def dns_reply(query, rcode):
    """Empty reply to a query: rcode 0 = no data, 2 = server failure, 3 = no such name."""
    _, _, end = dns_question(query)
    flags = 0x8080 | (int.from_bytes(query[2:4], "big") & 0x0100) | rcode
    return query[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + query[12:end]
