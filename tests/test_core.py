import ssl
import struct

import pytest

from appscope import parsers as P
from appscope.engine import TCP, UDP, Engine, dns_status
from appscope.rules import RuleSet, base_domain, make_rule, parse_rule

PHONE, SRV = "10.42.0.50", "93.184.216.34"


def client_hello(host, alpn=("h2", "http/1.1")):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(list(alpn))
    out = ssl.MemoryBIO()
    conn = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=host)
    with pytest.raises(ssl.SSLWantReadError):
        conn.do_handshake()
    return out.read()


def quic_initials(host, version=1):
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=host)
    cfg.original_version = version
    cfg.supported_versions = [version]
    c = QuicConnection(configuration=cfg)
    c.connect((SRV, 443), now=0.0)
    return [d for d, _ in c.datagrams_to_send(now=0.0)]


def ip(proto, src, dst, sport, dport, payload=b"", flags=0x18, seq=1):
    if proto == TCP:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 1000, 0, 0) + payload
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    a = bytes(map(int, src.split(".")))
    b = bytes(map(int, dst.split(".")))
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0) + a + b + l4


def dns_query(name, qtype=1):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q + struct.pack("!HH", qtype, 1)


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def eng():
    return Engine("10.42.0.0/24", Clock())


# ------------------------------------------------------------ parsers
def test_tls_real_client_hello():
    res = P.parse_tls_stream(client_hello("api.example.com"))
    assert res["sni"] == "api.example.com" and "h2" in res["alpn"]


def test_tls_every_truncation_is_need_more_or_right():
    data = client_hello("api.example.com")
    for n in range(1, len(data)):
        res = P.parse_tls_stream(data[:n])
        assert res == P.NEED_MORE or res["sni"] == "api.example.com"


def test_tls_rejects_other_protocols():
    assert P.parse_tls_stream(b"SSH-2.0-OpenSSH") == P.NOT_MATCH


@pytest.mark.parametrize("version", [1, 0x6B3343CF])
def test_quic_real_initial(version):
    q = P.QuicInspector()
    res = None
    for d in quic_initials("video.example.com", version):
        assert P.looks_like_quic(d)
        res = q.feed(d)
    assert res["sni"] == "video.example.com" and "h3" in res["alpn"]


def test_http_host_and_path():
    res = P.parse_http(b"GET /a/b?c=1 HTTP/1.1\r\nHost: Example.com:8080\r\n\r\n")
    assert res == {"host": "example.com", "method": "GET", "path": "/a/b?c=1"}
    assert P.parse_http(b"GET /a HTT") == P.NEED_MORE
    assert P.parse_http(b"\x00\x01\x02") == P.NOT_MATCH


def test_dns_answers_and_ttl():
    q = dns_query("cdn.example.com")
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 9999, 4) + bytes([1, 2, 3, 4])
    msg = q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:] + ans
    rcode, ips, out = P.dns_answers(msg, 15)
    assert (rcode, ips) == (0, ["1.2.3.4"])
    assert out[-10:-6] == struct.pack("!I", 15)
    assert P.dns_reply(q, 3)[3] & 15 == 3


def test_parsers_survive_garbage():
    import random
    rnd = random.Random(1)
    hello, quic, dns = client_hello("a.example.com"), quic_initials("a.example.com")[0], dns_query("a.example.com")
    for base in (hello, quic, dns):
        for _ in range(1500):
            b = bytearray(base[:rnd.randrange(1, len(base) + 1)])
            for _ in range(rnd.randrange(1, 6)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            b = bytes(b)
            P.parse_tls_stream(b)
            P.parse_http(b)
            P.QuicInspector().feed(b)
            try:
                P.dns_question(b)
            except ValueError:
                pass
            if len(b) >= 12:
                P.dns_answers(b, 5)


# ------------------------------------------------------------ rules
@pytest.mark.parametrize("text,kind,value,port", [
    ("https://api.example.com/v1/x?y=1", "host", "api.example.com", None),
    ("*.example.com", "domain", "example.com", None),
    ("example.com:8443", "host", "example.com", 8443),
    ("1.2.3.4", "ip", "1.2.3.4", None),
    ("1.2.3.0/24:443", "ip", "1.2.3.0/24", 443),
    ("http://1.2.3.4:8080/x", "ip", "1.2.3.4", 8080),
])
def test_parse_rule(text, kind, value, port):
    r = parse_rule(text)
    assert (r.kind, r.value, r.port) == (kind, value, port)


@pytest.mark.parametrize("bad", ["", "hello", "0.0.0.0/0", "1.2.3", "a b.com", "x.com:99999", 'x.com" drop'])
def test_parse_rule_rejects(bad):
    with pytest.raises(ValueError):
        parse_rule(bad)


def test_rule_matching():
    rs = RuleSet([make_rule("domain", "example.com"), make_rule("host", "a.test.com"), make_rule("ip", "5.5.0.0/16", 443)])
    assert rs.check_flow("x.example.com", SRV, 443) and rs.check_flow("example.com", SRV, 443)
    assert not rs.check_flow("badexample.com", SRV, 443)
    assert rs.check_dns("a.test.com") and not rs.check_dns("b.a.test.com")
    assert rs.check_ip("5.5.1.1", 443) and not rs.check_ip("5.5.1.1", 80)


def test_allow_mode():
    rs = RuleSet([make_rule("host", "ok.com")], "allow")
    assert not rs.check_dns("ok.com") and rs.check_dns("no.com")
    assert rs.check_flow(None, SRV, 443) and not rs.check_dns("connectivitycheck.gstatic.com")


def test_base_domain():
    assert base_domain("a.b.example.com.pk") == "example.com.pk"
    assert base_domain("a.b.example.com") == "example.com"


# ------------------------------------------------------------ engine
def test_block_split_client_hello(eng):
    eng.set_rules(RuleSet([make_rule("host", "api.example.com")]))
    data = client_hello("api.example.com")
    assert not eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, flags=2, seq=99))
    assert not eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, data[:60], seq=100))
    assert eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, data[60:], seq=160))
    assert eng.take_blocks() == [(SRV, TCP, 443, 4000)]


def test_split_hello_out_of_order(eng):
    data = client_hello("api.example.com")
    eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, flags=2, seq=99))
    eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, data[60:], seq=160))
    eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, data[:60], seq=100))
    assert eng.snapshot()[0][0]["name"] == "api.example.com"


def test_shared_ip_blocks_only_named_host(eng):
    eng.set_rules(RuleSet([make_rule("host", "a.example.com")]))
    eng.dns_done(PHONE, "a.example.com", "ok", [SRV])
    assert not eng.inspect(ip(TCP, PHONE, SRV, 4001, 443, client_hello("b.example.com")))
    assert eng.inspect(ip(TCP, PHONE, SRV, 4002, 443, client_hello("a.example.com")))


def test_quic_block(eng):
    eng.set_rules(RuleSet([make_rule("domain", "example.com")]))
    assert any([eng.inspect(ip(UDP, PHONE, SRV, 5000, 443, d)) for d in quic_initials("v.example.com")])


def test_live_connection_cut_and_restored(eng):
    data = client_hello("api.example.com")
    eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, data))
    assert eng.set_rules(RuleSet([make_rule("host", "api.example.com")])) == [(SRV, TCP, 443, 4000)]
    assert eng.snapshot()[0][0]["reason"] == "api.example.com"
    assert eng.set_rules(RuleSet()) == []
    assert eng.snapshot()[0][0]["reason"] is None


def test_non_tls_uses_dns_name(eng):
    eng.set_rules(RuleSet([make_rule("host", "mqtt.example.com")]))
    eng.dns_done(PHONE, "mqtt.example.com", "ok", [SRV])
    assert eng.inspect(ip(TCP, PHONE, SRV, 4000, 1883, b"\x10\x20\x00\x04MQTT"))


def test_byte_counts_and_failures(eng):
    up = ip(TCP, PHONE, SRV, 4000, 443, flags=2)
    eng.observe(up, len(up))
    eng.observe(ip(TCP, SRV, PHONE, 443, 4000, flags=0x14), 40)
    f = eng.snapshot()[0][0]
    assert (f["up"], f["down"], f["failure"]) == (40, 40, "Connection refused")
    eng.observe(ip(TCP, PHONE, SRV, 4001, 443, flags=2), 40)
    eng.clock.t += 7
    assert eng.snapshot()[0][0]["failure"] == "No answer (timeout)"


def test_our_reset_is_not_a_failure(eng):
    eng.set_rules(RuleSet([make_rule("ip", SRV)]))
    eng.observe(ip(TCP, PHONE, SRV, 4000, 443, flags=2), 40)
    eng.observe(ip(TCP, SRV, PHONE, 443, 4000, flags=0x14), 40)
    f = eng.snapshot()[0][0]
    assert f["failure"] is None and f["reason"] == SRV


def test_dns_status():
    assert dns_status(3, []) == "nxdomain" and dns_status(0, ["0.0.0.0"]) == "sinkhole"
    assert dns_status(0, ["1.1.1.1"]) == "ok"
