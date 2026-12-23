"""DNS server for the hotspot. Every lookup from the phone is redirected here."""
import secrets
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from . import parsers as P
from .engine import dns_status


def system_upstreams():
    out = []
    with open("/etc/resolv.conf") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) > 1 and parts[0] == "nameserver" and ":" not in parts[1]:
                out.append(parts[1])
    return out or ["127.0.0.53"]


class DnsProxy:
    MAX_TTL = 15     # short, so a new block takes effect quickly

    def __init__(self, engine, address, port, upstreams=None):
        self.engine = engine
        self.upstreams = upstreams or system_upstreams()
        self.running = True
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp.bind((address, port))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((address, port))
        self.tcp.listen(32)
        self.udp.settimeout(0.5)
        self.tcp.settimeout(0.5)
        self.pool = ThreadPoolExecutor(48, "dns")
        self.loops = [threading.Thread(target=t, daemon=True) for t in (self._udp_loop, self._tcp_loop)]
        for t in self.loops:
            t.start()

    def _udp_loop(self):
        while self.running:
            try:
                data, addr = self.udp.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                if not self.running:
                    return
                continue
            self.pool.submit(self._serve_udp, data, addr)

    def _serve_udp(self, data, addr):
        reply = self.answer(data, addr[0], False)
        if reply:
            try:
                self.udp.sendto(reply, addr)
            except OSError:
                pass

    def _tcp_loop(self):
        while self.running:
            try:
                conn, addr = self.tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                if not self.running:
                    return
                continue
            self.pool.submit(self._serve_tcp, conn, addr)

    def _serve_tcp(self, conn, addr):
        with conn:
            conn.settimeout(5)
            try:
                while True:
                    head = _read(conn, 2)
                    reply = self.answer(_read(conn, int.from_bytes(head, "big")), addr[0], True)
                    if not reply:
                        return
                    conn.sendall(len(reply).to_bytes(2, "big") + reply)
            except OSError:
                return

    def answer(self, query, client, tcp):
        try:
            name, qtype, _ = P.dns_question(query)
        except ValueError:
            return None
        name = P.clean_host(name) or name
        why = self.engine.rules.check_dns(name)
        if why:
            if qtype != P.AAAA:
                self.engine.dns_done(client, name, "blocked:" + why)
            return P.dns_reply(query, 3)
        # IPv4 only, and no HTTPS/SVCB records: those carry the keys that hide the server name.
        if qtype in (P.AAAA, P.HTTPS, P.SVCB):
            return P.dns_reply(query, 0)
        reply = self._forward(query, tcp)
        if reply is None:
            self.engine.dns_done(client, name, "timeout")
            return P.dns_reply(query, 2)
        rcode, ips, reply = P.dns_answers(reply, self.MAX_TTL)
        if qtype == P.A:
            # Record the mapping before the phone can connect to the address.
            self.engine.dns_done(client, name, dns_status(rcode, ips), ips)
        return reply

    def _forward(self, query, tcp):
        qid = secrets.token_bytes(2)
        sent = qid + query[2:]
        for server in self.upstreams * 2:
            try:
                kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
                with socket.socket(socket.AF_INET, kind) as s:
                    s.settimeout(2.5)
                    s.connect((server, 53))
                    if tcp:
                        s.sendall(len(sent).to_bytes(2, "big") + sent)
                        data = _read(s, int.from_bytes(_read(s, 2), "big"))
                    else:
                        s.send(sent)
                        data = s.recv(65535)
                        while data[:2] != qid:
                            data = s.recv(65535)
                if len(data) >= 12 and data[:2] == qid:
                    return query[:2] + data[2:]
            except OSError:
                continue
        return None

    def close(self):
        self.running = False
        for t in self.loops:      # a loop still waiting in accept() would keep the port taken
            t.join(2)
        self.udp.close()
        self.tcp.close()
        self.pool.shutdown(wait=False, cancel_futures=True)


def _read(sock, n):
    out = b""
    while len(out) < n:
        part = sock.recv(n - len(out))
        if not part:
            raise OSError("closed")
        out += part
    return out
