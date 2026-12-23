"""Fake internet: DNS for *.lab.test, TLS and HTTP and QUIC and raw TCP on every address."""
import asyncio
import ssl
import struct
import subprocess
import sys

IPS = sys.argv[1:]          # [main, second]
subprocess.run("openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k -out /tmp/c -days 9 -subj /CN=lab"
               " 2>/dev/null", shell=True, check=True)


class Dns(asyncio.DatagramProtocol):
    def connection_made(self, t):
        self.t = t

    def datagram_received(self, q, addr):
        p, labels = 12, []
        while q[p]:
            labels.append(q[p + 1:p + 1 + q[p]].decode().lower())
            p += 1 + q[p]
        qtype, end = struct.unpack("!H", q[p + 1:p + 3])[0], p + 5
        name = ".".join(labels)
        if not name.endswith("lab.test") or name.startswith("nx."):
            self.t.sendto(q[:2] + b"\x81\x83\x00\x01" + b"\0" * 6 + q[12:end], addr)
            return
        ip = IPS[1] if name.startswith("second.") else IPS[0]
        ans = b"" if qtype != 1 else b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes(map(int, ip.split(".")))
        self.t.sendto(q[:2] + b"\x81\x80\x00\x01" + struct.pack("!H", bool(ans)) + b"\0" * 4 + q[12:end] + ans, addr)


async def web(r, w):
    try:
        req = await r.readuntil(b"\r\n\r\n")
        path = req.split()[1].decode()
        if path == "/idle":
            w.write(b"x")
            await asyncio.sleep(60)
        if path == "/stream":
            while True:
                w.write(b"tick\n")
                await w.drain()
                await asyncio.sleep(0.1)
        n = int(path[2:]) if path.startswith("/b") and path[2:].isdigit() else 2
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
        for i in range(0, n, 65536):
            w.write(b"x" * min(65536, n - i))
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()


async def echo(r, w):
    try:
        while data := await r.read(4096):
            w.write(data)
    except OSError:
        pass
    w.close()


async def main():
    from aioquic.asyncio import serve
    from aioquic.quic.configuration import QuicConfiguration

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain("/tmp/c", "/tmp/k")
    await asyncio.get_running_loop().create_datagram_endpoint(Dns, ("0.0.0.0", 53))
    await asyncio.start_server(web, "0.0.0.0", 443, ssl=ctx)
    await asyncio.start_server(web, "0.0.0.0", 80)
    await asyncio.start_server(echo, "0.0.0.0", 1883)
    await asyncio.start_server(echo, "0.0.0.0", 853)
    cfg = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    cfg.load_cert_chain("/tmp/c", "/tmp/k")

    def stream(r, w):
        asyncio.ensure_future(echo(r, w))
    await serve("0.0.0.0", 443, configuration=cfg, stream_handler=stream)
    print("up", flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
