"""One client action per run. Prints 'ok ...' or 'fail ...'."""
import asyncio
import socket
import ssl
import sys
import time

act, *a = sys.argv[1:]
ctx = ssl._create_unverified_context()


def tls(host, ip=None, path="/", split=0):
    s = socket.create_connection((ip or host, 443), 4)
    if split:
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        o = ctx.wrap_bio(inc, out, server_hostname=host)
        try:
            o.do_handshake()
        except ssl.SSLWantReadError:
            pass
        d = out.read()
        s.setsockopt(6, 1, 1)
        for i in range(0, len(d), split):
            s.sendall(d[i:i + split])
            time.sleep(0.03)
        return b"HTTP/1.1 200" if s.recv(1) else b""
    c = ctx.wrap_socket(s, server_hostname=host)
    c.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    return c if path in ("/stream", "/idle") else c.recv(12)


async def quic(host, ip, seconds=0):
    from aioquic.asyncio import connect
    from aioquic.quic.configuration import QuicConfiguration
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name=host, verify_mode=ssl.CERT_NONE)
    async with connect(ip, 443, configuration=cfg) as c:
        r, w = await c.create_stream()
        end = time.time() + seconds
        while True:
            w.write(b"hi")
            await asyncio.wait_for(r.read(2), 1.5)
            if time.time() >= end:
                return "ok"
            await asyncio.sleep(0.1)

try:
    if act == "dns":
        print("ok", socket.gethostbyname(a[0]))
    elif act == "tls":
        print("ok" if tls(a[0], a[1] if len(a) > 1 else None).startswith(b"HTTP/1.1 200") else "fail")
    elif act == "split":
        print("ok" if tls(a[0], a[1], split=int(a[2])) else "fail closed")
    elif act == "stream":
        t0, c, n = time.time(), tls(a[0], a[1], a[3] if len(a) > 3 else "/stream"), 0
        c.settimeout(6)
        print("started", flush=True)
        try:
            while time.time() - t0 < float(a[2]):
                if not c.recv(100):
                    raise OSError("eof")
        except OSError as e:
            print(f"fail {time.time():.2f} {type(e).__name__}")
        else:
            print("ok")
    elif act == "quic":
        t = asyncio.wait_for(quic(a[0], a[1], float(a[2]) if len(a) > 2 else 0), 4 + float(a[2] if len(a) > 2 else 0))
        print(asyncio.run(t))
    elif act == "raw":
        s = socket.create_connection((a[0], int(a[1])), 3)
        s.settimeout(3)
        s.sendall(b"\x10\x05hello")
        print("ok" if s.recv(10) else "fail closed")
    elif act == "get":
        import urllib.request
        t = time.time()
        n = len(urllib.request.urlopen(a[0], timeout=50, context=ctx if a[0].startswith("https") else None).read())
        print("ok", n, round(time.time() - t, 2))
except BaseException as e:
    print(f"fail {time.time():.2f} {type(e).__name__} {e}")
