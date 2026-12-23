"""Small NFQUEUE client over raw netlink (no compiled bindings needed)."""
import errno
import os
import socket
import struct

NETLINK_NETFILTER = 12
SOL_NETLINK, NETLINK_NO_ENOBUFS = 270, 5
SO_RCVBUFFORCE = 33
MSG_PACKET, MSG_VERDICT, MSG_CONFIG = 0x300, 0x301, 0x302
NF_ACCEPT = 1


def _attr(kind, data):
    n = 4 + len(data)
    return struct.pack("=HH", n, kind) + data + b"\0" * (-n % 4)


class NFQueue:
    def __init__(self, num, maxlen=4096):
        self.num = num
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        self.sock.bind((0, 0))
        for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
                break
            except OSError:
                continue
        self.sock.setsockopt(SOL_NETLINK, NETLINK_NO_ENOBUFS, 1)
        self.sock.settimeout(3)
        self._config(_attr(1, struct.pack("!BBH", 1, 0, 0)))             # bind
        self._config(_attr(2, struct.pack("!IB", 0xFFFF, 2)))            # copy whole packets
        self._config(_attr(3, struct.pack("!I", maxlen)))
        self._config(_attr(4, struct.pack("!I", 1)) + _attr(5, struct.pack("!I", 1)))  # fail open
        self.sock.settimeout(0.5)

    def _msg(self, kind, flags, body):
        body = struct.pack("!BBH", 0, 0, self.num) + body
        return struct.pack("=IHHII", 16 + len(body), kind, flags, 0, 0) + body

    def _config(self, body):
        self.sock.send(self._msg(MSG_CONFIG, 1 | 4, body))
        while True:
            data = self.sock.recv(65536)
            if struct.unpack_from("=H", data, 4)[0] == 2:
                err = -struct.unpack_from("=i", data, 16)[0]
                if err:
                    raise OSError(err, f"NFQUEUE setup failed: {os.strerror(err)}")
                return

    def recv(self):
        """Return a list of (packet id, payload); empty on timeout."""
        try:
            data = self.sock.recv(1 << 17)
        except TimeoutError:
            return []
        except OSError as e:
            if e.errno in (errno.ENOBUFS, errno.EINTR):
                return []
            raise
        out, p = [], 0
        while p + 16 <= len(data):
            n, kind = struct.unpack_from("=IH", data, p)
            if n < 16:
                break
            if kind == MSG_PACKET:
                q, end, pid, payload = p + 20, p + n, None, b""
                while q + 4 <= end:
                    alen, atype = struct.unpack_from("=HH", data, q)
                    if alen < 4:
                        break
                    atype &= 0x7FFF
                    if atype == 1:
                        pid = struct.unpack_from("!I", data, q + 4)[0]
                    elif atype == 10:
                        payload = data[q + 4:q + alen]
                    q += (alen + 3) & ~3
                if pid is not None:
                    out.append((pid, payload))
            p += (n + 3) & ~3
        return out

    def verdict(self, pid, mark=None):
        """Accept the packet; a mark tells the next nftables chain to refuse it."""
        body = _attr(2, struct.pack("!II", NF_ACCEPT, pid))
        if mark is not None:
            body += _attr(3, struct.pack("!I", mark))
        self.sock.send(self._msg(MSG_VERDICT, 1, body))

    def close(self):
        self.sock.close()
