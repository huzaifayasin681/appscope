#!/usr/bin/python3 -I
"""Root helper. Reads JSON commands on stdin, writes JSON events on stdout."""
import fcntl
import json
import os
import signal
import socket
import sys
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
from appscope import system                                     # noqa: E402
from appscope.dnsproxy import DnsProxy                          # noqa: E402
from appscope.engine import BLOCK_MARK, Engine, tcp_reset       # noqa: E402
from appscope.nfqueue import NFQueue                            # noqa: E402
from appscope.rules import RuleSet                              # noqa: E402

_out_lock = threading.Lock()


def emit(ev, **data):
    line = json.dumps({"ev": ev, **data}, separators=(",", ":")) + "\n"
    with _out_lock:
        try:
            sys.stdout.write(line)
            sys.stdout.flush()
        except (BrokenPipeError, ValueError):
            pass


class Service:
    def __init__(self):
        self.running = False
        self.rules = RuleSet()
        self.fw_lock = threading.Lock()
        self.kick = threading.Event()
        self.dns = self.engine = None
        self.threads = []

    def start(self, cmd):
        if self.running:
            raise RuntimeError("Already running")
        system.cleanup()
        iface = system.check_iface(cmd["iface"])
        hotspot = cmd.get("mode", "hotspot") == "hotspot"
        system.save_state({"iface": iface, "hotspot": hotspot})
        try:
            if hotspot:
                emit("status", state="starting", text="Starting the hotspot...")
                system.start_hotspot(iface, cmd["ssid"], cmd["password"], cmd.get("band", "bg"))
            addr, network = system.wait_address(iface)
            self.engine = Engine(network)
            self.engine.set_rules(self.rules)
            state = {"iface": iface, "hotspot": hotspot}
            system.apply_firewall(iface, state)
            system.nft(system.rules_script(self.rules, []))
            self.iface = iface
            self.dns = DnsProxy(self.engine, addr, system.PORT, cmd.get("dns"))
            self.queue = NFQueue(system.QUEUE)
            self.sniff = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
            self.sniff.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)
            self.sniff.bind((iface, 0x0003))
            self.sniff.settimeout(0.5)
            self.running = True
            self.threads = [threading.Thread(target=self._guard, args=(t,), daemon=True)
                            for t in (self._queue_loop, self._sniff_loop, self._cut_loop, self._report_loop)]
            for t in self.threads:
                t.start()
        except Exception:
            self.stop()
            raise
        emit("status", state="running", text=f"Running on {iface} ({addr})", iface=iface, address=addr,
             uplinks=state["ups"])

    def stop(self):
        self.running = False
        self.kick.set()
        for t in self.threads:
            if t is not threading.current_thread():
                t.join(2)
        self.threads = []
        for res in (self.dns, getattr(self, "queue", None), getattr(self, "sniff", None)):
            if res:
                res.close()
        self.dns = self.queue = self.sniff = None
        with self.fw_lock:
            system.cleanup()

    def set_rules(self, cmd):
        rules = RuleSet(cmd["rules"], cmd.get("mode", "block"), cmd.get("stop_bypass", True))
        with self.fw_lock:
            self.rules = rules
            if self.running:
                # Engine first: anything arriving from now on is judged by the new rules.
                cut = self.engine.set_rules(rules)
                system.nft(system.rules_script(rules, cut))
                self._send_resets(cut)
        emit("rules_applied", seq=cmd.get("seq"), count=len(rules.rules), mode=rules.mode)

    def _send_resets(self, cut):
        """Twice: data already on its way can move the connection on after the first one."""
        def work():
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as s:
                for delay in (0, 0.4):
                    time.sleep(delay)
                    for src, sport, dst, dport, seq in self.engine.resets(cut):
                        try:
                            s.sendto(tcp_reset(src, sport, dst, dport, seq), (dst, 0))
                        except OSError:
                            pass
        if cut:
            threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ threads
    def _guard(self, target):
        while self.running:
            try:
                target()
            except Exception as e:
                if self.running:
                    traceback.print_exc()
                    emit("warning", text=f"{target.__name__.strip('_')}: {e}")
                    time.sleep(0.5)

    def _queue_loop(self):
        while self.running:
            for pid, pkt in self.queue.recv():
                refuse = False
                try:
                    refuse = self.engine.inspect(pkt)
                except Exception as e:
                    emit("warning", text=f"Packet inspection error: {e}")
                self.queue.verdict(pid, BLOCK_MARK if refuse else None)
                if refuse:
                    self.kick.set()

    def _sniff_loop(self):
        buf = bytearray(65536)
        view = memoryview(buf)
        while self.running:
            try:
                n, _, _, addr = self.sniff.recvmsg_into([buf])
            except TimeoutError:
                continue
            if addr[1] == 0x0800:
                self.engine.observe(bytes(view[:min(n, 4096)]), n)

    def _cut_loop(self):
        while self.running:
            self.kick.wait(1)
            self.kick.clear()
            with self.fw_lock:
                cut = self.engine.take_blocks()
                if cut and self.running:
                    system.nft(system.cut_script(cut))
                    self._send_resets(cut)

    def _report_loop(self):
        names, tick = {}, 0
        while self.running:
            time.sleep(0.7)
            flows, dns = self.engine.snapshot()
            for i in range(0, len(flows), 500):
                emit("flows", items=flows[i:i + 500])
            if dns:
                emit("dns", items=dns)
            if tick % 4 == 0:
                names = system.leases(self.iface)
                now = time.time()
                with self.engine.lock:
                    seen = dict(self.engine.clients)
                emit("clients", items=[{"ip": ip, "name": names.get(ip, ""), "active": now - seen.get(ip, 0) < 60}
                                       for ip in sorted(set(seen) | set(names))])
            tick += 1


def watchdog():
    """A forked child that undoes everything if the helper is killed outright."""
    r, w = os.pipe()
    if os.fork():
        os.close(r)
        return w
    os.setsid()
    os.close(w)
    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, signal.SIG_IGN)
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    os.read(r, 1)
    system.cleanup()
    os._exit(0)


def main():
    if os.geteuid():
        sys.exit("The helper must run as root")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["LC_ALL"] = "C.UTF-8"
    lock = open("/run/appscope.lock", "w")
    for _ in range(20):
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except OSError:
            time.sleep(0.25)
    else:
        emit("error", text="Another copy of the tool is already running")
        sys.exit(1)
    system.cleanup()
    if "--cleanup" in sys.argv:
        return
    keep = watchdog()                                           # noqa: F841
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    def term(*_):
        raise SystemExit

    signal.signal(signal.SIGTERM, term)
    signal.signal(signal.SIGHUP, term)
    svc = Service()
    emit("ready")
    try:
        for line in sys.stdin:
            try:
                cmd = json.loads(line)
                op = cmd.get("cmd")
                if op == "start":
                    svc.start(cmd)
                elif op == "stop":
                    svc.stop()
                    emit("status", state="stopped", text="Stopped")
                elif op == "rules":
                    svc.set_rules(cmd)
                elif op == "quit":
                    break
            except Exception as e:
                traceback.print_exc()
                emit("error", text=str(e) or type(e).__name__, op=cmd.get("cmd") if isinstance(cmd, dict) else None)
                if not svc.running:
                    emit("status", state="stopped", text="Stopped")
    finally:
        svc.stop()


if __name__ == "__main__":
    main()
