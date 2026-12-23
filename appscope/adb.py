"""Reads which Android app owns each connection, over adb. No root needed on the phone."""
import json
import os
import re
import shutil
import subprocess
import threading
import time

SYSTEM_UIDS = {0: "android (kernel)", 1000: "android (system)", 1001: "android (phone)", 1010: "android (wifi)",
               1013: "android (media)", 1051: "android (dns)", 1073: "android (network)", 2000: "android (shell)"}
PKG = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$")

NAMES = {"com.google.android.gms": "Google Play services", "com.android.vending": "Google Play Store",
         "com.google.android.googlequicksearchbox": "Google", "com.google.android.gm": "Gmail",
         "com.google.android.apps.messaging": "Google Messages", "com.google.android.as": "Android System Intelligence",
         "com.google.android.as.oss": "Private Compute Services", "com.facebook.katana": "Facebook",
         "com.facebook.orca": "Messenger", "com.facebook.lite": "Facebook Lite", "com.whatsapp": "WhatsApp",
         "com.whatsapp.w4b": "WhatsApp Business", "com.instagram.android": "Instagram", "com.instagram.barcelona": "Threads",
         "com.twitter.android": "X (Twitter)", "com.zhiliaoapp.musically": "TikTok", "com.ss.android.ugc.trill": "TikTok",
         "org.telegram.messenger": "Telegram", "com.google.android.youtube": "YouTube", "us.zoom.videomeetings": "Zoom",
         "com.google.android.apps.youtube.music": "YouTube Music", "com.tencent.mm": "WeChat", "com.linkedin.android": "LinkedIn",
         "com.google.android.apps.maps": "Google Maps", "com.ubercab": "Uber", "com.google.android.apps.docs": "Google Drive"}
FILLER = {"com", "org", "net", "io", "co", "pk", "uk", "in", "us", "me", "app", "apps", "android", "google", "mobile", "client",
          "customer", "user", "main", "prod", "release", "free", "lite", "pro", "consumer", "activity", "ui"}


def app_name(pkg):
    """A readable name. adb cannot read an app's real label, so this comes from the package name."""
    if pkg in NAMES or not PKG.match(pkg):
        return NAMES.get(pkg, pkg)
    parts = [p for p in pkg.split(".") if p.lower() not in FILLER]
    if not parts:
        return pkg
    return parts[-1].replace("_", " ").strip().capitalize() or pkg


def find_adb():
    guess = os.path.expanduser("~/Android/Sdk/platform-tools/adb")
    return shutil.which("adb") or (guess if os.path.exists(guess) else None)


def gateways():
    """Addresses that supply this laptop's internet. A phone that owns one is tethering, not being tested."""
    out = subprocess.run(["ip", "-j", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
    return {r["gateway"] for r in json.loads(out or "[]") if r.get("gateway")}


def _addr(text):
    raw, port = text.split(":")
    if len(raw) == 32:
        if raw[:24] not in ("0000000000000000FFFF0000", "0" * 24):
            return None, int(port, 16)
        raw = raw[24:]
    b = bytes.fromhex(raw)
    return ".".join(str(x) for x in reversed(b)), int(port, 16)


def parse_sockets(text):
    """Parse /proc/net/{tcp,tcp6,udp,udp6}. Returns [(proto, local port, remote ip, remote port, uid)]."""
    out, proto = [], "TCP"
    for line in text.splitlines():
        if line.startswith("=="):
            proto = "UDP" if "udp" in line else "TCP"
            continue
        p = line.split()
        if len(p) < 8 or not p[0].endswith(":") or not re.fullmatch(r"[0-9A-Fa-f]+:[0-9A-Fa-f]{4}", p[1]):
            continue
        # A closing TCP socket (TIME_WAIT) no longer has an owner; 0A is a listener.
        if proto == "TCP" and p[3] in ("06", "0A"):
            continue
        _, lport = _addr(p[1].upper())
        rip, rport = _addr(p[2].upper())
        if rip is not None:
            out.append((proto, lport, rip, rport, int(p[7])))
    return out


def parse_packages(text):
    out = {}
    for m in re.finditer(r"^package:(\S+) uid:(\d+)", text, re.M):
        out.setdefault(int(m.group(2)), []).append(m.group(1))
    return out


class Adb:
    LOOP = ("while true; do for f in tcp tcp6 udp udp6; do echo ==$f; cat /proc/net/$f; done; echo ==END; "
            "sleep 0.1; done")

    def __init__(self, on_state, on_sockets, on_foreground):
        self.path = find_adb()
        self.on_state, self.on_sockets, self.on_foreground = on_state, on_sockets, on_foreground
        self.serial, self.uids, self.third_party, self.apps = None, {}, [], []
        self.user_of = {}       # Android user (0, or a private space or work profile) that last showed each app
        self.running, self.proc = True, None
        self.clients = set()    # addresses of the phones on the hotspot
        self.prefer = ""        # the app being captured
        for t in (self._watch, self._foreground):
            threading.Thread(target=t, daemon=True).start()

    def shell(self, *args, timeout=10):
        cmd = [self.path, "-s", self.serial, "shell", *args]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace").stdout

    def addresses(self, serial):
        out = subprocess.run([self.path, "-s", serial, "shell", "ip -o -4 addr show"], capture_output=True, text=True,
                             timeout=10, errors="replace").stdout
        return set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", out))

    def pick(self, serials):
        """The phone under test: the one on the hotspot, never the one that supplies the internet."""
        if not serials:
            return None
        gates, first = gateways(), None
        for s in serials:
            mine = self.addresses(s)
            if mine & gates:
                continue
            if mine & self.clients:
                return s
            first = first or s
        # Keep the current phone when nothing proves that another one is right.
        return self.serial if first and self.serial in serials and not self.addresses(self.serial) & gates else first

    def _devices(self):
        text = subprocess.run([self.path, "devices"], capture_output=True, text=True, timeout=15).stdout
        return [line.split("\t") for line in text.splitlines()[1:] if "\t" in line]

    def app_for(self, uid):
        app = uid % 100000
        pkgs = self.uids.get(app)
        if pkgs:
            return self.prefer if self.prefer in pkgs else min(pkgs, key=len)
        return SYSTEM_UIDS.get(app, f"uid {uid}")

    def _watch(self):
        if not self.path:
            self.on_state("missing", "adb is not installed", {})
            return
        last = None
        while self.running:
            try:
                devs = self._devices()
                ready = [d[0] for d in devs if d[1] == "device"]
                chosen = self.pick(ready)
                state = ("ready" if chosen else "unauthorized" if len(devs) > len(ready) else "tether" if ready else "none")
                if state != last and not chosen:
                    self.serial = None
                    self.on_state(state, {"unauthorized": "Allow USB debugging on the phone screen",
                                          "tether": "This phone supplies the internet. Connect the test phone too",
                                          "none": "No phone on USB"}[state], {})
                last = state
                if chosen:
                    self.serial = chosen
                    self.load_packages()
                    self.on_state("ready", self.shell("getprop", "ro.product.model").strip() or "Phone", self.settings())
                    self._stream()
                    last = None
            except (OSError, ValueError, subprocess.SubprocessError):
                last = None
            time.sleep(2)

    def load_packages(self):
        self.uids = parse_packages(self.shell("pm", "list", "packages", "-U", timeout=20))
        self.third_party = sorted(p for v in parse_packages(
            self.shell("pm", "list", "packages", "-U", "-3", timeout=20)).values() for p in v)
        # Chrome, YouTube and others are system apps, so also take everything that has a launcher icon.
        icons = self.shell("cmd", "package", "query-activities", "--brief", "-a", "android.intent.action.MAIN",
                           "-c", "android.intent.category.LAUNCHER", timeout=20)
        self.apps = sorted(set(self.third_party) | set(re.findall(r"^\s*([\w.]+)/[\w.$]+\s*$", icons, re.M)))

    def settings(self):
        """Phone settings that would spoil a capture."""
        get = lambda k: self.shell("settings", "get", "global", k).strip()      # noqa: E731
        return {"mobile_data": get("mobile_data"), "private_dns": get("private_dns_mode")}

    def _stream(self):
        self.proc = subprocess.Popen([self.path, "-s", self.serial, "shell", self.LOOP], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, errors="replace")
        buf, denied = [], False
        for line in self.proc.stdout:
            if not self.running:
                break
            if line.startswith("==END"):
                self.on_sockets([(pr, lp, ip, rp, self.app_for(uid))
                                 for pr, lp, ip, rp, uid in parse_sockets("".join(buf))])
                buf = []
            else:
                buf.append(line)
                if "Permission denied" in line and not denied:
                    denied = True
                    self.on_state("limited", "This phone hides connection owners from adb", {})
        self.proc.kill()
        self.proc.wait()

    def _recheck(self):
        """Move to another phone when it turns out to be the one under test."""
        now = self.serial
        if now and self.pick([d[0] for d in self._devices() if d[1] == "device"]) != now and self.proc:
            self.proc.kill()    # ends _stream, and _watch then picks again

    def _foreground(self):
        turn = 0
        while self.running:
            time.sleep(1)
            if not self.serial:
                continue
            turn += 1
            try:
                if turn % 5 == 0:
                    self._recheck()
                m = re.search(r"ResumedActivity.*? u(\d+) ([\w.]+)/", self.shell(
                    "dumpsys activity activities | grep -E 'ResumedActivity' | head -n 3"))
                if m:
                    self.user_of[m.group(2)] = m.group(1)
                self.on_foreground(m.group(2) if m else "")
            except (OSError, ValueError, subprocess.SubprocessError):
                pass

    def restart_app(self, pkg):
        """Fresh start, so the app cannot reuse old connections or cached lookups."""
        if not (self.serial and PKG.match(pkg)):
            return False

        user = self.user_of.get(pkg, "0")

        def work():
            try:
                self.shell("am", "force-stop", pkg)
                time.sleep(0.7)
                if user != "0":     # monkey can only open the main user's copy
                    out = self.shell("cmd", "package", "resolve-activity", "--user", user, "--brief", "-c",
                                     "android.intent.category.LAUNCHER", pkg).split()
                    if out and re.fullmatch(r"[\w.]+/[\w.]+", out[-1]):
                        self.shell("am", "start", "--user", user, "-n", out[-1])
                        return
                self.shell("monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
            except (OSError, subprocess.SubprocessError):
                pass
        threading.Thread(target=work, daemon=True).start()
        return True

    def close(self):
        self.running = False
        if self.proc:
            self.proc.kill()
