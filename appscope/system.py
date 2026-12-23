"""Root-side system changes: hotspot, firewall and their complete undo."""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import uuid

from .engine import BLOCK_MARK
from .rules import DOH_IPS, RuleSet

STATE = "/run/appscope.json"
KEYFILE = "/run/NetworkManager/system-connections/appscope-hotspot.nmconnection"
CON = "appscope-hotspot"
PORT = 5300
QUEUE = 5300
ACCT = "/proc/sys/net/netfilter/nf_conntrack_acct"
FORWARD = "/proc/sys/net/ipv4/ip_forward"
VIRTUAL = re.compile(r"^(lo|docker|br-|veth|virbr|vnet|ovs|lxd|lxc)")


def run(*cmd, check=True, stdin=None, timeout=40):
    p = subprocess.run(cmd, input=stdin, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError((p.stderr or p.stdout).strip() or f"{cmd[0]} failed")
    return p.stdout


def check_iface(name):
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,15}", name or "") or not os.path.exists(f"/sys/class/net/{name}"):
        raise RuntimeError(f"Network interface not found: {name}")
    return name


def read(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except OSError:
        return None


def write(path, value):
    if read(path) == value:
        return True
    try:
        with open(path, "w") as fh:
            fh.write(value)
        return True
    except OSError:
        return False


def uplinks(hot):
    names = set()
    for r in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all") or "[]"):
        dev = r.get("dev", "")
        if r.get("type") not in ("local", "broadcast") and dev != hot and not VIRTUAL.match(dev) \
                and "linkdown" not in r.get("flags", []):
            names.add(dev)
    return sorted(names)


def default_devices():
    return [r.get("dev") for r in json.loads(run("ip", "-j", "-4", "route", "show", "default") or "[]")]


def address(iface):
    for link in json.loads(run("ip", "-j", "-4", "addr", "show", "dev", iface) or "[]"):
        for a in link.get("addr_info", []):
            if a.get("scope") == "global":
                return a["local"], str(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network)
    return None


# ---------------------------------------------------------------- hotspot
def _escape(v):
    v = v.replace("\\", "\\\\")
    return "\\s" + v[1:] if v.startswith(" ") else v


def start_hotspot(iface, ssid, password, band):
    if not 1 <= len(ssid.encode()) <= 32 or not ssid.isprintable():
        raise RuntimeError("Hotspot name must be 1 to 32 characters")
    if not re.fullmatch(r"[\x20-\x7e]{8,63}", password):
        raise RuntimeError("Hotspot password must be 8 to 63 plain characters")
    if run("nmcli", "radio", "wifi", check=False).strip() == "disabled":
        raise RuntimeError("Wi-Fi is off on this laptop. Turn off Airplane mode and turn on Wi-Fi, then start again.")
    others = [d for d in default_devices() if d and d != iface]
    if not others:
        raise RuntimeError(f"The laptop has no internet except through {iface}, which the hotspot needs. "
                           "Plug in the Ethernet cable or a USB-tethered phone, check that it has internet, then start again.")
    text = (f"[connection]\nid={CON}\nuuid={uuid.uuid4()}\ntype=wifi\ninterface-name={iface}\n"
            f"autoconnect=false\n\n[wifi]\nmode=ap\nband={'a' if band == 'a' else 'bg'}\nssid={_ssid(ssid)}\n\n"
            f"[wifi-security]\nkey-mgmt=wpa-psk\nproto=rsn\npairwise=ccmp\ngroup=ccmp\npsk={_escape(password)}\n\n"
            "[ipv4]\nmethod=shared\n\n[ipv6]\nmethod=disabled\n")
    os.makedirs(os.path.dirname(KEYFILE), exist_ok=True)
    fd = os.open(KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    run("nmcli", "connection", "load", KEYFILE)
    run("nmcli", "--wait", "30", "connection", "up", CON)


def _ssid(ssid):
    # Byte list form is safe for every character.
    return "".join(f"{b};" for b in ssid.encode())


def wait_address(iface, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        got = address(iface)
        if got:
            return got
        time.sleep(0.3)
    raise RuntimeError(f"{iface} did not get an address")


def leases(iface):
    out = {}
    for line in (read(f"/var/lib/NetworkManager/dnsmasq-{iface}.leases") or "").splitlines():
        p = line.split()
        if len(p) >= 4:
            out[p[2]] = "" if p[3] == "*" else p[3]
    return out


# ---------------------------------------------------------------- firewall
def base_ruleset(h):
    return f"""
table inet appscope
delete table inet appscope
table inet appscope {{
  set cut {{ type ipv4_addr . inet_proto . inet_service . inet_service; flags timeout; timeout 1h; size 65535; }}
  chain refuse {{
    meta l4proto tcp reject with tcp reset
    reject with icmpx type port-unreachable
  }}
  chain ipblock {{ }}
  chain dns {{
    type nat hook prerouting priority -105; policy accept;
    iifname "{h}" meta nfproto ipv4 udp dport 53 redirect to :{PORT}
    iifname "{h}" meta nfproto ipv4 tcp dport 53 redirect to :{PORT}
  }}
  chain inspect {{
    type filter hook forward priority -20; policy accept;
    iifname "{h}" meta nfproto ipv6 jump refuse
    oifname "{h}" ip saddr . meta l4proto . th sport . th dport @cut drop
    iifname != "{h}" accept
    ip daddr . meta l4proto . th dport . th sport @cut jump refuse
    jump ipblock
    meta l4proto {{ tcp, udp }} ct original packets < 24 queue flags bypass to {QUEUE}
  }}
  chain verdict {{
    type filter hook forward priority -15; policy accept;
    iifname "{h}" meta mark {BLOCK_MARK:#x} jump refuse
  }}
}}
"""


def nft(script):
    run("nft", "-f", "-", stdin=script)


def rules_script(rules: RuleSet, cut):
    """Address rules live in the kernel; names are decided in the packet queue."""
    out = ["flush chain inet appscope ipblock", "flush set inet appscope cut"]
    add = "add rule inet appscope ipblock "
    if rules.stop_bypass:
        out.append(add + "meta l4proto { tcp, udp } th dport 853 jump refuse")
        out.append(add + f"ip daddr {{ {', '.join(DOH_IPS)} }} meta l4proto {{ tcp, udp }} th dport 443 jump refuse")
    if rules.mode == "block":
        for r in rules.rules:
            if r.kind == "ip":
                port = f"meta l4proto {{ tcp, udp }} th dport {r.port} " if r.port else ""
                out.append(add + f"ip daddr {r.value} {port}jump refuse")
    return "\n".join(out) + "\n" + cut_script(cut)


def cut_script(cut):
    items = sorted({f"{d} . {'tcp' if p == 6 else 'udp'} . {dp} . {sp}" for d, p, dp, sp in cut})
    return "".join(f"add element inet appscope cut {{ {', '.join(items[i:i + 500])} }}\n"
                   for i in range(0, len(items), 500))


def _ipt_rules(h, ups):
    tag = ["-m", "comment", "--comment", "appscope"]
    rules = [("INPUT", ["-i", h, "-p", "udp", "-m", "multiport", "--dports", f"67,{PORT}"]),
             ("INPUT", ["-i", h, "-p", "tcp", "--dport", str(PORT)])]
    for up in ups:
        rules.append(("FORWARD", ["-i", h, "-o", up]))
        rules.append(("FORWARD", ["-i", up, "-o", h, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"]))
    return [(chain, spec + tag + ["-j", "ACCEPT"]) for chain, spec in rules]


def apply_firewall(h, state):
    state["ups"] = uplinks(h)
    state["acct"], state["forward"] = read(ACCT), read(FORWARD)
    save_state(state)
    nft(base_ruleset(h))
    if shutil.which("iptables"):    # get past Docker's and ufw's default drop
        for chain, spec in _ipt_rules(h, state["ups"]):
            run("iptables", "-w", "-I", chain, "1", *spec)
    if not write(ACCT, "1"):
        raise RuntimeError("Could not turn on connection accounting")
    write(FORWARD, "1")


# ---------------------------------------------------------------- undo
def save_state(state):
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(state, fh)


def cleanup():
    """Undo everything recorded in the state file. Safe to call repeatedly."""
    try:
        with open(STATE) as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        return False
    h = state["iface"]
    run("nft", "delete", "table", "inet", "appscope", check=False)
    if shutil.which("iptables"):
        for chain, spec in _ipt_rules(h, state.get("ups", [])):
            for _ in range(5):
                if subprocess.run(["iptables", "-w", "-D", chain, *spec], capture_output=True).returncode:
                    break
    if state.get("hotspot"):
        run("nmcli", "connection", "down", CON, check=False)
        run("nmcli", "connection", "delete", CON, check=False)
        if os.path.exists(KEYFILE):
            os.unlink(KEYFILE)
    if state.get("acct") is not None:
        write(ACCT, state["acct"])
    if state.get("forward") is not None:
        write(FORWARD, state["forward"])
    os.unlink(STATE)
    return True
