"""Drives the real window against the real helper, with the lab as phone and internet."""
import os
import subprocess
import sys
import tempfile
import time

import run as lab

sys.path.insert(0, lab.ROOT)
tmp = tempfile.mkdtemp()
os.symlink(os.path.join(lab.ROOT, "tests/lab/fake_adb.py"), f"{tmp}/adb")
os.environ.update(QT_QPA_PLATFORM="offscreen", APPSCOPE_MODE="attach", LAB_PHONE=f"{lab.TAG}-phone",
                  FAKE_ADB_LOG=f"{tmp}/log", PATH=f"{tmp}:{os.environ['PATH']}",
                  APPSCOPE_HELPER=f"docker exec -i {lab.TAG}-laptop python3 -I /app/appscope/helper.py")
from PySide6.QtWidgets import QApplication, QMessageBox       # noqa: E402

from appscope import gui                                       # noqa: E402
from appscope.store import REQUIRED, Store                     # noqa: E402

SHOTS = sys.argv[1] if len(sys.argv) > 1 else tmp


def phone(uid, *a, wait=True):
    p = subprocess.Popen(["docker", "exec", "-u", str(uid), f"{lab.TAG}-phone", "python3", "/app/tests/lab/phone.py",
                          *map(str, a)], stdout=subprocess.PIPE, text=True)
    if not wait:
        return p
    while p.poll() is None:
        spin(0.03)
    return p.stdout.read().strip()


def spin(sec):
    end = time.time() + sec
    while time.time() < end:
        QApplication.processEvents()
        time.sleep(0.005)


def until(cond, sec=8):
    end = time.time() + sec
    while time.time() < end:
        spin(0.05)
        if cond():
            return True
    return False


def body():
    QMessageBox.question = lambda *a, **k: QMessageBox.StandardButton.Yes
    lab.ex("laptop", "sh", "-c", f"echo nameserver {lab.SRV} > /etc/resolv.conf")
    before = lab.firewall()
    app = QApplication([])
    app.setStyle("Fusion")
    app.setStyleSheet(gui.STYLE)
    store = Store(":memory:")
    store.set("hotspot", {"iface": "eth0", "ssid": "AppScope", "password": "labpassword", "band": "bg"})
    w = gui.Main(store)
    w.show()
    lab.check("phone detected over adb", until(lambda: w.live.adb and w.adb.third_party == ["com.shop.app"]))
    w.toggle_power()
    lab.check("window starts the helper", until(lambda: w.running and w.acked == w.seq))
    lab.check("phone app is listed to choose", until(lambda: w.c_app.count() == 1 and w.c_app.itemData(0) == "com.shop.app"))
    w.c_app.setCurrentIndex(0)
    w.toggle_session()
    lab.check("capture restarts the app", until(lambda: os.path.exists(f"{tmp}/log") and "monkey" in open(f"{tmp}/log").read()))

    held = [phone(10234, "stream", "api.lab.test", lab.SRV, 60, wait=False),
            phone(10111, "stream", "play.lab.test", lab.SRV, 60, wait=False)]
    for h, p in (("cdn.lab.test", "/b3000000"), ("img.lab.test", "/b900000"), ("ads.lab.test", "/b20000")):
        phone(10234, "get", f"https://{h}{p}")
    phone(10234, "get", "http://web.lab.test/v1/items?page=2")
    phone(10234, "tls", "api.lab.test")
    phone(10234, "dns", "nx.lab.test")
    rows = w.live.rows
    mine, gms = ("com.shop.app", "api.lab.test"), ("com.google.android.gms", "play.lab.test")
    lab.check("app traffic is confirmed by its Android owner", until(lambda: mine in rows and rows[mine].match == "Confirmed"))
    lab.check("another app's traffic is kept separate", until(lambda: gms in rows and rows[gms].match == "Confirmed"))
    lab.check("short connections join the confirmed app", until(lambda: rows[mine].conns >= 2))
    names = lambda: [w.proxy.index(i, 0).data() for i in range(w.proxy.rowCount())]           # noqa: E731
    lab.check("busiest host is first", until(lambda: names() and names()[0] == "cdn.lab.test"), names())
    lab.check("failing DNS name is shown", until(lambda: "nx.lab.test" in names()))
    w.f_confirmed.setChecked(True)
    w.f_app.setCurrentIndex(w.f_app.findData("com.shop.app"))
    lab.check("app filter hides the other app", "api.lab.test" in names() and "play.lab.test" not in names(), names())
    w.f_confirmed.setChecked(False)
    w.f_app.setCurrentIndex(0)

    i = names().index("api.lab.test")
    w.toggle_block(w.proxy.index(i, gui.ACTION))
    lab.check("Block button cuts the open connection", until(lambda: held[0].poll() is not None, 3))
    lab.check("blocked host stays refused", phone(10234, "tls", "api.lab.test", lab.SRV).startswith("fail"))
    lab.check("other hosts keep working", phone(10234, "tls", "cdn.lab.test") == "ok")
    spin(2.2)
    w.table.selectRow(names().index("api.lab.test"))
    spin(0.3)
    w.grab().save(f"{SHOTS}/live.png")
    w.clear_rules()
    until(lambda: w.acked == w.seq)
    lab.check("unblock works again", phone(10234, "tls", "api.lab.test") == "ok")

    w.tabs.setCurrentIndex(1)
    w.toggle_test()
    host = w.test["hosts"][0]["host"]
    until(lambda: w.acked == w.seq)
    lab.check("test starts with no hits", w.count_hits() == 0)
    phone(10234, "tls", host, lab.SRV)
    lab.check("test sees the refused attempt", until(lambda: w.count_hits() > 0))
    spin(1.2)
    w.grab().save(f"{SHOTS}/test.png")
    w.verdict(REQUIRED)
    w.stop_test()
    w.finish_session()
    w.tabs.setCurrentIndex(2)
    w.a_table.selectRow(0)
    spin(0.3)
    w.grab().save(f"{SHOTS}/apps.png")
    lab.check("result is saved", {d["host"]: d["verdict"] for d in store.app_hosts(1)}[host] == REQUIRED)
    w.close()
    held[1].kill()
    time.sleep(0.5)
    lab.check("closing the window restores the firewall", lab.firewall() == before)


lab.main(body)
