import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QMessageBox

from appscope import gui
from appscope.adb import parse_packages, parse_sockets
from appscope.live import CONFIRMED, GUESS, LIKELY, SESSION, Live, tag_for
from appscope.store import NOT_NEEDED, REQUIRED, Store

TCP6 = ("==tcp6\n  sl  local_address remote_address st tx rx tr tm retr uid\n"
        "   0: 0000000000000000FFFF0000322A0A0A:9C40 0000000000000000FFFF000022D8B85D:01BB 01 00000000:00000000 "
        "00:00000000 00000000 10234        0 1 1\n"
        "   1: 0000000000000000FFFF0000322A0A0A:9C41 0000000000000000FFFF000022D8B85D:01BB 06 00000000:00000000 "
        "00:00000000 00000000     0        0 0 1\n")


def flow(i, name="api.shop.com", sport=40000, dst="93.184.216.34", proto="TCP", **kw):
    t = time.time() + 0.5
    return {"id": i, "client": "10.42.0.50", "proto": proto, "sport": sport, "dst": dst, "dport": 443, "name": name,
            "source": "tls", "up": 100, "down": 5000, "first": t, "last": t, "failure": None, "reason": None, "urls": [],
            "ech": False, **kw}


def test_parse_android_sockets():
    assert parse_sockets(TCP6) == [("TCP", 40000, "93.184.216.34", 443, 10234)]
    assert parse_packages("package:com.shop uid:10234\npackage:a.b uid:10001\n")[10234] == ["com.shop"]


def test_ownership_confirmed_then_likely():
    lv = Live()
    lv.adb, lv.foreground = True, "com.other"
    lv.add_flows([flow(1), flow(2, sport=40001)])
    lv.take_dirty()
    assert lv.rows[("com.other", "api.shop.com")].match == GUESS
    lv.set_sockets([("TCP", 40000, "93.184.216.34", 443, "com.shop")])
    lv.take_dirty()
    assert list(lv.rows) == [("com.shop", "api.shop.com")]
    assert lv.flows[1]["match"] == CONFIRMED and lv.flows[2]["match"] == LIKELY


def test_stale_socket_is_not_used():
    lv = Live()
    lv.adb = True
    lv.set_sockets([("TCP", 40000, "93.184.216.34", 443, "com.old")], now=time.time() - 60)
    lv.add_flows([flow(1)])
    assert ("com.old", "api.shop.com") not in lv.rows


def test_session_without_usb_skips_background():
    lv = Live()
    lv.session_app, lv.background = "com.shop", {"mtalk.google.com"}
    lv.add_flows([flow(1), flow(2, "mtalk.google.com", 40002)])
    lv.take_dirty()
    assert lv.rows[("com.shop", "api.shop.com")].match == SESSION and ("", "mtalk.google.com") in lv.rows


def test_flow_renamed_and_dns_joined():
    lv = Live()
    now = time.time() + 1
    lv.add_dns([{"client": "x", "name": "api.shop.com", "status": "ok", "ips": ["93.184.216.34"], "t": now}])
    lv.add_flows([flow(1, None)])
    lv.add_flows([flow(1)])
    lv.take_dirty()
    assert list(lv.rows) == [("", "api.shop.com")] and lv.rows[("", "api.shop.com")].conns == 1


def test_tags():
    assert [tag_for(h) for h in ("ads.doubleclick.net", "api.shop.com", "1.2.3.4", "d1.cloudfront.net")] == \
        ["Ads", "API", "IP only", "CDN"]


@pytest.fixture
def win(monkeypatch):
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    if not app.styleSheet():
        app.setStyleSheet(gui.STYLE)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    w = gui.Main(Store(":memory:"), use_adb=False)
    w.sent = []
    monkeypatch.setattr(w.link, "send", lambda **c: w.sent.append(c))
    w.on_event({"ev": "status", "state": "running", "text": ""})
    w.show()
    yield w
    w.running = False
    w.close()
    w.deleteLater()
    app.sendPostedEvents(None, 52)       # really delete it, or old windows slow later tests


def shown(w):
    return [w.proxy.index(i, gui.HOST).data() for i in range(w.proxy.rowCount())]


def feed(w):
    w.on_event({"ev": "flows", "items": [
        flow(1), flow(2, "cdn.shop.com", 40001, down=900000), flow(3, "bad.shop.com", 40002, down=0, failure="Connection reset"),
        flow(4, None, 40003, "5.6.7.8", "UDP"), flow(5, "web.shop.com", 40004, urls=["GET http://web.shop.com/x"])]})
    w.tick()


def test_gui_sort_filter_block(win):
    feed(win)
    assert shown(win)[0] == "cdn.shop.com" and len(shown(win)) == 5
    win.f_text.setText("5.6.7")
    assert shown(win) == ["5.6.7.8"]
    win.f_text.clear()
    win.f_status.setCurrentText("Failing")
    assert shown(win) == ["bad.shop.com"]
    win.f_status.setCurrentIndex(0)
    win.f_proto.setCurrentText("HTTP (full URL)")
    assert shown(win) == ["web.shop.com"]
    win.f_proto.setCurrentIndex(0)
    win.toggle_block(win.proxy.index(0, gui.ACTION))
    assert win.sent[-1]["rules"] == [{"kind": "host", "value": "cdn.shop.com", "port": None}]
    win.proxy.invalidate()
    i = shown(win).index("cdn.shop.com")
    assert win.proxy.index(i, gui.STATUS).data() == "Blocked"
    win.toggle_block(win.proxy.index(i, gui.ACTION))
    assert win.sent[-1]["rules"] == []
    win.r_text.setText("https://x.shop.com/login")
    win.add_rule_text()
    assert win.sent[-1]["rules"][0]["value"] == "x.shop.com"
    win.r_text.setText("not a host")
    win.add_rule_text()
    assert len(win.rule_list) == 1 and win.banner.isVisible()


def test_gui_ip_block_and_sharing(win):
    feed(win)
    win.table.selectRow(shown(win).index("api.shop.com"))
    assert "other host" in win.d_ips.item(0).text()
    win.block_selected("ip")
    assert win.sent[-1]["rules"] == [{"kind": "ip", "value": "93.184.216.34", "port": None}]


def test_gui_capture_block_test_and_reports(win, tmp_path):
    app_id = win.store.add_app("Shop", "com.shop")
    win.reload_apps()
    win.c_app.setCurrentIndex(0)
    win.rule_list = [gui.parse_rule("keep.me.com")]
    win.toggle_session()
    assert win.session
    feed(win)
    win.toggle_test()
    order = [d["host"] for d in win.test["hosts"]]
    assert order[0] == "cdn.shop.com" and len(order) == 5
    assert [r["value"] for r in win.sent[-1]["rules"]] == ["cdn.shop.com"]     # only the tested host is blocked
    win.verdict(REQUIRED)
    assert [r["value"] for r in win.sent[-1]["rules"]] == [order[1]]
    win.verdict(NOT_NEEDED)
    for _ in range(3):
        win.verdict(None)
    assert win.test is None and [r["value"] for r in win.sent[-1]["rules"]] == ["keep.me.com"]
    win.finish_session()
    s = win.store
    assert {d["host"]: d["verdict"] for d in s.app_hosts(app_id)}["cdn.shop.com"] == REQUIRED
    assert s.export_list(tmp_path / "a.txt", [app_id], (REQUIRED,)) == 1
    s.export_csv(tmp_path / "a.csv", [app_id])
    s.export_xlsx(tmp_path / "a.xlsx", [app_id])
    assert "cdn.shop.com" in (tmp_path / "a.csv").read_text(encoding="utf-8-sig")
    from openpyxl import load_workbook
    assert load_workbook(tmp_path / "a.xlsx").active.max_row == 6


def test_gui_speed_with_many_hosts(win):
    win.on_event({"ev": "flows", "items": [flow(i, f"h{i % 1500}.x{i % 90}.com", 1024 + i) for i in range(12000)]})
    t = time.time()
    win.tick()
    assert time.time() - t < 2.5        # a one-off burst of 1,500 hosts, on a laptop saving battery
    t = time.time()
    win.tick()
    assert time.time() - t < 0.25       # the refresh that runs every second
