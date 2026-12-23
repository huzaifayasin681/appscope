"""One test per bug found in review, so none of them can come back."""
import time

import pytest
from test_app import feed, flow, shown, win  # noqa: F401
from test_core import PHONE, SRV, TCP, client_hello, eng, ip  # noqa: F401

from appscope import gui
from appscope.adb import Adb
from appscope.live import Live
from appscope.rules import RuleSet, make_rule, parse_rule
from appscope.store import Store


@pytest.mark.parametrize("text,value", [("https://medium.com/@user/post", "medium.com"),
                                        ("https://user:pw@site.com/x", "site.com"), ("http://1.2.3.4/24", "1.2.3.4")])
def test_url_with_at_sign_or_ip_path(text, value):
    assert parse_rule(text).value == value


def test_single_label_host_can_be_blocked(win):
    win.on_event({"ev": "flows", "items": [flow(1, "intranet")]})
    win.tick()
    win.toggle_block(win.proxy.index(0, gui.ACTION))
    assert win.sent[-1]["rules"][0]["value"] == "intranet"


def test_odd_dns_name_does_not_crash_block(win):
    win.on_event({"ev": "dns", "items": [{"client": "x", "name": "living room._cast.local", "status": "nxdomain",
                                          "ips": [], "t": time.time() + 1}]})
    win.tick()
    win.toggle_block(win.proxy.index(0, gui.ACTION))
    assert win.banner.isVisible()


def test_allow_only_block_button_removes_from_list(win):
    feed(win)
    win.rule_list = [make_rule("host", "cdn.shop.com"), make_rule("host", "api.shop.com")]
    win.r_mode.setCurrentIndex(1)
    win.tick()
    win.toggle_block(win.proxy.index(shown(win).index("cdn.shop.com"), gui.ACTION))
    assert [r["value"] for r in win.sent[-1]["rules"]] == ["api.shop.com"]


def test_allow_only_side_button_says_allow(win):
    feed(win)
    win.r_mode.setCurrentIndex(1)
    win.table.selectRow(0)
    win.show_detail()
    assert "Allow" in win.d_host.text() and "Allow" in win.d_block_ip.text()


def test_status_filter_follows_a_new_block(win):
    feed(win)
    win.f_status.setCurrentText("Blocked")
    assert shown(win) == []
    win.add_rules([make_rule("host", "api.shop.com")])
    assert shown(win) == ["api.shop.com"]


def test_selection_survives_app_change(win):
    feed(win)
    win.table.selectRow(shown(win).index("cdn.shop.com"))
    win.live.set_sockets([("TCP", 40000, "93.184.216.34", 443, "com.shop")])
    win.tick()
    assert [r.host for r in win.selected()] == ["cdn.shop.com"]


def test_phone_settings_check_does_not_turn_detection_back_on(win):
    class FakeAdb:
        serial, third_party, apps = "X", [], []

        def settings(self):
            return {"mobile_data": "1", "private_dns": "off"}

        def close(self):
            pass
    win.adb = FakeAdb()
    win.on_adb("limited", "This phone hides connection owners from adb", {})
    win._check_phone()
    assert win.live.adb is False and "hides" in win.l_adb.text() and "Mobile data" in win.banner.text()


def test_cutting_an_idle_connection_is_not_an_attempt(eng):
    eng.observe(ip(TCP, PHONE, SRV, 4000, 443, flags=2), 40)
    eng.inspect(ip(TCP, PHONE, SRV, 4000, 443, client_hello("api.example.com")))
    before = eng.snapshot()[0][0]["last"]
    eng.clock.t += 5
    eng.set_rules(RuleSet([make_rule("host", "api.example.com")]))
    eng.observe(ip(TCP, SRV, PHONE, 443, 4000, flags=4), 40)       # the reset this tool sends
    assert eng.snapshot()[0][0]["last"] == before


def test_hits_count_only_new_attempts(win):
    win.store.add_app("Shop")
    win.reload_apps()
    win.c_app.setCurrentIndex(0)
    win.toggle_session()
    feed(win)
    win.toggle_test()
    host = win.test["hosts"][0]["host"]
    now = time.time()
    win.live.add_flows([flow(50, host, 41000, reason=host, first=now - 20, last=now + 5)])
    assert win.count_hits() == 0
    win.live.add_flows([flow(51, host, 41001, reason=host, first=now + 1, last=now + 5)])
    assert win.count_hits() == 1


def test_shared_uid_uses_the_chosen_app():
    a = Adb.__new__(Adb)
    a.uids, a.prefer = {10234: ["com.shop", "com.shop.lite"]}, "com.shop.lite"
    assert a.app_for(10234) == "com.shop.lite"


def test_app_added_by_hand_gets_its_package_later():
    s = Store(":memory:")
    one = s.add_app("com.shop")
    assert s.add_app("com.shop", "com.shop") == one and s.app(one)["package"] == "com.shop"


def test_new_connection_on_reused_port_is_a_new_flow(eng):
    eng.observe(ip(TCP, PHONE, SRV, 4000, 443, flags=2), 40)
    eng.observe(ip(TCP, SRV, PHONE, 443, 4000, flags=18), 40)
    eng.clock.t += 60
    eng.observe(ip(TCP, PHONE, SRV, 4000, 443, flags=2), 40)
    assert len({f["id"] for f in eng.snapshot()[0]}) == 1 and eng.next_id == 3


def test_socket_updates_stay_fast():
    lv = Live()
    lv.adb = True
    lv.add_flows([flow(i, f"h{i % 300}.com", i % 60000) for i in range(12000)])
    socks = [("TCP", 60000 + i, "1.1.1.1", 443, "com.x") for i in range(200)]
    t = time.time()
    for _ in range(10):
        lv.set_sockets(socks)
    assert time.time() - t < 0.3      # ten updates arrive per second


def test_block_click_on_a_row_that_was_just_cleared(win):
    feed(win)
    win.live.reset()
    win.toggle_block(win.proxy.index(0, gui.ACTION))
    win.block_selected("host")


def test_phone_label_clears_on_stop(win):
    win.on_event({"ev": "clients", "items": [{"ip": "10.42.0.50", "name": "Pixel", "active": True}]})
    win.on_event({"ev": "status", "state": "stopped", "text": "Stopped"})
    assert "Pixel" not in win.l_phone.text()


# ------------------------------------------------ two phones on USB
def picker(monkeypatch, phones, clients=(), serial=None):
    from appscope import adb
    monkeypatch.setattr(adb, "gateways", lambda: {"192.0.2.1"})
    a = Adb.__new__(Adb)
    a.serial, a.clients = serial, set(clients)
    a.addresses = lambda s: phones[s]
    return a.pick(list(phones))


TETHER, OTHER, TEST = {"198.51.100.7", "192.0.2.1"}, {"198.51.100.8"}, {"10.42.0.7"}


def test_tethering_phone_is_never_the_test_phone(monkeypatch):
    assert picker(monkeypatch, {"A": TETHER}) is None
    assert picker(monkeypatch, {"A": TETHER, "B": TEST}) == "B"
    assert picker(monkeypatch, {"A": TETHER, "B": set()}, serial="A") == "B"


def test_phone_on_the_hotspot_is_preferred(monkeypatch):
    assert picker(monkeypatch, {"A": OTHER, "B": TEST}, ["10.42.0.7"], serial="A") == "B"
    assert picker(monkeypatch, {"A": OTHER, "B": set()}, serial="B") == "B"     # no proof: no jumping about
    assert picker(monkeypatch, {}) is None


def test_wifi_off_is_explained(monkeypatch):
    from appscope import system
    monkeypatch.setattr(system, "run", lambda *a, **k: "disabled\n")
    with pytest.raises(RuntimeError, match="Wi-Fi is off"):
        system.start_hotspot("wlan0", "AppScope", "password1", "bg")


# ------------------------------------------------ window size
@pytest.mark.parametrize("size", [(860, 520), (1024, 600), (1300, 700), (1920, 1040)])
def test_window_fits(win, size):
    from PySide6.QtWidgets import QApplication, QPushButton
    feed(win)
    win.on_adb("ready", "Infinix X6853", {"mobile_data": "1"})
    win.table.selectRow(0)
    win.resize(*size)
    for tab in range(win.tabs.count()):
        win.tabs.setCurrentIndex(tab)
        for _ in range(4):
            QApplication.processEvents()
        assert win.size().toTuple() == size
        for b in win.findChildren(QPushButton):
            if b.isVisible():
                right = b.mapTo(win, b.rect().topRight()).x()
                assert b.width() >= b.minimumSizeHint().width() and right < size[0], b.text()
    win.tabs.setCurrentIndex(0)
    QApplication.processEvents()
    assert win.table.columnWidth(gui.HOST) >= 200 and not win.table.isColumnHidden(gui.ACTION)
    assert win.table.horizontalScrollBar().maximum() == 0
    assert win.table.isColumnHidden(gui.PORTS) == (size[0] < 1500)


def test_window_size_is_remembered(win):
    win.showNormal()
    win.resize(1000, 600)
    win.close()
    assert win.store.get("window") == {"w": 1000, "h": 600, "max": False}


# ------------------------------------------------ choosing the app
class PhoneAdb:
    serial, apps, prefer = "X", ["com.whatsapp", "com.acme.rider.app", "com.other.rider"], ""
    started = None

    def restart_app(self, pkg):
        self.started = pkg
        return True

    def settings(self):
        return {}

    def close(self):
        pass


def test_phone_apps_fill_the_app_box(win):
    win.adb = PhoneAdb()
    win.on_adb("ready", "Pixel 9", {})
    assert [win.c_app.itemText(i) for i in range(win.c_app.count())] == [
        "Rider  (com.acme.rider.app)", "Rider  (com.other.rider)", "WhatsApp  (com.whatsapp)"]
    win.toggle_session()
    assert not win.session and not win.store.apps()             # nothing chosen: nothing started or saved
    win.c_app.setCurrentIndex(2)
    win.toggle_session()
    assert win.session and win.live.session_app == "com.whatsapp" and win.adb.started == "com.whatsapp"
    assert [(a["name"], a["package"]) for a in win.store.apps()] == [("WhatsApp", "com.whatsapp")]
    win.toggle_session()
    assert win.c_app.currentText() == "WhatsApp"                 # still chosen for the block test
    win.c_app.setEditText("no such app")
    win.toggle_session()
    assert not win.session


def test_same_readable_name_stays_two_apps(win):
    a, b = win.store.add_app("Rider", "com.acme.rider.app"), win.store.add_app("Rider", "com.other.rider")
    assert a != b and win.store.app(b)["package"] == "com.other.rider" and win.store.add_app("Rider", "com.other.rider") == b


def test_restart_opens_the_private_space_copy():
    a, calls = Adb.__new__(Adb), []
    a.serial, a.user_of = "X", {"com.whatsapp": "10"}
    a.shell = lambda *c, **k: calls.append(c) or ("priority=0\ncom.whatsapp/.Main\n" if "resolve-activity" in c else "")
    a.restart_app("com.whatsapp")
    end = time.time() + 4
    while time.time() < end and len(calls) < 3:
        time.sleep(0.05)
    assert calls[-1] == ("am", "start", "--user", "10", "-n", "com.whatsapp/.Main")
