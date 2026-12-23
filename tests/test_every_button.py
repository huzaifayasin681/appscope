"""Presses every control in random order, with traffic arriving, and fails on any Python error."""
import random
import sys
import time

import pytest
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QInputDialog, QMessageBox,
                               QPushButton)
from test_app import flow, win  # noqa: F401

from appscope import gui


@pytest.mark.parametrize("seed", range(24))
def test_random_use(win, monkeypatch, tmp_path, seed):
    rnd, errors, n = random.Random(seed), [], [0]
    monkeypatch.setattr(sys, "excepthook", lambda t, e, tb: errors.append(f"{t.__name__}: {e} line {tb.tb_lineno}"))
    monkeypatch.setattr(QDialog, "exec", lambda self: rnd.choice([0, 1]))
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **k: None)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: rnd.choice(
        [QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No]))
    monkeypatch.setattr(QInputDialog, "getText", lambda *a, **k: (rnd.choice(["Shop", "Bank", "", "x'; DROP"]), True))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(tmp_path / rnd.choice(["r", "no/dir/r"])), ""))
    monkeypatch.setattr(win.link, "start", lambda: win.on_event({"ev": "ready"}))
    names = [None, "api.shop.com", "intranet", "we ird.local", "dns.google", "www.google.com", "a.b.com.pk", "cdn.shop.com"]
    end = time.time() + 4
    while time.time() < end:
        n[0] += 1
        act = rnd.randrange(9)
        if act == 0:
            t = time.time()
            win.on_event({"ev": "flows", "items": [flow(rnd.randrange(60), rnd.choice(names), rnd.randrange(1024, 1100),
                          reason=rnd.choice([None, None, "x"]), failure=rnd.choice([None, "Connection reset"]), first=t, last=t)
                          for _ in range(8)]})
        elif act == 1:
            win.on_event({"ev": "dns", "items": [{"client": "x", "name": rnd.choice(names[1:]), "t": time.time(), "ips": ["9.9.9.9"],
                          "status": rnd.choice(["ok", "nxdomain", "timeout", "blocked:x"])}]})
        elif act == 2:
            win.live_sockets([("TCP", rnd.randrange(1024, 1100), "93.184.216.34", 443, rnd.choice(["com.a", "com.b"]))])
        elif act == 3:
            win.on_event({"ev": "status", "state": rnd.choice(["running", "running", "stopped"]), "text": "x"})
        elif act == 4:
            box = rnd.choice(win.findChildren(QComboBox))
            if box.count() and box.isEnabled():
                box.setCurrentIndex(rnd.randrange(box.count()))
        elif act == 5:
            rnd.choice(win.findChildren(QCheckBox)).toggle()
        elif act == 6 and win.proxy.rowCount():
            i = rnd.randrange(win.proxy.rowCount())
            win.table.selectRow(i)
            if rnd.random() < 0.6:
                win.toggle_block(win.proxy.index(i, gui.ACTION))
        elif act == 7:
            win.tick()
        else:
            for b in rnd.sample([b for b in win.findChildren(QPushButton) if b.isEnabled()], 2):
                b.click()
        if win.a_table.rowCount() and rnd.random() < 0.2:
            win.a_table.selectRow(0)
        QApplication.processEvents()
        assert not errors, (n[0], act, errors)
    assert n[0] > 200
