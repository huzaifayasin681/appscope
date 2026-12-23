"""AppScope desktop window."""
import json
import os
import secrets
import sys
import time

from PySide6.QtCore import (
    QAbstractTableModel, QEvent, QItemSelectionModel, QModelIndex, QObject, QProcess, QRect, QSize, QSortFilterProxyModel, Qt,
    QTimer, Signal)
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QCompleter, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QFrame,
    QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLayout, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSplitter, QStyledItemDelegate, QTableView, QTableWidget,
    QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

from .adb import Adb, app_name
from .live import CONFIRMED, IP, LIKELY, RANK, SESSION, TAGS, Live
from .rules import RuleSet, base_domain, make_rule, parse_rule
from .store import NOT_NEEDED, OPTIONAL, REQUIRED, Store

HELPER = os.path.join(os.path.dirname(os.path.realpath(__file__)), "helper.py")
C = {"bg": "#14181f", "panel": "#1b212b", "line": "#2c3543", "text": "#e3e8ef", "dim": "#8d99ab", "accent": "#4c9be8",
     "ok": "#4fb286", "warn": "#e0a33e", "bad": "#e0605e"}
STYLE = f"""
* {{ font-size: 13px; color: {C['text']}; }}
QMainWindow, QDialog, QWidget {{ background: {C['bg']}; }}
QLabel {{ background: transparent; }}
QFrame#panel {{ background: {C['panel']}; border: 1px solid {C['line']}; border-radius: 8px; }}
QFrame#panel QWidget {{ background: {C['panel']}; }}
QLineEdit, QComboBox, QPlainTextEdit, QListWidget {{ background: {C['bg']}; border: 1px solid {C['line']};
  border-radius: 5px; padding: 5px; }}
QFrame#panel QLineEdit, QFrame#panel QComboBox, QFrame#panel QPlainTextEdit, QFrame#panel QListWidget {{ background: {C['bg']}; }}
QLineEdit:focus, QComboBox:focus {{ border-color: {C['accent']}; }}
QComboBox QAbstractItemView {{ background: {C['panel']}; selection-background-color: {C['line']}; }}
QPushButton, QFrame#panel QPushButton {{ background: {C['line']}; border: 1px solid #3a4557; border-radius: 5px; padding: 6px 12px; }}
QPushButton:hover {{ border-color: {C['accent']}; }}
QPushButton:disabled {{ color: #5b6677; }}
QPushButton#primary, QFrame#panel QPushButton#primary {{ background: #2b6cb0; border-color: #2b6cb0; font-weight: 600; }}
QPushButton#danger, QFrame#panel QPushButton#danger {{ background: #7a2e2d; border-color: #7a2e2d; }}
QPushButton#good, QFrame#panel QPushButton#good {{ background: #2a6a4d; border-color: #2a6a4d; }}
QTableView, QTableWidget {{ background: {C['panel']}; alternate-background-color: #1f2631; border: 1px solid {C['line']};
  gridline-color: transparent; selection-background-color: #2b3f58; }}
QHeaderView::section {{ background: {C['bg']}; color: {C['dim']}; border: none; border-bottom: 1px solid {C['line']}; padding: 6px; }}
QTabBar::tab {{ background: transparent; color: {C['dim']}; padding: 7px 16px; }}
QTabBar::tab:selected {{ color: {C['text']}; border-bottom: 2px solid {C['accent']}; }}
QTabWidget::pane {{ border: none; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 0; }}
QScrollBar::handle {{ background: #3a4557; border-radius: 4px; min-height: 28px; min-width: 28px; margin: 1px; }}
QScrollBar::handle:hover {{ background: #5b6b82; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QMenu {{ background: {C['panel']}; border: 1px solid {C['line']}; }} QMenu::item:selected {{ background: {C['line']}; }}
QToolTip {{ background: {C['panel']}; color: {C['text']}; border: 1px solid {C['line']}; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid #5b6b82; border-radius: 3px; background: {C['bg']}; }}
QCheckBox::indicator:checked {{ background: {C['accent']}; border-color: {C['accent']}; }}
QProgressBar {{ background: {C['bg']}; border: 1px solid {C['line']}; border-radius: 5px; text-align: center; height: 16px; }}
QProgressBar::chunk {{ background: {C['accent']}; border-radius: 4px; }}
"""


def size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def ago(t):
    s = max(0, time.time() - t)
    return "now" if s < 3 else f"{s:.0f} s ago" if s < 60 else f"{s / 60:.0f} min ago" if s < 3600 else f"{s / 3600:.1f} h ago"


class Flow(QLayout):
    """A row that wraps when the window is narrow. Spare width goes to the widgets that can use it."""
    GAP = 8

    def __init__(self, *widgets):
        super().__init__()
        self.cells = []
        self.setContentsMargins(0, 0, 0, 0)
        for w in widgets:
            self.addWidget(w)

    def addItem(self, item):
        self.cells.append(item)

    def count(self):
        return len(self.cells)

    def itemAt(self, i):
        return self.cells[i] if 0 <= i < len(self.cells) else None

    def takeAt(self, i):
        return self.cells.pop(i) if 0 <= i < len(self.cells) else None

    def expandingDirections(self):
        return Qt.Orientation.Horizontal

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._place(QRect(0, 0, width, 0), False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        m = self.contentsMargins()
        sizes = [c.minimumSize() for c in self.cells if not c.isEmpty()]
        return QSize(max((x.width() for x in sizes), default=0) + m.left() + m.right(),
                     max((x.height() for x in sizes), default=0) + m.top() + m.bottom())

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._place(rect, True)

    def _place(self, rect, move):
        m = self.contentsMargins()
        x0, y, width = rect.x() + m.left(), rect.y() + m.top(), rect.width() - m.left() - m.right()
        rows, used = [[]], 0
        for c in self.cells:
            if c.isEmpty():
                continue
            w = min(c.sizeHint().width(), max(width, 1))
            if rows[-1] and used + self.GAP + w > width:
                rows.append([])
                used = 0
            used += w + (self.GAP if rows[-1] else 0)
            rows[-1].append([c, w])
        for row in rows:
            high = max((c.sizeHint().height() for c, _ in row), default=0)
            grow = [cell for cell in row if cell[0].expandingDirections() & Qt.Orientation.Horizontal]
            spare = width - sum(w for _, w in row) - self.GAP * (len(row) - 1)
            for cell in grow:
                cell[1] += max(spare, 0) // len(grow)
            x = x0
            for c, w in row:
                if move:
                    h = min(high, c.sizeHint().height())
                    c.setGeometry(QRect(x, y + (high - h) // 2, w, h))
                x += w + self.GAP
            y += high + self.GAP
        return y - self.GAP - rect.y() + m.bottom()


class FitColumns(QObject):
    """Keeps the first column readable: hides the least important columns while the table is narrow."""

    def __init__(self, table, widths, least, drop):
        super().__init__(table)
        self.table, self.widths, self.least, self.drop = table, dict(enumerate(widths)), least, drop
        for i, w in self.widths.items():
            table.setColumnWidth(i, w)
        table.horizontalHeader().setMinimumSectionSize(40)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        table.viewport().installEventFilter(self)

    def eventFilter(self, _, e):
        if e.type() == QEvent.Type.Resize:
            self.fit()
        return False

    def fit(self):
        for i in self.widths:       # remember widths that the user has dragged
            if i and not self.table.isColumnHidden(i):
                self.widths[i] = self.table.columnWidth(i)
        need = self.least + sum(w for i, w in self.widths.items() if i)
        hide = set()
        for i in self.drop:
            if need <= self.table.viewport().width():
                break
            hide.add(i)
            need -= self.widths[i]
        for i in self.drop:
            if self.table.isColumnHidden(i) != (i in hide):
                self.table.setColumnHidden(i, i in hide)


def scrolled(widget):
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(widget)
    return area


def button(text, slot, kind=None, tip=None):
    b = QPushButton(text)
    b.clicked.connect(lambda *_: slot())
    if kind:
        b.setObjectName(kind)
    if tip:
        b.setToolTip(tip)
    return b


def panel(layout):
    f = QFrame()
    f.setObjectName("panel")
    f.setLayout(layout)
    return f


def dim(text=""):
    label = QLabel(text)
    label.setStyleSheet(f"color:{C['dim']}")
    label.setWordWrap(True)
    return label


# ---------------------------------------------------------------- root helper link
class HelperLink(QObject):
    event = Signal(dict)
    ended = Signal(str)

    def __init__(self):
        super().__init__()
        self.proc, self.buf, self.err, self.ready = None, b"", "", False

    def start(self):
        if self.proc:
            return
        cmd = os.environ.get("APPSCOPE_HELPER", "").split() or ["pkexec", HELPER]
        self.buf, self.err, self.ready = b"", "", False
        self.proc = QProcess(self)
        self.proc.readyReadStandardOutput.connect(self._read)
        self.proc.readyReadStandardError.connect(self._read_err)
        self.proc.finished.connect(self._done)
        self.proc.errorOccurred.connect(lambda e: self._done(127) if e == QProcess.ProcessError.FailedToStart else None)
        self.proc.start(cmd[0], cmd[1:])

    def send(self, **cmd):
        if self.proc:
            self.proc.write((json.dumps(cmd) + "\n").encode())

    def _read(self):
        self.buf += bytes(self.proc.readAllStandardOutput())
        *lines, self.buf = self.buf.split(b"\n")
        for line in lines:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            self.ready = True
            self.event.emit(ev)

    def _read_err(self):
        self.err = (self.err + bytes(self.proc.readAllStandardError()).decode(errors="replace"))[-4000:]

    def _done(self, code, *_):
        if not self.proc:
            return
        self.proc = None
        self.ended.emit("Administrator permission was not given" if code in (126, 127) else self.err.strip()[-500:])

    def close(self):
        if self.proc:
            p = self.proc
            self.send(cmd="quit")
            p.waitForBytesWritten(1000)
            p.closeWriteChannel()
            # Before "ready" it is only the password prompt, which has nothing to undo.
            p.waitForFinished(15000 if self.ready else 500)


class AdbSignals(QObject):
    state = Signal(str, str, dict)
    sockets = Signal(list)
    foreground = Signal(str)
    settings = Signal(dict)


# ---------------------------------------------------------------- live table
HOST, APP, MATCH, TYPE, STATUS, DOWN, UP, CONNS, LAST, IPS, PORTS, ACTION = range(12)
HEAD = ["Host / URL", "App", "Match", "Type", "Status", "Down", "Up", "Conns", "Last seen", "IP address", "Port", ""]
STATUS_COLOR = {"OK": C["ok"], "Blocked": C["bad"], "Failing": C["warn"], "Some fail": C["warn"], "DNS only": C["dim"]}


class LiveModel(QAbstractTableModel):
    def __init__(self, win):
        super().__init__()
        self.win, self.keys, self.index_of, self.status, self.sort = win, [], {}, {}, {}

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.keys)

    def columnCount(self, parent=QModelIndex()):
        return len(HEAD)

    def headerData(self, i, o, role):
        if o == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return HEAD[i]

    def row(self, i):
        return self.win.live.rows.get(self.keys[i])

    def sync(self):
        rows = self.win.live.rows
        self.status = {k: r.status(self.win.ruleset) for k, r in rows.items()}
        name = self.win.app_label
        self.sort = {k: (r.host, name(r.app).lower(), RANK[r.match], r.tag, self.status[k], r.down, r.up, r.conns, r.last,
                         r.ips[0] if r.ips else "", r.ports[0] if r.ports else "", self.status[k] == "Blocked")
                     for k, r in rows.items()}
        if any(k not in rows for k in self.keys):
            keep = {(r.app, r.host) for r in self.win.selected()}
            hosts = {self.keys[self.win.proxy.mapToSource(i).row()][1]
                     for i in self.win.table.selectionModel().selectedRows()}
            self.beginResetModel()
            self.keys = list(rows)
            self.index_of = {k: i for i, k in enumerate(self.keys)}
            self.endResetModel()
            sel, flag = self.win.table.selectionModel(), QItemSelectionModel.SelectionFlag
            for i, k in enumerate(self.keys):       # a row that moved to another app keeps its selection
                if k in keep or k[1] in hosts:
                    sel.select(self.win.proxy.mapFromSource(self.index(i, 0)), flag.Select | flag.Rows)
            return
        new = [k for k in rows if k not in self.index_of]
        if new:
            n = len(self.keys)
            self.beginInsertRows(QModelIndex(), n, n + len(new) - 1)
            self.keys += new
            self.index_of.update({k: n + i for i, k in enumerate(new)})
            self.endInsertRows()
        if self.keys:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.keys) - 1, len(HEAD) - 1))

    def data(self, idx, role):
        if role == Qt.ItemDataRole.UserRole:       # sort key, prepared in sync()
            return self.sort.get(self.keys[idx.row()], ("",) * len(HEAD))[idx.column()]
        r = self.row(idx.row())
        if r is None:
            return None
        c = idx.column()
        st = self.status.get((r.app, r.host), "")
        if role == Qt.ItemDataRole.DisplayRole:
            return [r.host, self.win.app_label(r.app), r.match or "Unknown", r.tag, st, size(r.down), size(r.up), str(r.conns),
                    ago(r.last), r.ips[0] + (f"  +{len(r.ips) - 1}" if len(r.ips) > 1 else "") if r.ips else "",
                    ", ".join(r.ports), "Unblock" if st == "Blocked" else "Block"][c]
        if role == Qt.ItemDataRole.ForegroundRole:
            if c == STATUS:
                return QColor(STATUS_COLOR.get(st, C["text"]))
            if c == MATCH:
                return QColor(C["ok"] if r.match == CONFIRMED else C["text"] if r.match in (LIKELY, SESSION) else C["dim"])
        if role == Qt.ItemDataRole.ToolTipRole:
            return {STATUS: r.failure, IPS: "\n".join(r.ips), APP: r.app, HOST: "\n".join([r.host] + r.urls[-8:])}.get(c)
        if role == Qt.ItemDataRole.TextAlignmentRole and c in (DOWN, UP, CONNS):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)


class LiveFilter(QSortFilterProxyModel):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.setSortRole(Qt.ItemDataRole.UserRole)
        self.setDynamicSortFilter(False)

    def filterAcceptsRow(self, i, parent):
        m, w = self.sourceModel(), self.win
        r = m.row(i)
        if r is None:
            return False
        text = w.f_text.text().strip().lower()
        if text and not any(text in x.lower() for x in [r.host, r.app, w.app_label(r.app), *r.ips, *r.ports, *r.urls]):
            return False
        app = w.f_app.currentData()
        if app is not None and r.app != app:
            return False
        if w.f_type.currentIndex() and r.tag != w.f_type.currentText():
            return False
        st = m.status.get((r.app, r.host))
        want = w.f_status.currentText()
        if w.f_status.currentIndex() and not (st == want or (want == "Failing" and st == "Some fail")):
            return False
        proto = w.f_proto.currentText()
        if w.f_proto.currentIndex():
            ports = " ".join(r.ports)
            if proto == "HTTP (full URL)" and not r.urls or proto == "TCP" and "TCP" not in ports \
                    or proto == "UDP / QUIC" and "UDP" not in ports:
                return False
        if w.f_background.isChecked() and r.host in w.live.background and r.match != CONFIRMED:
            return False
        return not (w.f_confirmed.isChecked() and RANK[r.match] < RANK[LIKELY])


class ActionDelegate(QStyledItemDelegate):
    def paint(self, p, opt, idx):
        text = idx.data()
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#2a6a4d" if text == "Unblock" else "#7a2e2d"))
        p.drawRoundedRect(opt.rect.adjusted(5, 4, -5, -4), 4, 4)
        p.setPen(QColor(C["text"]))
        p.drawText(opt.rect, Qt.AlignmentFlag.AlignCenter, text)
        p.restore()


# ---------------------------------------------------------------- main window
class Main(QMainWindow):
    def __init__(self, store, use_adb=True):
        super().__init__()
        self.setWindowTitle("AppScope - app traffic and block testing")
        self.setMinimumSize(860, 520)
        self.resize(1380, 860)
        self.store, self.live = store, Live()
        self.live.background = store.baseline()
        self.running, self.session, self.pending = False, None, None
        self.rule_list = [make_rule(**r) for r in store.get("rules", [])]
        self.test, self.seq, self.acked = None, 0, 0
        self.ruleset = RuleSet(self.rule_list)
        self.phone = {}
        self.link = HelperLink()
        self.link.event.connect(self.on_event)
        self.link.ended.connect(self.on_helper_end)

        root = QWidget()
        box = QVBoxLayout(root)
        box.setContentsMargins(14, 12, 14, 12)
        box.addWidget(self._top())
        self.banner = QLabel()
        self.banner.setWordWrap(True)
        self.banner.setStyleSheet(f"background:#4a3716;color:{C['text']};padding:8px;border-radius:6px")
        self.banner.hide()
        box.addWidget(self.banner)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._live_tab(), "Live traffic")
        self.tabs.addTab(self._test_tab(), "Block test")
        self.tabs.addTab(self._apps_tab(), "Apps and reports")
        self.tabs.addTab(self._help_tab(), "Setup guide")
        box.addWidget(self.tabs, 1)
        self.setCentralWidget(root)

        self.reload_apps()
        self.show_rules()
        self.sigs = AdbSignals()
        self.sigs.state.connect(self.on_adb)
        self.sigs.sockets.connect(self.live_sockets)
        self.sigs.foreground.connect(self.on_foreground)
        self.sigs.settings.connect(self.on_phone_settings)
        self.adb = Adb(self.sigs.state.emit, self.sigs.sockets.emit, self.sigs.foreground.emit) if use_adb else None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(1000)
        self.ticks, self.stale = 0, False

    # ------------------------------------------------------------ layout
    def _top(self):
        self.b_power = button("Start hotspot", self.toggle_power, "primary")
        self.l_state = QLabel("Stopped")
        self.l_state.setStyleSheet("font-weight:600")
        self.l_phone = dim("Phone: not connected")
        self.l_adb = dim("USB: checking...")
        for w in (self.l_state, self.l_phone, self.l_adb):
            w.setWordWrap(False)
        self.c_app = QComboBox()
        self.c_app.setMinimumWidth(270)
        self.c_app.setEditable(True)        # so that you can type to search
        self.c_app.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.c_app.setMaxVisibleItems(18)
        self.c_app.completer().setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        self.c_app.completer().setFilterMode(Qt.MatchFlag.MatchContains)
        self.c_app.lineEdit().setPlaceholderText("Connect the phone by USB, or Add app")
        self.b_session = button("Start capture", self.toggle_session, "primary",
                                "Records everything this app contacts while you use it")
        self.b_base = button("Record background", self.toggle_baseline, None,
                             "With no app open, records what the phone contacts by itself, so it can be hidden")
        self.l_adb.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        group = QWidget()
        h = QHBoxLayout(group)
        h.setContentsMargins(0, 0, 0, 0)
        for w in (QLabel("App:"), self.c_app, button("Add app", self.add_app), self.b_session, self.b_base):
            h.addWidget(w)
        bar = panel(Flow(self.b_power, button("Hotspot settings", self.hotspot_settings), self.l_state, self.l_phone,
                         self.l_adb, group))
        bar.layout().setContentsMargins(10, 8, 10, 8)
        return bar

    def _live_tab(self):
        self.f_text = QLineEdit(placeholderText="Search host, URL, IP, port or app")
        self.f_text.setClearButtonEnabled(True)
        self.f_app, self.f_type, self.f_status, self.f_proto = (QComboBox() for _ in range(4))
        self.f_app.addItem("All apps", None)
        self.f_type.addItems(["All types", *[n for n, _ in TAGS], "IP only", "Other"])
        self.f_status.addItems(["All statuses", "OK", "Blocked", "Failing", "DNS only"])
        self.f_proto.addItems(["All protocols", "TCP", "UDP / QUIC", "HTTP (full URL)"])
        self.f_background = QCheckBox("Hide phone background")
        self.f_background.setChecked(True)
        self.f_confirmed = QCheckBox("Only proven app traffic")
        self.f_confirmed.setToolTip("Shows Confirmed and Likely matches. Needs the phone connected by USB.")
        self.f_text.setMinimumWidth(240)
        bar = Flow(self.f_text, self.f_app, self.f_type, self.f_status, self.f_proto, self.f_background, self.f_confirmed,
                   button("Clear", self.clear_live))

        self.model, self.proxy = LiveModel(self), LiveFilter(self)
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(DOWN, Qt.SortOrder.DescendingOrder)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.setItemDelegateForColumn(ACTION, ActionDelegate(self.table))
        self.table.setWordWrap(False)
        FitColumns(self.table, [270, 150, 82, 78, 78, 74, 74, 54, 84, 124, 110, 84], 260,
                   [PORTS, CONNS, LAST, UP, TYPE, IPS, MATCH, APP])
        self.table.clicked.connect(lambda i: self.toggle_block(i) if i.column() == ACTION else None)
        self.table.selectionModel().selectionChanged.connect(lambda *_: self.show_detail())
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.row_menu)
        for sig in (self.f_text.textChanged, self.f_app.currentIndexChanged, self.f_type.currentIndexChanged,
                    self.f_status.currentIndexChanged, self.f_proto.currentIndexChanged, self.f_background.toggled,
                    self.f_confirmed.toggled):
            sig.connect(lambda *_: self.refilter())
        self.l_total = dim()

        self.d_title = QLabel("Select a row")
        self.d_title.setStyleSheet("font-weight:600;font-size:14px")
        self.d_title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.d_title.setWordWrap(True)
        self.d_info = dim()
        self.d_host = button("Block host", lambda: self.block_selected("host"), "danger")
        self.d_domain = button("Block whole domain", lambda: self.block_selected("domain"), "danger")
        self.d_ips = QListWidget()
        self.d_ips.setMinimumHeight(60)
        self.d_ips.setMaximumHeight(84)
        self.d_block_ip = button("Block selected IP", lambda: self.block_selected("ip"), "danger")
        self.d_urls = QPlainTextEdit(readOnly=True)
        self.d_urls.setMinimumHeight(60)
        self.d_urls.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Ignored)
        dv = QVBoxLayout()
        for w in (self.d_title, self.d_info, self.d_host, self.d_domain, QLabel("IP addresses"), self.d_ips,
                  self.d_block_ip, QLabel("HTTP URLs")):
            dv.addWidget(w)
        dv.addWidget(self.d_urls, 1)

        self.r_mode = QComboBox()
        self.r_mode.addItem("Block the listed items", "block")
        self.r_mode.addItem("Allow ONLY the listed items", "allow")
        self.r_mode.setToolTip("Allow-only mode proves a firewall allow list: the app should work with nothing else open")
        self.r_mode.currentIndexChanged.connect(lambda *_: self.push_rules())
        self.r_text = QLineEdit(placeholderText="URL, host, *.domain, IP, 1.2.3.0/24, :port")
        self.r_text.returnPressed.connect(self.add_rule_text)
        self.r_list = QListWidget()
        self.r_list.setMinimumHeight(80)
        self.r_list.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Ignored)
        self.r_list.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.r_state = dim()
        self.r_dns = QCheckBox("Stop encrypted DNS (recommended)")
        self.r_dns.setChecked(True)
        self.r_dns.toggled.connect(lambda *_: self.push_rules())
        rv = QVBoxLayout()
        add = QHBoxLayout()
        add.addWidget(self.r_text, 1)
        add.addWidget(button("Add", self.add_rule_text))
        rm = QHBoxLayout()
        rm.addWidget(button("Remove selected", self.remove_rules))
        rm.addWidget(button("Remove all", self.clear_rules))
        rv.addWidget(self.r_mode)
        rv.addLayout(add)
        rv.addWidget(self.r_list, 1)
        rv.addLayout(rm)
        rv.addWidget(self.r_dns)
        rv.addWidget(self.r_state)

        self.side = side = QTabWidget()
        side.addTab(scrolled(panel(dv)), "Selected host")
        side.addTab(scrolled(panel(rv)), "Block list")
        side.setMinimumWidth(290)
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        lv.addWidget(self.table, 1)
        lv.addWidget(self.l_total)
        split = QSplitter()
        split.addWidget(left)
        split.addWidget(side)
        split.setChildrenCollapsible(False)
        split.setSizes([1040, 310])
        split.setStretchFactor(0, 1)
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 8, 0, 0)
        v.addLayout(bar)
        v.addWidget(split, 1)
        return page

    def _test_tab(self):
        self.t_list = QTableWidget(0, 4)
        self.t_list.setHorizontalHeaderLabels(["Host", "Traffic", "Match", "Result"])
        FitColumns(self.t_list, [240, 84, 92, 100], 200, [2])
        self.t_list.verticalHeader().hide()
        self.t_list.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.t_list.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.t_info = dim("Capture the app first, then start the test. The tool blocks one host at a time while you use "
                          "the app, and you say whether the app still works.")
        self.t_host = QLabel("No test running")
        f = QFont()
        f.setPointSize(16)
        f.setBold(True)
        self.t_host.setFont(f)
        self.t_host.setStyleSheet("font-size:20px")
        self.t_host.setWordWrap(True)
        self.t_hits = QLabel()
        self.t_hits.setWordWrap(True)
        self.t_bar = QProgressBar()
        self.t_bar.setFormat("%v of %m hosts done")
        self.t_retest = QCheckBox("Test hosts again that already have a result")
        self.t_restart = QCheckBox("Restart the app on the phone for each host (USB)")
        self.t_restart.setChecked(True)
        self.b_test = button("Start block test", self.toggle_test, "primary")
        self.b_verdicts = [button("App works", lambda: self.verdict(NOT_NEEDED), "good"),
                           button("Partly works", lambda: self.verdict(OPTIONAL)),
                           button("App broken", lambda: self.verdict(REQUIRED), "danger"),
                           button("Skip", lambda: self.verdict(None))]
        h = QHBoxLayout()
        for b in self.b_verdicts:
            b.setEnabled(False)
            h.addWidget(b)
        v = QVBoxLayout()
        for w in (self.t_info, self.t_retest, self.t_restart, self.b_test, self.t_bar, QLabel("Blocked now:"), self.t_host,
                  self.t_hits):
            v.addWidget(w)
        v.addLayout(h)
        v.addWidget(button("Restart app now", self.restart_app))
        v.addStretch(1)
        page = QWidget()
        lay = QHBoxLayout(page)
        lay.setContentsMargins(0, 8, 0, 0)
        lay.addWidget(self.t_list, 3)
        area = scrolled(panel(v))
        area.setMinimumWidth(430)
        lay.addWidget(area, 2)
        return page

    def _apps_tab(self):
        self.a_table = QTableWidget(0, 6)
        self.a_table.setHorizontalHeaderLabels(["App", "Package", "Captures", "Hosts", "Required", "Tested"])
        FitColumns(self.a_table, [180, 190, 76, 64, 76, 70], 170, [1, 2])
        self.h_table = QTableWidget(0, 6)
        self.h_table.setHorizontalHeaderLabels(["Host", "Needed", "Traffic", "Type", "IP addresses", "Problem seen"])
        FitColumns(self.h_table, [240, 96, 80, 76, 140, 150], 230, [3, 4, 5])
        for t in (self.a_table, self.h_table):
            t.verticalHeader().hide()
            t.setAlternatingRowColors(True)
            t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.a_table.itemSelectionChanged.connect(self.show_app)
        self.a_notes = QLineEdit(placeholderText="Notes for this app")
        self.a_notes.editingFinished.connect(self.save_notes)
        label = dim("Export selected apps, or all:")
        label.setWordWrap(False)
        label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        bar = Flow(button("Add app", self.add_app), button("Add from phone", self.import_apps),
                   button("Rename", self.rename_app), button("Delete", self.delete_app), label)
        for w in (button("Excel", lambda: self.export("xlsx")), button("CSV", lambda: self.export("csv")),
                  button("Allow list", lambda: self.export("allow"), None, "Hosts marked Required or Optional"),
                  button("Not needed list", lambda: self.export("block"), None, "Hosts the app works without")):
            bar.addWidget(w)
        split = QSplitter()
        split.addWidget(self.a_table)
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.addWidget(self.a_notes)
        rv.addWidget(self.h_table, 1)
        split.addWidget(right)
        split.setChildrenCollapsible(False)
        split.setSizes([540, 780])
        page = QWidget()
        v = QVBoxLayout(page)
        v.setContentsMargins(0, 8, 0, 0)
        v.addLayout(bar)
        v.addWidget(split, 1)
        return page

    def _help_tab(self):
        t = QPlainTextEdit(readOnly=True)
        path = os.path.join(os.path.dirname(HELPER), "guide.txt")
        t.setPlainText(open(path).read() if os.path.exists(path) else "")
        return t

    # ------------------------------------------------------------ helper
    def hotspot_config(self):
        cfg = self.store.get("hotspot")
        if not cfg:
            wifi = [d for d in sorted(os.listdir("/sys/class/net")) if os.path.exists(f"/sys/class/net/{d}/wireless")]
            cfg = {"iface": wifi[0] if wifi else "", "ssid": "AppScope", "password": secrets.token_hex(5), "band": "bg"}
            self.store.set("hotspot", cfg)
        return cfg

    def hotspot_settings(self):
        cfg = self.hotspot_config()
        d = QDialog(self)
        d.setWindowTitle("Hotspot settings")
        form = QFormLayout(d)
        iface = QComboBox()
        iface.addItems([x for x in sorted(os.listdir("/sys/class/net")) if os.path.exists(f"/sys/class/net/{x}/wireless")])
        iface.setCurrentText(cfg["iface"])
        ssid, pw, band = QLineEdit(cfg["ssid"]), QLineEdit(cfg["password"]), QComboBox()
        band.addItem("2.4 GHz (works on every phone)", "bg")
        band.addItem("5 GHz (faster, not always permitted)", "a")
        band.setCurrentIndex(cfg["band"] == "a")
        for k, w in (("Wi-Fi card", iface), ("Name", ssid), ("Password", pw), ("Band", band)):
            form.addRow(k, w)
        form.addRow(dim("Changes apply the next time the hotspot starts."))
        ok = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        ok.accepted.connect(d.accept)
        ok.rejected.connect(d.reject)
        form.addRow(ok)
        if d.exec():
            self.store.set("hotspot", {"iface": iface.currentText(), "ssid": ssid.text(), "password": pw.text(),
                                       "band": band.currentData()})

    def toggle_power(self):
        if self.running:
            self.finish_session()
            self.link.send(cmd="stop")
            self.b_power.setEnabled(False)
            return
        self.pending = {"cmd": "start", "mode": os.environ.get("APPSCOPE_MODE", "hotspot"), **self.hotspot_config()}
        self.b_power.setEnabled(False)
        self.set_state("Starting...", C["warn"])
        if self.link.proc:
            self.begin()
        else:
            self.link.start()

    def begin(self):
        self.push_rules()
        self.link.send(**self.pending)

    def set_state(self, text, color):
        self.l_state.setText(text)
        self.l_state.setStyleSheet(f"font-weight:600;color:{color}")

    def on_event(self, e):
        kind = e["ev"]
        if kind == "ready":
            self.begin()
        elif kind == "status":
            self.running = e["state"] == "running"
            if e["state"] != "starting":
                self.b_power.setEnabled(True)
                self.b_power.setText("Stop hotspot" if self.running else "Start hotspot")
            if self.running:
                cfg = self.hotspot_config()
                self.live.reset()
                self.set_state("Running", C["ok"])
                self.l_phone.setText(f"Join Wi-Fi \"{cfg['ssid']}\", password {cfg['password']}")
            else:
                self.set_state(e["text"], C["dim"])
                self.l_phone.setText("Phone: not connected")
        elif kind == "flows":
            self.live.add_flows(e["items"])
        elif kind == "dns":
            self.live.add_dns(e["items"])
        elif kind == "clients":
            if self.adb:
                self.adb.clients = {c["ip"] for c in e["items"] if c["active"]}
            on = [f"{c['name'] or 'phone'} ({c['ip']})" for c in e["items"] if c["active"]]
            if on:
                self.l_phone.setText("Phone: " + ", ".join(on))
        elif kind == "rules_applied":
            self.acked = e["seq"]
            self.show_rule_state()
        elif kind == "error":
            self.problem(e["text"])
        elif kind == "warning":
            self.statusBar().showMessage(e["text"], 8000)

    def on_helper_end(self, why):
        was = self.running
        self.running = False
        self.finish_session()
        self.b_power.setEnabled(True)
        self.b_power.setText("Start hotspot")
        self.set_state("Stopped", C["dim"])
        self.show_rule_state()
        if why or was:
            self.problem(why or "The background service stopped")

    def problem(self, text):
        self.banner.setText(text)
        self.banner.show()
        QTimer.singleShot(20000, self.update_banner)

    def update_banner(self):
        notes = []
        if self.phone.get("mobile_data", "0") not in ("0", "", "null"):
            notes.append("Mobile data is ON: turn it off, or a blocked app may keep working through the SIM.")
        if self.phone.get("private_dns") == "hostname":
            notes.append("Private DNS is set on the phone: change it to Off or Automatic.")
        self.banner.setText("  ".join(notes))
        self.banner.setVisible(bool(notes))

    # ------------------------------------------------------------ adb
    def on_adb(self, state, text, settings):
        self.live.adb = state == "ready"
        self.phone = settings
        self.l_adb.setText("USB: " + (f"{text}, app detection on" if state == "ready" else text))
        self.l_adb.setStyleSheet(f"color:{C['ok'] if state == 'ready' else C['dim']}")
        self.update_banner()
        if state == "ready" and not self.session and not self.test:
            self.reload_apps()

    def on_phone_settings(self, settings):
        self.phone = settings
        self.update_banner()

    def live_sockets(self, socks):
        if self.running:
            self.live.set_sockets(socks)

    def on_foreground(self, pkg):
        self.live.foreground = pkg

    def app_label(self, app):
        return self.names.get(app) or app_name(app) if app else "-"

    # ------------------------------------------------------------ refresh
    def tick(self):
        self.ticks += 1
        changed = self.live.take_dirty()
        self.model.sync()
        self.stale = self.stale or bool(changed)
        if self.stale and not self.table.underMouse():     # hold the order while you are about to click
            self.refilter()
        if changed:
            self.show_detail()
            apps = sorted({k[0] for k in self.live.rows})
            if apps != [self.f_app.itemData(i) for i in range(1, self.f_app.count())]:
                now = self.f_app.currentData()
                self.f_app.blockSignals(True)
                self.f_app.clear()
                self.f_app.addItem("All apps", None)
                for a in apps:
                    self.f_app.addItem(self.app_label(a) if a else "Unknown app", a)
                i = 0 if now is None else self.f_app.findData(now)
                self.f_app.setCurrentIndex(max(i, 0))
                self.f_app.blockSignals(False)
        rows = self.live.rows.values()
        self.l_total.setText(f"{self.proxy.rowCount()} of {len(self.live.rows)} hosts shown    Down {size(sum(r.down for r in rows))}"
                             f"    Up {size(sum(r.up for r in rows))}")
        if self.ticks % 5 == 0:
            self.save_session()
            if self.adb and self.adb.serial and self.ticks % 20 == 0:
                import threading
                threading.Thread(target=self._check_phone, daemon=True).start()
        if self.test:
            self.show_hits()

    def _check_phone(self):
        try:
            self.sigs.settings.emit(self.adb.settings())
        except Exception:
            pass

    def refilter(self):
        self.stale = False
        self.proxy.invalidate()

    def clear_live(self):
        self.save_session()
        if self.session:
            QMessageBox.information(self, "Capture running", "Stop the capture first, so that its data is kept.")
            return
        self.live.reset()
        self.model.sync()
        self.show_detail()

    def selected(self):
        sel = self.table.selectionModel().selectedRows()
        return [r for r in (self.model.row(self.proxy.mapToSource(i).row()) for i in sel) if r]

    def show_detail(self):
        rows = self.selected()
        for b in (self.d_host, self.d_domain, self.d_block_ip):
            b.setEnabled(bool(rows))
        if not rows:
            self.d_title.setText("Select a row")
            self.d_info.clear()
            self.d_ips.clear()
            self.d_urls.clear()
            return
        r = rows[0]
        self.d_title.setText(r.host if len(rows) == 1 else f"{len(rows)} hosts selected")
        how = {"tls": "TLS server name", "quic": "QUIC server name", "http": "HTTP request", "dns": "DNS lookup",
               "ip": "address only"}
        info = [f"App: {self.app_label(r.app)} ({r.match or 'unknown'})",
                "Name from: " + (", ".join(sorted(how[s] for s in r.sources)) or "DNS lookup")]
        if r.ports:
            info.append("Ports: " + ", ".join(str(p) for p in sorted(r.ports, key=str)))
        if r.failure:
            info.append("Problem: " + r.failure)
        if r.hits:
            info.append(f"Refused by this tool: {r.hits}")
        self.d_info.setText("\n".join(info))
        is_ip = bool(IP.match(r.host))
        verb = self.verb()
        self.d_block_ip.setText(f"{verb} selected IP")
        self.d_host.setText(f"{verb} this IP" if is_ip else f"{verb} host")
        self.d_domain.setVisible(not is_ip)
        self.d_domain.setText(f"{verb} *.{base_domain(r.host)}")
        keep = self.d_ips.currentItem().data(Qt.ItemDataRole.UserRole) if self.d_ips.currentItem() else None
        self.d_ips.clear()
        for ip in r.ips:
            shared = self.live.sharing(ip, r.host)
            item = QListWidgetItem(ip + (f"   (also {len(shared)} other host{'s' * (len(shared) > 1)})" if shared else ""))
            item.setData(Qt.ItemDataRole.UserRole, ip)
            item.setToolTip("\n".join(shared))
            self.d_ips.addItem(item)
            if ip == keep:
                self.d_ips.setCurrentItem(item)
        text = "\n".join(r.urls) or "None. HTTPS hides the path, so only the host name is visible."
        if self.d_urls.toPlainText() != text:
            self.d_urls.setPlainText(text)

    # ------------------------------------------------------------ rules
    def push_rules(self):
        test = [self.test["rule"]] if self.test and self.test["rule"] else []
        mode = "block" if self.test else self.r_mode.currentData()
        self.ruleset = RuleSet((test if self.test else self.rule_list), mode, self.r_dns.isChecked())
        self.seq += 1
        self.link.send(cmd="rules", seq=self.seq, mode=mode, stop_bypass=self.r_dns.isChecked(),
                       rules=[r.to_dict() for r in self.ruleset.rules])
        self.store.set("rules", [r.to_dict() for r in self.rule_list])
        self.show_rules()
        self.model.sync()
        self.show_detail()
        if self.f_status.currentIndex():
            self.refilter()

    def show_rules(self):
        self.r_list.clear()
        for r in self.rule_list:
            item = QListWidgetItem(r.label)
            item.setData(Qt.ItemDataRole.UserRole, r)
            self.r_list.addItem(item)
        self.show_rule_state()

    def show_rule_state(self):
        n = len(self.rule_list)
        self.side.setTabText(1, f"{'Allow' if self.r_mode.currentData() == 'allow' else 'Block'} list ({n})")
        if self.test:
            text = "Paused while the block test runs."
        elif not self.running:
            text = f"{n} item(s). They take effect when the hotspot starts."
        elif self.acked < self.seq:
            text = "Applying..."
        elif self.r_mode.currentData() == "allow":
            text = f"Active: only these {n} item(s) are reachable, plus Android's own Wi-Fi check."
        else:
            text = f"Active: {n} item(s) blocked."
        self.r_state.setText(text)

    def add_rules(self, rules):
        self.rule_list += [r for r in dict.fromkeys(rules) if r not in self.rule_list]
        self.push_rules()

    def add_rule_text(self):
        text = self.r_text.text()
        try:
            r = parse_rule(text)
        except ValueError as e:
            self.problem(str(e))
            return
        self.r_text.clear()
        self.add_rules([r])
        tail = text.split("://")[-1]
        if r.kind != "ip" and "/" in tail and tail.split("/", 1)[1]:
            self.statusBar().showMessage(f"Blocking the whole host {r.value}: HTTPS hides the path, so one page cannot be blocked", 9000)

    def remove_rules(self):
        gone = [i.data(Qt.ItemDataRole.UserRole) for i in self.r_list.selectedItems()]
        self.rule_list = [r for r in self.rule_list if r not in gone]
        self.push_rules()

    def clear_rules(self):
        self.rule_list = []
        self.push_rules()

    def verb(self):
        return "Allow" if self.r_mode.currentData() == "allow" else "Block"

    def matching(self, r):
        one = [(x, RuleSet([x])) for x in self.rule_list]
        return [x for x, s in one if s.match_name(r.host) or any(s.match_ip(ip) for ip in r.ips)
                or (x.port and (s.match_name(r.host, x.port) or any(s.match_ip(ip, x.port) for ip in r.ips)))]

    def toggle_block(self, idx):
        if self.test:
            self.problem("Stop the block test before changing blocks by hand.")
            return
        r = self.model.row(self.proxy.mapToSource(idx).row())
        if r is None:           # the row was cleared a moment ago
            return
        blocked = self.model.status.get((r.app, r.host)) == "Blocked"
        allow_only = self.r_mode.currentData() == "allow"
        hits = self.matching(r)
        if blocked != allow_only:       # taking the host off the list
            if not hits:
                self.problem("Android's own Wi-Fi check needs this host, so it stays reachable." if allow_only else
                             "This is an encrypted-DNS service. Untick \"Stop encrypted DNS\" to allow it.")
                return
            wide = [x.label for x in hits if x.kind == "domain" or (x.kind == "ip" and x.value != r.host)]
            if wide and QMessageBox.question(self, "Remove a wider rule?", "This host is covered by: " + ", ".join(wide) +
                                             "\n\nRemoving that also affects everything else it covers. Remove it?") \
                    != QMessageBox.StandardButton.Yes:
                return
            self.rule_list = [x for x in self.rule_list if x not in hits]
            self.push_rules()
        elif RuleSet().bypass(name=r.host):
            self.problem("This is an encrypted-DNS service. Untick \"Stop encrypted DNS\" to allow it.")
        else:
            self.try_add([("ip" if IP.match(r.host) else "host", r.host)])

    def try_add(self, specs):
        """Add rules, skipping captured names that are not real hostnames."""
        good, bad = [], []
        for kind, value in specs:
            try:
                good.append(make_rule(kind, value))
            except ValueError:
                bad.append(value)
        if good:
            self.add_rules(good)
        if bad:
            self.problem("Local device name, not an internet host: " + ", ".join(bad))

    def block_selected(self, kind):
        if self.test:
            self.problem("Stop the block test before changing blocks by hand.")
            return
        rows = self.selected()
        if kind == "host":
            self.try_add([("ip" if IP.match(r.host) else "host", r.host) for r in rows])
        elif kind == "domain":
            self.try_add([("domain", base_domain(r.host)) for r in rows if not IP.match(r.host)])
        else:
            item = self.d_ips.currentItem() or self.d_ips.item(0)
            if item:
                self.add_rules([make_rule("ip", item.data(Qt.ItemDataRole.UserRole))])

    def row_menu(self, pos):
        rows = self.selected()
        if not rows:
            return
        m = QMenu(self)
        verb = self.verb()
        m.addAction(f"{verb} host", lambda: self.block_selected("host"))
        m.addAction(f"{verb} whole domain", lambda: self.block_selected("domain"))
        m.addAction(f"{verb} all its IP addresses", lambda: self.add_rules([make_rule("ip", ip) for r in rows for ip in r.ips]))
        m.addSeparator()
        m.addAction("Copy host", lambda: QApplication.clipboard().setText("\n".join(r.host for r in rows)))
        m.addAction("Copy IP addresses", lambda: QApplication.clipboard().setText("\n".join(ip for r in rows for ip in r.ips)))
        m.exec(self.table.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------ sessions
    def current_app(self):
        """The chosen app. A phone app is saved the first time it is used."""
        i = self.c_app.findText(self.c_app.currentText().strip(), Qt.MatchFlag.MatchFixedString)
        key = self.c_app.itemData(i) if i >= 0 else None
        if isinstance(key, str):
            key = self.store.add_app(app_name(key), key)
            self.reload_apps()
            self.c_app.setCurrentIndex(self.c_app.findData(key))
        return self.store.app(key) if key else None

    def app_key(self, a):
        return a["package"] or a["name"]

    def toggle_session(self):
        if self.session:
            self.finish_session()
            return
        a = self.current_app()
        if not a:
            self.problem("Choose an app in the App box first.")
            return
        if self.begin_session(a["id"], "app"):
            self.live.session_app = self.app_key(a)
            if self.adb:
                self.adb.prefer = self.live.session_app
            self.b_session.setText("Stop capture")
            self.restart_app()

    def toggle_baseline(self):
        if self.session:
            self.finish_session()
        elif self.begin_session(None, "baseline"):
            self.b_base.setText("Stop background")
            self.problem("Close all apps and leave the phone idle for 5 to 10 minutes.")

    def begin_session(self, app_id, kind):
        if not self.running:
            self.problem("Start the hotspot and connect the phone first.")
            return False
        self.live.reset()
        self.live.session_app = ""
        self.session = {"id": self.store.start_session(app_id, kind), "kind": kind, "app": app_id}
        self.c_app.setEnabled(False)
        (self.b_base if kind == "app" else self.b_session).setEnabled(False)
        return True

    def session_rows(self):
        """Rows to save: for an app, only traffic that can be its own."""
        rows = list(self.live.rows.values())
        if self.session["kind"] == "baseline":
            return rows
        key = self.live.session_app
        return [r for r in rows if r.app == key or (not r.app and r.host not in self.live.background)]

    def save_session(self):
        if self.session:
            self.live.take_dirty()
            self.store.save_session(self.session["id"], self.session_rows())

    def finish_session(self):
        if self.test:
            self.stop_test()
        if not self.session:
            return
        self.save_session()
        self.session = None
        self.live.session_app = ""
        self.live.background = self.store.baseline()
        self.b_session.setText("Start capture")
        self.b_base.setText("Record background")
        for w in (self.b_session, self.b_base, self.c_app):
            w.setEnabled(True)
        self.reload_apps()

    def restart_app(self):
        a = self.current_app()
        return bool(a and a["package"] and self.adb and self.adb.restart_app(a["package"]))

    # ------------------------------------------------------------ block test
    def toggle_test(self):
        if self.test:
            self.stop_test()
            return
        a = self.current_app()
        if not a or not self.running:
            self.problem("Start the hotspot and choose an app first.")
            return
        self.save_session()
        hosts = [d for d in self.store.app_hosts(a["id"])
                 if (d["host"] not in self.live.background or d["match"] == CONFIRMED)
                 and (self.t_retest.isChecked() or not d["verdict"])]
        if not hosts:
            self.problem("No hosts left to test. Capture the app first, or tick \"Test hosts again\".")
            return
        self.test = {"app": a["id"], "hosts": hosts, "i": -1, "rule": None, "t": 0, "hits": 0}
        self.b_test.setText("Stop block test")
        self.t_bar.setRange(0, len(hosts))
        for b in self.b_verdicts:
            b.setEnabled(True)
        self.t_list.setRowCount(len(hosts))
        for i, d in enumerate(hosts):
            for c, v in enumerate([d["host"], size(d["up"] + d["down"]), d["match"], d["verdict"]]):
                self.t_list.setItem(i, c, QTableWidgetItem(v))
        self.next_host()

    def next_host(self):
        t = self.test
        t["i"] += 1
        self.t_bar.setValue(t["i"])
        if t["i"] >= len(t["hosts"]):
            self.stop_test()
            self.t_host.setText("Test finished")
            return
        host = t["hosts"][t["i"]]["host"]
        try:
            t["rule"] = make_rule("ip" if IP.match(host) else "host", host)
        except ValueError:              # a local device name, nothing to block
            self.t_list.setItem(t["i"], 3, QTableWidgetItem("Skipped"))
            self.next_host()
            return
        t["t"] = time.time()
        self.t_host.setText(host)
        self.t_list.selectRow(t["i"])
        self.push_rules()
        restarted = self.t_restart.isChecked() and self.restart_app()
        self.t_info.setText("The app is restarting on the phone. Use it as normal." if restarted else
                            "Close the app fully on the phone, open it again and use it as normal.")
        self.show_hits()

    def count_hits(self):
        t = self.test
        host = t["hosts"][t["i"]]["host"]
        n = sum(1 for f in self.live.flows.values() if f["host"] == host and f["reason"] and f["first"] >= t["t"])
        d = self.live.dns.get(host)
        return n + (1 if d and d["blocked_at"] >= t["t"] else 0)

    def show_hits(self):
        self.test["hits"] = n = self.count_hits()
        self.t_hits.setText(f"The phone tried this host and was refused ({n} so far). Is the app still working?" if n else
                            "The phone has not tried this host yet. Keep using the app: \"App works\" proves nothing until it does.")
        self.t_hits.setStyleSheet(f"color:{C['ok'] if n else C['warn']}")

    def verdict(self, v):
        t = self.test
        if not t:
            return
        hits = self.count_hits()
        if v == NOT_NEEDED and not hits and QMessageBox.question(
                self, "Host was not tried", "The phone never tried this host during the test, so this result is weak. Save it anyway?") \
                != QMessageBox.StandardButton.Yes:
            return
        if v:
            self.store.set_result(t["app"], t["hosts"][t["i"]]["host"], v, hits)
        self.t_list.setItem(t["i"], 3, QTableWidgetItem(v or "Skipped"))
        self.next_host()

    def stop_test(self):
        self.test = None
        self.b_test.setText("Start block test")
        self.t_host.setText("No test running")
        self.t_hits.clear()
        for b in self.b_verdicts:
            b.setEnabled(False)
        self.push_rules()
        self.reload_apps()

    # ------------------------------------------------------------ apps and reports
    def reload_apps(self):
        apps = self.store.apps()
        self.names = {a["package"]: a["name"] for a in apps if a["package"]}
        now = self.c_app.currentData()
        self.c_app.clear()
        for a in apps:
            self.c_app.addItem(a["name"], a["id"])
        phone = [p for p in (self.adb.apps if getattr(self, "adb", None) else []) if p not in self.names]
        for p in sorted(phone, key=lambda p: app_name(p).lower()):
            self.c_app.addItem(f"{app_name(p)}  ({p})", p)
        self.c_app.setCurrentIndex(self.c_app.findData(now) if now else -1)
        self.c_app.lineEdit().setPlaceholderText(
            f"Choose or type an app ({self.c_app.count()})" if self.c_app.count() else "Connect the phone by USB, or Add app")
        self.a_table.setRowCount(len(apps))
        for i, a in enumerate(apps):
            for c, v in enumerate([a["name"], a["package"] or "", a["sessions"], a["hosts"], a["required"], a["tested"]]):
                item = QTableWidgetItem(str(v))
                item.setData(Qt.ItemDataRole.UserRole, a["id"])
                self.a_table.setItem(i, c, item)

    def picked(self):
        return [self.a_table.item(i.row(), 0).data(Qt.ItemDataRole.UserRole)
                for i in self.a_table.selectionModel().selectedRows()]

    def add_app(self):
        third = self.adb.apps if self.adb else []
        if third:
            text, ok = QInputDialog.getItem(self, "Add app", "Choose an installed app, or type a name:", third, 0, True)
        else:
            text, ok = QInputDialog.getText(self, "Add app", "App name (connect the phone by USB to pick from a list):")
        text = text.strip()
        if ok and text:
            app_id = self.store.add_app(app_name(text), text) if text in third else self.store.add_app(text)
            self.reload_apps()
            self.c_app.setCurrentIndex(self.c_app.findData(app_id))

    def import_apps(self):
        third = self.adb.apps if self.adb else []
        if not third:
            self.problem("Connect the phone by USB with USB debugging allowed first.")
            return
        d = QDialog(self)
        d.setWindowTitle("Add installed apps")
        d.resize(460, 560)
        v = QVBoxLayout(d)
        lst = QListWidget()
        have = set(self.names)
        for p in sorted(third, key=lambda p: app_name(p).lower()):
            if p not in have:
                item = QListWidgetItem(f"{app_name(p)}  ({p})")
                item.setData(Qt.ItemDataRole.UserRole, p)
                item.setCheckState(Qt.CheckState.Unchecked)
                lst.addItem(item)
        ok = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        ok.accepted.connect(d.accept)
        ok.rejected.connect(d.reject)
        v.addWidget(dim("Tick the apps to analyze. You can rename them afterwards."))
        v.addWidget(lst, 1)
        v.addWidget(ok)
        if d.exec():
            for i in range(lst.count()):
                if lst.item(i).checkState() == Qt.CheckState.Checked:
                    pkg = lst.item(i).data(Qt.ItemDataRole.UserRole)
                    self.store.add_app(app_name(pkg), pkg)
            self.reload_apps()

    def rename_app(self):
        ids = self.picked()
        if len(ids) != 1:
            self.problem("Select one app to rename.")
            return
        name, ok = QInputDialog.getText(self, "Rename app", "Name:", text=self.store.app(ids[0])["name"])
        if ok and name.strip():
            import sqlite3
            try:
                self.store.q("UPDATE apps SET name=? WHERE id=?", name.strip(), ids[0])
            except sqlite3.IntegrityError:
                self.problem("Another app already has that name.")
            self.reload_apps()

    def delete_app(self):
        ids = self.picked()
        if self.session or self.test:
            self.problem("Stop the capture first.")
        elif ids and QMessageBox.question(self, "Delete", f"Delete {len(ids)} app(s) with all their captures and results?") \
                == QMessageBox.StandardButton.Yes:
            for i in ids:
                self.store.q("DELETE FROM apps WHERE id=?", i)
            self.reload_apps()

    def show_app(self):
        ids = self.picked()
        a = self.store.app(ids[0]) if ids else None
        self.a_notes.setText(a["notes"] if a else "")
        hosts = self.store.app_hosts(a["id"]) if a else []
        self.h_table.setRowCount(len(hosts))
        for i, d in enumerate(hosts):
            for c, v in enumerate([d["host"], d["verdict"] or "Not tested", size(d["up"] + d["down"]), d["tag"],
                                   ", ".join(sorted(d["ips"])), d["failure"]]):
                self.h_table.setItem(i, c, QTableWidgetItem(v))

    def save_notes(self):
        ids = self.picked()
        if ids:
            self.store.q("UPDATE apps SET notes=? WHERE id=?", self.a_notes.text(), ids[0])

    def export(self, kind):
        ids = self.picked() or [a["id"] for a in self.store.apps()]
        ext = {"xlsx": "xlsx", "csv": "csv"}.get(kind, "txt")
        name = {"allow": "allow-list", "block": "not-needed-list"}.get(kind, "app-hosts")
        path, _ = QFileDialog.getSaveFileName(self, "Save report", os.path.expanduser(f"~/{name}.{ext}"), f"*.{ext}")
        if not path:
            return
        try:
            if kind == "xlsx":
                self.store.export_xlsx(path, ids)
            elif kind == "csv":
                self.store.export_csv(path, ids)
            else:
                n = self.store.export_list(path, ids, (REQUIRED, OPTIONAL) if kind == "allow" else (NOT_NEEDED,))
                if not n:
                    self.problem("The list is empty: run the block test first, so hosts have results.")
                    return
            self.statusBar().showMessage(f"Saved {path}", 9000)
        except (OSError, ImportError) as e:
            self.problem(f"Could not save: {e}")

    def show_sized(self):
        """Fill a small screen. On a big one, open at the size used last time."""
        room = self.screen().availableGeometry()
        saved = self.store.get("window", {})
        w, h = saved.get("w", 1380), saved.get("h", 860)
        self.resize(min(w, room.width()), min(h, room.height()))
        if saved.get("max", room.width() < 1440 or room.height() < 900):
            self.showMaximized()
        else:
            self.show()

    def closeEvent(self, e):
        now = self.normalGeometry() if self.isMaximized() else self.geometry()
        self.store.set("window", {"w": now.width(), "h": now.height(), "max": self.isMaximized()})
        self.timer.stop()
        self.finish_session()
        if self.adb:
            self.adb.close()
        self.link.close()
        e.accept()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("AppScope")
    app.setDesktopFileName("appscope")
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    data = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    win = Main(Store(os.path.join(data, "appscope", "appscope.db")))
    win.show_sized()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
