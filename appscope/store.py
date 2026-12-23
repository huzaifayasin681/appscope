"""SQLite storage: apps, sessions, hosts seen, test results and settings."""
import csv
import json
import os
import sqlite3
import time

REQUIRED, OPTIONAL, NOT_NEEDED = "Required", "Optional", "Not needed"
SCHEMA = """
CREATE TABLE IF NOT EXISTS apps(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, package TEXT, notes TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY, app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  kind TEXT, started REAL, ended REAL);
CREATE TABLE IF NOT EXISTS hosts(session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE, host TEXT, match TEXT,
  tag TEXT, ips TEXT, ports TEXT, urls TEXT, up INTEGER, down INTEGER, conns INTEGER, failure TEXT, first REAL,
  last REAL, PRIMARY KEY(session_id, host));
CREATE TABLE IF NOT EXISTS results(app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE, host TEXT, verdict TEXT,
  hits INTEGER, tested REAL, PRIMARY KEY(app_id, host));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""
COLUMNS = ["App", "Package", "Host", "Needed", "Status seen", "Match", "Type", "IP addresses", "Ports", "Downloaded bytes",
           "Uploaded bytes", "Connections", "Blocks hit in test", "HTTP URLs"]


class Store:
    def __init__(self, path):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)

    def q(self, sql, *args):
        with self.db:
            return self.db.execute(sql, args).fetchall()

    def get(self, key, default=None):
        r = self.q("SELECT value FROM settings WHERE key=?", key)
        return json.loads(r[0][0]) if r else default

    def set(self, key, value):
        self.q("INSERT OR REPLACE INTO settings VALUES(?,?)", key, json.dumps(value))

    def add_app(self, name, package=None):
        if package:
            r = self.q("SELECT id FROM apps WHERE package=?", package)
            if r:
                return r[0][0]
            if self.q("SELECT 1 FROM apps WHERE name=? AND package IS NOT NULL", name):
                name = f"{name} ({package})"        # two apps may share a readable name
        self.q("INSERT OR IGNORE INTO apps(name,package) VALUES(?,?)", name, package or None)
        if package:
            self.q("UPDATE apps SET package=? WHERE name=? AND package IS NULL", package, name)
        return self.q("SELECT id FROM apps WHERE name=?", name)[0][0]

    def apps(self):
        return self.q("""SELECT a.*, (SELECT COUNT(*) FROM sessions s WHERE s.app_id=a.id) sessions,
          (SELECT COUNT(DISTINCT host) FROM hosts h JOIN sessions s ON s.id=h.session_id WHERE s.app_id=a.id) hosts,
          (SELECT COUNT(*) FROM results r WHERE r.app_id=a.id AND verdict='Required') required,
          (SELECT COUNT(*) FROM results r WHERE r.app_id=a.id) tested FROM apps a ORDER BY a.name COLLATE NOCASE""")

    def app(self, app_id):
        r = self.q("SELECT * FROM apps WHERE id=?", app_id)
        return r[0] if r else None

    def start_session(self, app_id, kind):
        with self.db:
            return self.db.execute("INSERT INTO sessions(app_id,kind,started) VALUES(?,?,?)",
                                   (app_id, kind, time.time())).lastrowid

    def save_session(self, sid, rows):
        merged = {}
        for r in rows:            # one line per host, even when two apps used it
            m = merged.setdefault(r.host, [set(), set(), [], 0, 0, 0, "", r.first, r.last, r.match, r.tag])
            m[0] |= set(r.ips)
            m[1] |= set(r.ports)
            m[2] += r.urls
            m[3] += r.up
            m[4] += r.down
            m[5] += r.conns
            m[6] = m[6] or r.failure
            m[7], m[8] = min(m[7], r.first), max(m[8], r.last)
        with self.db:
            self.db.execute("DELETE FROM hosts WHERE session_id=?", (sid,))
            self.db.executemany("INSERT INTO hosts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", [
                (sid, h, m[9], m[10], json.dumps(sorted(m[0])), json.dumps(sorted(m[1])), json.dumps(m[2][-50:]),
                 m[3], m[4], m[5], m[6], m[7], m[8]) for h, m in merged.items()])
            self.db.execute("UPDATE sessions SET ended=? WHERE id=?", (time.time(), sid))

    def baseline(self):
        return {r[0] for r in self.q("SELECT DISTINCT host FROM hosts h JOIN sessions s ON s.id=h.session_id "
                                     "WHERE s.kind='baseline'")}

    def set_result(self, app_id, host, verdict, hits):
        self.q("INSERT OR REPLACE INTO results VALUES(?,?,?,?,?)", app_id, host, verdict, hits, time.time())

    def app_hosts(self, app_id):
        """Everything known about an app, over all its sessions."""
        out = {}
        for r in self.q("SELECT h.* FROM hosts h JOIN sessions s ON s.id=h.session_id WHERE s.app_id=? "
                        "ORDER BY s.id", app_id):
            d = out.setdefault(r["host"], dict(host=r["host"], ips=set(), ports=set(), urls=[], up=0, down=0, conns=0,
                                               verdict="", hits=0, match="", tag="", failure=""))
            d["ips"] |= set(json.loads(r["ips"]))
            d["ports"] |= set(json.loads(r["ports"]))
            d["urls"] = list(dict.fromkeys(d["urls"] + json.loads(r["urls"])))
            for k in ("up", "down", "conns"):
                d[k] += r[k]
            d["match"], d["tag"], d["failure"] = r["match"], r["tag"], r["failure"]
        for r in self.q("SELECT * FROM results WHERE app_id=?", app_id):
            d = out.setdefault(r["host"], dict(host=r["host"], ips=set(), ports=set(), urls=[], up=0, down=0, conns=0,
                                               match="", tag="", failure=""))
            d["verdict"], d["hits"] = r["verdict"], r["hits"]
        return sorted(out.values(), key=lambda d: -(d["up"] + d["down"]))

    # -------------------------------------------------------- export
    def report(self, app_ids):
        for app_id in app_ids:
            a = self.app(app_id)
            for d in self.app_hosts(app_id):
                yield [a["name"], a["package"] or "", d["host"], d["verdict"] or "Not tested", d["failure"] or "OK",
                       d["match"], d["tag"], ", ".join(sorted(d["ips"])), ", ".join(sorted(d["ports"])), d["down"],
                       d["up"], d["conns"], d["hits"], "\n".join(d["urls"])]

    def export_csv(self, path, app_ids):
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(COLUMNS)
            w.writerows([[_plain(c) for c in row] for row in self.report(app_ids)])

    def export_xlsx(self, path, app_ids):
        from openpyxl import Workbook
        from openpyxl.styles import Font
        wb = Workbook()
        ws = wb.active
        ws.title = "Hosts"
        ws.append(COLUMNS)
        for row in self.report(app_ids):
            ws.append([_plain(c) for c in row])
        for c in ws[1]:
            c.font = Font(bold=True)
        for i, width in enumerate([22, 28, 38, 12, 24, 11, 11, 32, 18, 17, 15, 12, 17, 50]):
            ws.column_dimensions[chr(65 + i)].width = width
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        wb.save(path)

    def export_list(self, path, app_ids, verdicts):
        hosts = sorted({d["host"] for a in app_ids for d in self.app_hosts(a) if d["verdict"] in verdicts})
        with open(path, "w") as fh:
            fh.write("\n".join(hosts) + ("\n" if hosts else ""))
        return len(hosts)


def _plain(v):
    """Keep captured text from being run as a spreadsheet formula."""
    return "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v else v
