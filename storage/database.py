"""SQLite persistence for alerts and packet aggregates."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path


class Database:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:": Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def initialize(self):
        with self.connect() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, rule_id TEXT NOT NULL,
                name TEXT NOT NULL, severity TEXT NOT NULL, src_ip TEXT, dst_ip TEXT, protocol TEXT,
                description TEXT, evidence TEXT, status TEXT NOT NULL DEFAULT 'NEW');
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE TABLE IF NOT EXISTS packet_summaries(timestamp TEXT, protocol TEXT, packet_count INTEGER DEFAULT 1,
                src_ip TEXT, dst_ip TEXT, PRIMARY KEY(timestamp, protocol, src_ip, dst_ip));
                CREATE TABLE IF NOT EXISTS detection_rules(rule_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS application_metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS devices(
                    ip TEXT PRIMARY KEY, mac TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    last_scan_id INTEGER, status TEXT NOT NULL DEFAULT 'SEEN', interface TEXT, subnet TEXT,
                    tx_packets INTEGER NOT NULL DEFAULT 0, rx_packets INTEGER NOT NULL DEFAULT 0,
                    last_traffic TEXT);
                CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
                CREATE TABLE IF NOT EXISTS device_scans(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
                    subnet TEXT NOT NULL, interface TEXT NOT NULL, responded_count INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS device_ports(
                    ip TEXT NOT NULL, port INTEGER NOT NULL, state TEXT NOT NULL, checked_at TEXT NOT NULL,
                    PRIMARY KEY(ip, port));""")
            device_columns = {row["name"] for row in db.execute("PRAGMA table_info(devices)")}
            if "subnet" not in device_columns:
                db.execute("ALTER TABLE devices ADD COLUMN subnet TEXT")

    def insert_alert(self, alert):
        with self.connect() as db:
            cur = db.execute("INSERT INTO alerts(timestamp,rule_id,name,severity,src_ip,dst_ip,protocol,description,evidence,status) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (alert.get("timestamp", datetime.now(timezone.utc).isoformat()), alert["rule_id"], alert.get("name", alert["rule_id"]),
                 alert["severity"], alert.get("src_ip"), alert.get("dst_ip"), alert.get("protocol"), alert.get("description", ""),
                 json.dumps(alert.get("evidence", "")), alert.get("status", "NEW")))
            return cur.lastrowid

    def list_alerts(self, limit=100, severity=None):
        query, args = "SELECT * FROM alerts", []
        if severity: query += " WHERE severity=?"; args.append(severity.upper())
        query += " ORDER BY id DESC LIMIT ?"; args.append(max(1, min(int(limit), 10000)))
        with self.connect() as db: return [dict(row) for row in db.execute(query, args)]

    def update_alert_status(self, alert_id, status):
        with self.connect() as db:
            cur = db.execute("UPDATE alerts SET status=? WHERE id=?", (status, int(alert_id)))
            return cur.rowcount > 0

    def rule_settings(self):
        with self.connect() as db:
            return {row["rule_id"]: bool(row["enabled"]) for row in db.execute("SELECT rule_id, enabled FROM detection_rules")}

    def set_rule_enabled(self, rule_id, enabled):
        with self.connect() as db:
            db.execute("INSERT INTO detection_rules(rule_id,enabled) VALUES(?,?) ON CONFLICT(rule_id) DO UPDATE SET enabled=excluded.enabled",
                       (rule_id, int(enabled)))

    def store_packet_summary(self, packet):
        ts = packet.get("timestamp", datetime.now(timezone.utc).isoformat())[:16]
        with self.connect() as db:
            db.execute("INSERT INTO packet_summaries(timestamp,protocol,src_ip,dst_ip,packet_count) VALUES(?,?,?,?,1) ON CONFLICT(timestamp,protocol,src_ip,dst_ip) DO UPDATE SET packet_count=packet_count+1",
                       (ts, packet.get("protocol", "OTHER"), packet.get("src_ip") or "", packet.get("dst_ip") or ""))
            if packet.get("src_ip"):
                db.execute("UPDATE devices SET tx_packets=tx_packets+1,last_traffic=? WHERE ip=?", (ts, packet["src_ip"]))
            if packet.get("dst_ip"):
                db.execute("UPDATE devices SET rx_packets=rx_packets+1,last_traffic=? WHERE ip=?", (ts, packet["dst_ip"]))

    def record_discovery(self, subnet, interface, devices):
        """Commit a successful scan snapshot and flag previously seen hosts absent from it."""
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            cur = db.execute("INSERT INTO device_scans(timestamp,subnet,interface,responded_count) VALUES(?,?,?,?)",
                             (now, str(subnet), interface, len(devices)))
            scan_id = cur.lastrowid
            db.execute("UPDATE devices SET status='NOT_SEEN' WHERE status='SEEN' AND subnet=?", (str(subnet),))
            new_ips = set()
            for device in devices:
                ip, mac = device["ip"], device.get("mac")
                exists = db.execute("SELECT 1 FROM devices WHERE ip=?", (ip,)).fetchone()
                if not exists: new_ips.add(ip)
                db.execute("""INSERT INTO devices(ip,mac,first_seen,last_seen,last_scan_id,status,interface,subnet)
                    VALUES(?,?,?,?,?,'SEEN',?,?) ON CONFLICT(ip) DO UPDATE SET
                    mac=COALESCE(excluded.mac,devices.mac), last_seen=excluded.last_seen,
                    last_scan_id=excluded.last_scan_id,status='SEEN',interface=excluded.interface,subnet=excluded.subnet""",
                    (ip, mac, now, now, scan_id, interface, str(subnet)))
            return {"scan_id": scan_id, "timestamp": now, "new_ips": new_ips}

    def list_devices(self, ip=None):
        with self.connect() as db:
            if ip:
                row = db.execute("SELECT * FROM devices WHERE ip=?", (ip,)).fetchone()
                if row is None: return None
                result = dict(row)
                result["ports"] = [dict(port) for port in db.execute("SELECT port,state,checked_at FROM device_ports WHERE ip=? ORDER BY port", (ip,))]
                return result
            return [dict(row) for row in db.execute("SELECT * FROM devices ORDER BY ip")]

    def record_port_scan(self, ip, results):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            db.execute("DELETE FROM device_ports WHERE ip=?", (ip,))
            db.executemany("INSERT INTO device_ports(ip,port,state,checked_at) VALUES(?,?,?,?)",
                           [(ip, int(port), state, now) for port, state in results.items()])

    def traffic_stats(self):
        with self.connect() as db:
            rows = db.execute("SELECT protocol, SUM(packet_count) AS packets FROM packet_summaries GROUP BY protocol").fetchall()
            total = sum(row["packets"] for row in rows)
            return {"total_packets": total, "protocols": {row["protocol"]: row["packets"] for row in rows}}

    def cleanup(self, retention_days):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self.connect() as db:
            db.execute("DELETE FROM alerts WHERE timestamp < ?", (cutoff,))
            db.execute("DELETE FROM packet_summaries WHERE timestamp < ?", (cutoff,))


DatabaseManager = Database
