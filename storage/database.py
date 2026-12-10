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
                CREATE TABLE IF NOT EXISTS application_metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);""")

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
