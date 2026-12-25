"""
Database part of the Alert and Database Module (synopsis sections 8.5, 11.4).

Uses SQLite (a database stored in one file, built into Python).
The capture thread writes and the web dashboard reads at the same time, so:
  * every thread gets its own connection, and
  * WAL mode is switched on, which lets readers and a writer work together
    without "database is locked" errors.
"""
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


class Database:
    def __init__(self, path):
        self.path = Path(path)
        self._local = threading.local()

    # ------------------------------------------------------------------ setup
    def _connection(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(str(self.path), timeout=10)
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return conn

    def init_schema(self) -> None:
        """Create the database file and the two tables if they do not exist."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connection()
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
        conn.commit()

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # ----------------------------------------------------------------- alerts
    def insert_alert(self, alert) -> int:
        conn = self._connection()
        cur = conn.execute(
            "INSERT INTO alerts (alert_time, alert_type, level, attacker_ip, "
            "attacker_mac, target_ip, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (alert.alert_time, alert.alert_type, alert.level, alert.attacker_ip,
             alert.attacker_mac, alert.target_ip, alert.details),
        )
        conn.commit()
        return cur.lastrowid

    def get_recent_alerts(self, limit: int = 50) -> list:
        rows = self._connection().execute(
            "SELECT * FROM alerts ORDER BY alert_id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

    # ---------------------------------------------------------------- devices
    def add_device(self, ip: str, mac: str, first_seen: float) -> bool:
        """Save a device the first time it is seen. Returns True if it was new.

        An existing row is never changed: the first MAC seen stays saved.
        """
        conn = self._connection()
        cur = conn.execute(
            "INSERT OR IGNORE INTO devices (ip_address, mac_address, first_seen) "
            "VALUES (?, ?, ?)",
            (ip, mac, datetime.fromtimestamp(first_seen).strftime(TIME_FORMAT)),
        )
        conn.commit()
        return cur.rowcount == 1

    def load_devices(self) -> dict:
        """Return {ip_address: mac_address} for every saved device."""
        rows = self._connection().execute(
            "SELECT ip_address, mac_address FROM devices"
        ).fetchall()
        return {row["ip_address"]: row["mac_address"] for row in rows}

    def get_devices(self) -> list:
        rows = self._connection().execute(
            "SELECT * FROM devices ORDER BY first_seen, ip_address"
        ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------- dashboard
    def get_stats(self) -> dict:
        conn = self._connection()
        by_type = dict(conn.execute(
            "SELECT alert_type, COUNT(*) FROM alerts GROUP BY alert_type").fetchall())
        by_level = dict(conn.execute(
            "SELECT level, COUNT(*) FROM alerts GROUP BY level").fetchall())
        devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        return {
            "total_alerts": sum(by_type.values()),
            "port_scan_alerts": by_type.get("Port Scan", 0),
            "arp_spoofing_alerts": by_type.get("ARP Spoofing", 0),
            "devices": devices,
            "critical": by_level.get("Critical", 0),
            "high": by_level.get("High", 0),
            "medium": by_level.get("Medium", 0),
        }
