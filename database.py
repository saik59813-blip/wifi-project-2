import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "database" / "security.db"


def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_connection() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            ip TEXT NOT NULL,
            hostname TEXT,
            known INTEGER DEFAULT 0,
            first_seen TEXT,
            last_seen TEXT
        );
        CREATE TABLE IF NOT EXISTS traffic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            interface TEXT,
            bytes_sent INTEGER,
            bytes_recv INTEGER,
            packets_sent INTEGER,
            packets_recv INTEGER,
            recorded_at TEXT
        );
        CREATE TABLE IF NOT EXISTS device_traffic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT NOT NULL,
            ip TEXT NOT NULL,
            bytes_sent INTEGER NOT NULL,
            bytes_recv INTEGER NOT NULL,
            packets_sent INTEGER NOT NULL,
            packets_recv INTEGER NOT NULL,
            recorded_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT,
            severity TEXT,
            message TEXT,
            mac TEXT,
            ip TEXT,
            details TEXT,
            status TEXT DEFAULT 'open',
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT,
            message TEXT,
            details TEXT,
            created_at TEXT
        );
        """)


def upsert_device(mac, ip, hostname=None, known=None):
    from datetime import datetime
    now = datetime.now().isoformat(timespec="seconds")
    with get_connection() as conn:
        existing = conn.execute("SELECT mac, known FROM devices WHERE mac = ?", (mac,)).fetchone()
        resolved_known = existing["known"] if existing and known is None else (1 if known else 0)
        conn.execute("""
            INSERT INTO devices (mac, ip, hostname, known, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                ip=excluded.ip,
                hostname=COALESCE(excluded.hostname, devices.hostname),
                known=devices.known,
                last_seen=excluded.last_seen
        """, (mac, ip, hostname, resolved_known, now, now))


def set_device_known(mac, known):
    with get_connection() as conn:
        conn.execute("UPDATE devices SET known = ? WHERE mac = ?", (1 if known else 0, mac))


def get_devices():
    with get_connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM devices ORDER BY last_seen DESC")]


def add_alert(alert_type, severity, message, mac=None, ip=None, details=None):
    from datetime import datetime
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO alerts (alert_type, severity, message, mac, ip, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (alert_type, severity, message, mac, ip, details, datetime.now().isoformat(timespec="seconds")))


def get_alerts(limit=100):
    with get_connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))]


def update_alert_status(alert_id, status):
    with get_connection() as conn:
        conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))


def add_event(event_type, message, details=None):
    from datetime import datetime
    with get_connection() as conn:
        conn.execute("INSERT INTO events (event_type, message, details, created_at) VALUES (?, ?, ?, ?)",
                     (event_type, message, details, datetime.now().isoformat(timespec="seconds")))


def get_events(limit=100):
    with get_connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))]


def record_traffic(interface, counters):
    from datetime import datetime
    with get_connection() as conn:
        conn.execute("""
            INSERT INTO traffic (interface, bytes_sent, bytes_recv, packets_sent, packets_recv, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (interface, counters.bytes_sent, counters.bytes_recv, counters.packets_sent,
              counters.packets_recv, datetime.now().isoformat(timespec="seconds")))


def get_traffic(limit=60):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM traffic ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in reversed(rows)]


def record_device_traffic(samples, recorded_at=None):
    from datetime import datetime
    timestamp = recorded_at or datetime.now().isoformat(timespec="seconds")
    with get_connection() as conn:
        conn.executemany("""
            INSERT INTO device_traffic
                (mac, ip, bytes_sent, bytes_recv, packets_sent, packets_recv, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, [
            (sample["mac"], sample["ip"], sample["bytes_sent"], sample["bytes_recv"],
             sample["packets_sent"], sample["packets_recv"], timestamp)
            for sample in samples
        ])


def get_device_usage():
    with get_connection() as conn:
        return [dict(row) for row in conn.execute("""
            SELECT d.mac, d.ip, d.hostname, d.known,
                   COALESCE(SUM(t.bytes_sent), 0) AS bytes_sent,
                   COALESCE(SUM(t.bytes_recv), 0) AS bytes_recv,
                   COALESCE(SUM(t.packets_sent), 0) AS packets_sent,
                   COALESCE(SUM(t.packets_recv), 0) AS packets_recv
            FROM devices d
            LEFT JOIN device_traffic t ON t.mac = d.mac
            GROUP BY d.mac, d.ip, d.hostname, d.known
            ORDER BY (bytes_sent + bytes_recv) DESC, d.mac
        """)]


def get_device_usage_hourly(start, end, mac=None):
    query = """
        SELECT t.mac, d.ip, d.hostname,
               substr(t.recorded_at, 1, 13) AS hour,
               SUM(t.bytes_sent) AS bytes_sent,
               SUM(t.bytes_recv) AS bytes_recv,
               COUNT(*) AS sample_count
        FROM device_traffic t
        LEFT JOIN devices d ON d.mac = t.mac
        WHERE t.recorded_at >= ? AND t.recorded_at < ?
    """
    parameters = [start, end]
    if mac:
        query += " AND t.mac = ?"
        parameters.append(mac)
    query += " GROUP BY t.mac, hour ORDER BY hour, t.mac"
    with get_connection() as conn:
        return [dict(row) for row in conn.execute(query, parameters)]
