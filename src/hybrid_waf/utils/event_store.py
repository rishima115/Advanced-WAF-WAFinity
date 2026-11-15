
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

DB_PATH = Path("logs/waf_events.db")


def initialize_database():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(DB_PATH)) as connection:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detection_method TEXT NOT NULL,
                    category TEXT,
                    severity TEXT NOT NULL,
                    rule_id TEXT,
                    reason TEXT
                )
            """)


def store_event(
    status,
    detection_method,
    category=None,
    severity="none",
    rule_id=None,
    reason=None
):
    initialize_database()

    timestamp = datetime.now(timezone.utc).isoformat()

    with closing(sqlite3.connect(DB_PATH)) as connection:
        with connection:
            connection.execute("""
                INSERT INTO security_events (
                    timestamp,
                    status,
                    detection_method,
                    category,
                    severity,
                    rule_id,
                    reason
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                timestamp,
                status,
                detection_method,
                category,
                severity,
                rule_id,
                reason
            ))


def get_dashboard_data():
    initialize_database()

    with closing(sqlite3.connect(DB_PATH)) as connection:
        connection.row_factory = sqlite3.Row

        total = connection.execute("""
            SELECT COUNT(*) FROM security_events
        """).fetchone()[0]

        malicious = connection.execute("""
            SELECT COUNT(*) FROM security_events
            WHERE status = 'malicious'
        """).fetchone()[0]

        valid = connection.execute("""
            SELECT COUNT(*) FROM security_events
            WHERE status = 'valid'
        """).fetchone()[0]

        categories = connection.execute("""
            SELECT category, COUNT(*) AS count
            FROM security_events
            WHERE category IS NOT NULL
            GROUP BY category
            ORDER BY count DESC
        """).fetchall()

        severities = connection.execute("""
            SELECT severity, COUNT(*) AS count
            FROM security_events
            GROUP BY severity
            ORDER BY count DESC
        """).fetchall()

        recent_events = connection.execute("""
            SELECT id, timestamp, status, detection_method,
                   category, severity, rule_id, reason
            FROM security_events
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

    return {
        "total_requests": total,
        "malicious_requests": malicious,
        "valid_requests": valid,
        "attack_categories": [dict(row) for row in categories],
        "severity_distribution": [dict(row) for row in severities],
        "recent_events": [dict(row) for row in recent_events]
    }
