
import sqlite3
import json
from datetime import datetime, timezone

DB_NAME = "database/webguard.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


def initialize_database():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            hostname TEXT NOT NULL,
            risk_score INTEGER,
            risk_level TEXT,
            analyzed_at TEXT,
            details TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_scan(url, hostname, risk, details):

    connection = get_connection()
    cursor = connection.cursor()

    analyzed_at = datetime.now(timezone.utc).isoformat()

    cursor.execute("""
        INSERT INTO scan_history
        (url, hostname, risk_score, risk_level, analyzed_at, details)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        url,
        hostname,
        risk["risk_score"],
        risk["risk_level"],
        analyzed_at,
        json.dumps(details)
    ))

    scan_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return scan_id


def get_scan_history(limit=20):

    connection = get_connection()
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    records = [dict(row) for row in cursor.fetchall()]

    connection.close()

    return records
