"""SQLite persistence for activity, authorized employee keys, and approval records.

For a classroom demo this uses SQLite. Streamlit Community Cloud's local filesystem
may be reset; use a persistent hosted database before relying on this for real office work.
"""
from pathlib import Path
import sqlite3
from datetime import datetime, timezone

DB_PATH = Path(__file__).with_name("verification_history.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            filename TEXT NOT NULL,
            signature_status TEXT,
            trust_status TEXT,
            fingerprint TEXT,
            details TEXT
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS employees (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL COLLATE NOCASE,
            role TEXT NOT NULL,
            public_key_pem BLOB NOT NULL,
            fingerprint TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'ACTIVE',
            registered_at TEXT NOT NULL,
            UNIQUE(name, role)
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            document_hash TEXT NOT NULL,
            employee_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            signature BLOB NOT NULL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY(employee_id) REFERENCES employees(id)
        )""")


def add_activity(action, filename, signature_status=None, trust_status=None,
                 fingerprint=None, details=None):
    init_db()
    with connect() as conn:
        conn.execute(
            """INSERT INTO activity(timestamp, action, filename, signature_status,
               trust_status, fingerprint, details) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
             action, filename, signature_status, trust_status, fingerprint, details)
        )


def get_activities(limit=500):
    init_db()
    with connect() as conn:
        rows = conn.execute("SELECT * FROM activity ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def clear_activities():
    init_db()
    with connect() as conn:
        conn.execute("DELETE FROM activity")


def register_employee(name, role, public_key_pem, fingerprint):
    init_db()
    name = name.strip()
    if not name:
        raise ValueError("Employee name is required.")
    if not isinstance(role, str) or not role.strip():
        raise ValueError("Employee designation must be a non-empty string.")
    role = role.strip()
    now = datetime.now(timezone.utc).isoformat()
    with connect() as conn:
        conn.execute(
            """INSERT INTO employees(name, role, public_key_pem, fingerprint, status, registered_at)
               VALUES (?, ?, ?, ?, 'ACTIVE', ?)""",
            (name, role, public_key_pem, fingerprint, now)
        )


def get_employees(active_only=True):
    init_db()
    query = "SELECT id, name, role, public_key_pem, fingerprint, status, registered_at FROM employees"
    if active_only:
        query += " WHERE status='ACTIVE'"
    query += " ORDER BY role, name"
    with connect() as conn:
        rows = conn.execute(query).fetchall()
    return [dict(row) for row in rows]


def set_employee_status(employee_id, status):
    if status not in ("ACTIVE", "REVOKED"):
        raise ValueError("Status must be ACTIVE or REVOKED.")
    with connect() as conn:
        conn.execute("UPDATE employees SET status=? WHERE id=?", (status, employee_id))


def add_approval(document_hash, employee_id, role, signature):
    init_db()
    with connect() as conn:
        conn.execute(
            """INSERT INTO approvals(document_hash, employee_id, role, signature, timestamp)
               VALUES (?, ?, ?, ?, ?)""",
            (document_hash, employee_id, role, signature,
             datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"))
        )


def get_approvals(document_hash):
    init_db()
    with connect() as conn:
        rows = conn.execute(
            """SELECT a.*, e.name, e.public_key_pem, e.fingerprint, e.status AS employee_status
               FROM approvals a JOIN employees e ON e.id=a.employee_id
               WHERE a.document_hash=? ORDER BY a.id""",
            (document_hash,)
        ).fetchall()
    return [dict(row) for row in rows]
