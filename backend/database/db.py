import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = PROJECT_ROOT / "fraudring.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                group_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                notes TEXT DEFAULT '',
                assigned_to TEXT DEFAULT 'Fraud Analyst',
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'USER' CHECK(role IN ('ADMIN', 'INVESTIGATOR', 'USER')),
                is_verified INTEGER NOT NULL DEFAULT 1,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_login TEXT
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                family_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                replaced_by TEXT,
                remember_me INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_refresh_hash ON refresh_tokens(token_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reset_hash ON password_reset_tokens(token_hash)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_access_tokens (
                jti TEXT PRIMARY KEY,
                expires_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                email TEXT,
                event_type TEXT NOT NULL,
                detail TEXT DEFAULT '',
                ip_address TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def get_investigation(group_id: str) -> Optional[Dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.execute(
            "SELECT group_id, status, notes, assigned_to, updated_at FROM investigations WHERE group_id = ?",
            (group_id,),
        )
        row = cursor.fetchone()
        if row:
            return dict(row)
        return None


def upsert_investigation(
    group_id: str,
    status: str,
    notes: Optional[str] = None,
    assigned_to: Optional[str] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    existing = get_investigation(group_id)

    final_notes = notes if notes is not None else (existing["notes"] if existing else "")
    final_assigned = assigned_to if assigned_to is not None else (existing["assigned_to"] if existing else "Fraud Analyst")

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO investigations (group_id, status, notes, assigned_to, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(group_id) DO UPDATE SET
                status = excluded.status,
                notes = excluded.notes,
                assigned_to = excluded.assigned_to,
                updated_at = excluded.updated_at
            """,
            (group_id, status, final_notes, final_assigned, now),
        )
        conn.commit()

    return {
        "group_id": group_id,
        "status": status,
        "notes": final_notes,
        "assigned_to": final_assigned,
        "updated_at": now,
    }


def get_all_investigations() -> Dict[str, Dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.execute("SELECT group_id, status, notes, assigned_to, updated_at FROM investigations")
        return {row["group_id"]: dict(row) for row in cursor.fetchall()}


def reset_investigations() -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM investigations")
        conn.commit()


# Initialize database on module import
init_db()
