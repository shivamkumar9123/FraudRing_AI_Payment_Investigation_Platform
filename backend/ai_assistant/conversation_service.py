"""
SQLite Conversation Persistence Service for FraudRing AI Assistant.
Stores multi-turn chat sessions and message histories reliably in `fraudring.db`.
"""
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.database.db import get_connection


def init_conversation_tables() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_conversations (
                conversation_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                provider TEXT DEFAULT 'local',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                tools_used TEXT DEFAULT '[]',
                rag_sources TEXT DEFAULT '[]',
                metadata TEXT DEFAULT '{}',
                created_at TEXT NOT NULL,
                FOREIGN KEY (conversation_id) REFERENCES ai_conversations(conversation_id) ON DELETE CASCADE
            )
            """
        )
        conn.commit()


def create_conversation(title: str = "New Fraud Investigation", provider: str = "local") -> Dict[str, Any]:
    init_conversation_tables()
    cid = f"conv_{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO ai_conversations (conversation_id, title, provider, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (cid, title[:120], provider, now, now),
        )
        conn.commit()
    return {
        "conversation_id": cid,
        "title": title[:120],
        "provider": provider,
        "created_at": now,
        "updated_at": now,
        "messages": [],
    }


def list_conversations(limit: int = 30) -> List[Dict[str, Any]]:
    init_conversation_tables()
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT c.conversation_id, c.title, c.provider, c.created_at, c.updated_at,
                   COUNT(m.id) AS message_count
            FROM ai_conversations c
            LEFT JOIN ai_messages m ON c.conversation_id = m.conversation_id
            GROUP BY c.conversation_id
            ORDER BY c.updated_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_conversation(conversation_id: str) -> Optional[Dict[str, Any]]:
    init_conversation_tables()
    with get_connection() as conn:
        conv_row = conn.execute(
            "SELECT conversation_id, title, provider, created_at, updated_at FROM ai_conversations WHERE conversation_id = ?",
            (conversation_id,),
        ).fetchone()
        if not conv_row:
            return None

        msg_rows = conn.execute(
            """
            SELECT id, role, content, tools_used, rag_sources, metadata, created_at
            FROM ai_messages
            WHERE conversation_id = ?
            ORDER BY id ASC
            """,
            (conversation_id,),
        ).fetchall()

    messages = []
    for r in msg_rows:
        d = dict(r)
        d["tools_used"] = json.loads(d["tools_used"] or "[]")
        d["rag_sources"] = json.loads(d["rag_sources"] or "[]")
        d["metadata"] = json.loads(d["metadata"] or "{}")
        messages.append(d)

    out = dict(conv_row)
    out["messages"] = messages
    return out


def append_message(
    conversation_id: str,
    role: str,
    content: str,
    tools_used: Optional[List[str]] = None,
    rag_sources: Optional[List[Dict[str, Any]]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    update_title: Optional[str] = None,
) -> Dict[str, Any]:
    init_conversation_tables()
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO ai_messages (conversation_id, role, content, tools_used, rag_sources, metadata, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                conversation_id,
                role,
                content,
                json.dumps(tools_used or []),
                json.dumps(rag_sources or []),
                json.dumps(metadata or {}),
                now,
            ),
        )
        if update_title:
            conn.execute(
                "UPDATE ai_conversations SET title = ?, updated_at = ? WHERE conversation_id = ?",
                (update_title[:100], now, conversation_id),
            )
        else:
            conn.execute(
                "UPDATE ai_conversations SET updated_at = ? WHERE conversation_id = ?",
                (now, conversation_id),
            )
        conn.commit()
    return {"role": role, "content": content, "created_at": now}


def delete_conversation(conversation_id: str) -> bool:
    init_conversation_tables()
    with get_connection() as conn:
        conn.execute("DELETE FROM ai_messages WHERE conversation_id = ?", (conversation_id,))
        cur = conn.execute("DELETE FROM ai_conversations WHERE conversation_id = ?", (conversation_id,))
        conn.commit()
        return cur.rowcount > 0


# Initialize tables cleanly at import time
init_conversation_tables()
