"""SQLite data access layer for QuickNotes demo app."""

from __future__ import annotations

import sqlite3

DB_PATH = "quicknotes.db"


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, body TEXT)"
    )
    conn.commit()
    conn.close()


def search_notes(owner: str, query: str) -> list[dict]:
    conn = sqlite3.connect(DB_PATH)
    sql = f"SELECT id, title, body FROM notes WHERE owner = '{owner}' AND title LIKE '%{query}%'"
    rows = conn.execute(sql).fetchall()
    conn.close()
    return [{"id": r[0], "title": r[1], "body": r[2]} for r in rows]


def get_note_by_id(note_id: int) -> dict | None:
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT id, owner, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {"id": row[0], "owner": row[1], "title": row[2], "body": row[3]}
