from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any


class ReplayCache:
    """SQLite-backed deterministic record/replay cache for Agent tool & LLM calls (v0.2 base)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path))
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS replay_entries (
                cache_key TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        self._conn.commit()

    @staticmethod
    def make_key(namespace: str, request_obj: Any) -> str:
        canonical = json.dumps(request_obj, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(f"{namespace}:{canonical}".encode()).hexdigest()

    def get(self, key: str) -> Any | None:
        row = self._conn.execute(
            "SELECT payload_json FROM replay_entries WHERE cache_key = ?", (key,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO replay_entries (cache_key, payload_json) VALUES (?, ?)",
            (key, json.dumps(value, ensure_ascii=False)),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()
