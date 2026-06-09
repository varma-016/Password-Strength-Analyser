from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from contextlib import closing


@dataclass(slots=True)
class StoredPassword:
    username: str
    password_hash: str
    salt: str


class PasswordStore:
    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else Path(__file__).with_name("password_history.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def add_password(self, username: str, password: str) -> None:
        salt = os.urandom(16).hex()
        password_hash = self._hash_password(password, salt)
        with closing(sqlite3.connect(self.db_path)) as connection:
            connection.execute(
                "INSERT INTO password_history (username, password_hash, salt) VALUES (?, ?, ?)",
                (username.strip().lower(), password_hash, salt),
            )
            connection.commit()

    def has_password(self, username: str, password: str) -> bool:
        username = username.strip().lower()
        with closing(sqlite3.connect(self.db_path)) as connection:
            rows = connection.execute(
                "SELECT password_hash, salt FROM password_history WHERE username = ?",
                (username,),
            ).fetchall()
        for password_hash, salt in rows:
            if hmac.compare_digest(password_hash, self._hash_password(password, salt)):
                return True
        return False

    def list_passwords(self, username: str) -> list[str]:
        username = username.strip().lower()
        with closing(sqlite3.connect(self.db_path)) as connection:
            rows = connection.execute(
                "SELECT password_hash, salt FROM password_history WHERE username = ?",
                (username,),
            ).fetchall()
        # Only expose hashes to callers that need comparison state.
        return [f"{password_hash}:{salt}" for password_hash, salt in rows]

    def _initialize(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS password_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.commit()

    def _hash_password(self, password: str, salt: str) -> str:
        payload = f"{salt}:{password}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()
