"""Normalized SQLite schema with foreign-key enforcement and WAL mode."""

from __future__ import annotations

from contextlib import contextmanager
import sqlite3
from pathlib import Path
from typing import Any, Iterator, List, Optional, Tuple

from securevault.config import DB_PATH


class Database:
    """Thread-safe SQLite database wrapper for AegisLedger."""

    def __init__(self, db_path: str | Path = DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    @contextmanager
    def transaction(self, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        """Atomic SQLite transaction (BEGIN IMMEDIATE prevents concurrent sequence races)."""
        conn = self._connect()
        try:
            if immediate:
                conn.isolation_level = None
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    rsa_public_key TEXT NOT NULL DEFAULT '',
                    wrapped_rsa_private_key TEXT NOT NULL DEFAULT '',
                    ed25519_public_key TEXT NOT NULL,
                    wrapped_ed25519_private_key TEXT NOT NULL,
                    pqc_public_key TEXT NOT NULL,
                    wrapped_pqc_private_key TEXT NOT NULL,
                    wrapped_mkek_password TEXT NOT NULL DEFAULT '',
                    wrapped_mkek_recovery TEXT NOT NULL DEFAULT '',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS documents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    doc_uuid TEXT UNIQUE NOT NULL,
                    filename TEXT NOT NULL,
                    storage_path TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    compressed_size_bytes INTEGER NOT NULL DEFAULT 0,
                    padded_size_bytes INTEGER NOT NULL DEFAULT 0,
                    is_compressed BOOLEAN NOT NULL DEFAULT 0,
                    sha256_plaintext TEXT NOT NULL,
                    owner_id INTEGER NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    signature_hex TEXT NOT NULL,
                    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS document_envelopes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    document_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    wrapped_dek_hex TEXT NOT NULL,
                    kem_algorithm TEXT NOT NULL DEFAULT 'X-Wing(X25519+ML-KEM-768)',
                    granted_by_user_id INTEGER NOT NULL,
                    granted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                    FOREIGN KEY (granted_by_user_id) REFERENCES users(id) ON DELETE CASCADE,
                    UNIQUE (document_id, user_id)
                );

                CREATE TABLE IF NOT EXISTS sse_indexes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    document_id INTEGER NOT NULL,
                    owner_id INTEGER NOT NULL,
                    blind_token TEXT NOT NULL,
                    FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
                    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_sse_owner_token ON sse_indexes(owner_id, blind_token);

                CREATE TABLE IF NOT EXISTS ledger_keys (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    private_key_pem TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_entries (
                    seq INTEGER PRIMARY KEY,
                    timestamp REAL NOT NULL,
                    actor_id INTEGER,
                    actor_username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_doc_id INTEGER,
                    metadata_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    signature_hex TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS anchor_batches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    onchain_batch_id INTEGER NOT NULL DEFAULT 0,
                    tree_size INTEGER NOT NULL,
                    merkle_root TEXT NOT NULL,
                    anchor_signature_hex TEXT NOT NULL,
                    chain_name TEXT NOT NULL,
                    contract_address TEXT NOT NULL DEFAULT '',
                    tx_hash TEXT NOT NULL,
                    block_number INTEGER NOT NULL DEFAULT 0,
                    gas_used INTEGER NOT NULL DEFAULT 0,
                    anchored_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_seq INTEGER NOT NULL,
                    actor_username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    contributors_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            # Idempotent lightweight schema migrations for existing SQLite databases
            user_cols = {r[1] for r in cur.execute("PRAGMA table_info(users)").fetchall()}
            if "wrapped_mkek_password" not in user_cols:
                cur.execute("ALTER TABLE users ADD COLUMN wrapped_mkek_password TEXT NOT NULL DEFAULT ''")
            if "wrapped_mkek_recovery" not in user_cols:
                cur.execute("ALTER TABLE users ADD COLUMN wrapped_mkek_recovery TEXT NOT NULL DEFAULT ''")

            doc_cols = {r[1] for r in cur.execute("PRAGMA table_info(documents)").fetchall()}
            if "padded_size_bytes" not in doc_cols:
                cur.execute("ALTER TABLE documents ADD COLUMN padded_size_bytes INTEGER NOT NULL DEFAULT 0")
            conn.commit()
        finally:
            conn.close()

    def execute(self, query: str, params: Tuple[Any, ...] = ()) -> sqlite3.Cursor:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(query, params)
            conn.commit()
            return cur
        finally:
            conn.close()

    def fetch_one(self, query: str, params: Tuple[Any, ...] = ()) -> Optional[Tuple[Any, ...]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(query, params)
            return cur.fetchone()
        finally:
            conn.close()

    def fetch_all(self, query: str, params: Tuple[Any, ...] = ()) -> List[Tuple[Any, ...]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(query, params)
            return cur.fetchall()
        finally:
            conn.close()
