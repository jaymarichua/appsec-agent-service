"""SQLite state that survives a restart.

Holds the free allowance per caller per UTC day, payment quotes, spent demo
receipts, idempotency records, rate-limit hits, the receipt signing secret,
and running ledger totals. Without a state database the service keeps all of
this in memory and loses it on restart.

The database is written with mode 0600. It stores key ids, never API keys.
Writes use WAL and synchronous=FULL. `write()` groups the statements of one
request into a single transaction so a crash still leaves a consistent file.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS allowance (caller TEXT NOT NULL, day TEXT NOT NULL, used INTEGER NOT NULL,
    PRIMARY KEY (caller, day));
CREATE TABLE IF NOT EXISTS quotes (quote_id TEXT PRIMARY KEY, caller TEXT NOT NULL, tool TEXT NOT NULL,
    amount_usd REAL NOT NULL, amount TEXT NOT NULL, expires INTEGER NOT NULL, sig TEXT NOT NULL,
    settled INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS quotes_caller ON quotes (caller, tool);
CREATE TABLE IF NOT EXISTS spent_receipts (receipt TEXT PRIMARY KEY, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS idempotency (caller TEXT NOT NULL, key TEXT NOT NULL, ts REAL NOT NULL,
    fingerprint TEXT NOT NULL, status INTEGER, response TEXT, PRIMARY KEY (caller, key));
CREATE TABLE IF NOT EXISTS rate_hits (identity TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS rate_hits_identity ON rate_hits (identity, ts);
CREATE TABLE IF NOT EXISTS totals (k TEXT PRIMARY KEY, v REAL NOT NULL);
CREATE TABLE IF NOT EXISTS credits (caller TEXT PRIMARY KEY, balance_micros INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS credit_topups (checkout_id TEXT PRIMARY KEY, caller TEXT NOT NULL,
    amount_micros INTEGER NOT NULL, event_id TEXT, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS credit_spends (quote_id TEXT PRIMARY KEY, caller TEXT NOT NULL,
    amount_micros INTEGER NOT NULL, ts REAL NOT NULL);
"""


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
        os.chmod(self.path, 0o600)
        self._lock = threading.RLock()
        self._txn = 0
        self._last_rate_prune = 0.0
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=10)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA busy_timeout=10000")
        self._db.executescript(SCHEMA)
        # A request that was in flight when the process stopped has no stored
        # response. Drop it so the caller can retry with the same key.
        self._db.execute("DELETE FROM idempotency WHERE status IS NULL")

    @contextmanager
    def write(self) -> Iterator[StateStore]:
        """Hold the store lock and commit the enclosed writes together.

        Nested calls join the outer transaction. Readers use the same lock so
        they never observe a half-applied request.
        """
        with self._lock:
            outermost = self._txn == 0
            if outermost:
                self._db.execute("BEGIN IMMEDIATE")
            self._txn += 1
            try:
                yield self
            except Exception:
                self._txn = 0
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            else:
                self._txn -= 1
                if outermost:
                    self._db.execute("COMMIT")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # prepaid credit, in millionths of a US dollar

    def credit_balance(self, caller: str) -> int:
        with self._lock:
            row = self._db.execute("SELECT balance_micros FROM credits WHERE caller = ?", (caller,)).fetchone()
        return int(row[0]) if row else 0

    def credit_add_once(self, checkout_id: str, caller: str, amount_micros: int, event_id: str | None, ts: float) -> bool:
        """Add credit for a paid Checkout Session. Returns False if already credited."""
        with self.write():
            cur = self._db.execute(
                "INSERT OR IGNORE INTO credit_topups (checkout_id, caller, amount_micros, event_id, ts) VALUES (?, ?, ?, ?, ?)",
                (checkout_id, caller, amount_micros, event_id, ts),
            )
            if cur.rowcount != 1:
                return False
            self._db.execute(
                "INSERT INTO credits (caller, balance_micros) VALUES (?, ?) "
                "ON CONFLICT(caller) DO UPDATE SET balance_micros = balance_micros + excluded.balance_micros",
                (caller, amount_micros),
            )
            return True

    def credit_spend(self, caller: str, quote_id: str, amount_micros: int, ts: float) -> bool:
        """Debit credit for one quote, once. Returns False if the balance is too low or the quote was already paid."""
        with self.write():
            if self._db.execute("SELECT 1 FROM credit_spends WHERE quote_id = ?", (quote_id,)).fetchone():
                return False
            row = self._db.execute("SELECT balance_micros FROM credits WHERE caller = ?", (caller,)).fetchone()
            if row is None or int(row[0]) < amount_micros:
                return False
            self._db.execute(
                "UPDATE credits SET balance_micros = balance_micros - ? WHERE caller = ?",
                (amount_micros, caller),
            )
            self._db.execute(
                "INSERT INTO credit_spends (quote_id, caller, amount_micros, ts) VALUES (?, ?, ?, ?)",
                (quote_id, caller, amount_micros, ts),
            )
            return True

    def credit_totals(self) -> dict[str, int]:
        with self._lock:
            topped = self._db.execute("SELECT COALESCE(SUM(amount_micros), 0) FROM credit_topups").fetchone()[0]
            spent = self._db.execute("SELECT COALESCE(SUM(amount_micros), 0) FROM credit_spends").fetchone()[0]
            held = self._db.execute("SELECT COALESCE(SUM(balance_micros), 0) FROM credits").fetchone()[0]
        return {"topped_up_micros": int(topped), "spent_micros": int(spent), "unspent_micros": int(held)}

    # meta and secret

    def get_meta(self, k: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
        return row[0] if row else None

    def set_meta(self, k: str, v: str) -> None:
        with self.write():
            self._db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, v))

    # allowance

    def allowance_used(self, caller: str, day: str) -> int:
        with self._lock:
            row = self._db.execute("SELECT used FROM allowance WHERE caller = ? AND day = ?", (caller, day)).fetchone()
        return int(row[0]) if row else 0

    def allowance_set(self, caller: str, day: str, used: int) -> None:
        with self.write():
            self._db.execute(
                "INSERT INTO allowance (caller, day, used) VALUES (?, ?, ?) "
                "ON CONFLICT(caller, day) DO UPDATE SET used = excluded.used",
                (caller, day, used),
            )

    def allowance_callers(self) -> set[str]:
        with self._lock:
            return {r[0] for r in self._db.execute("SELECT DISTINCT caller FROM allowance")}

    # quotes

    def quote_open(self, caller: str, tool: str, now: float) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT quote_id, caller, tool, amount_usd, amount, expires, sig, settled FROM quotes "
                "WHERE caller = ? AND tool = ? AND expires > ? AND settled = 0 ORDER BY expires DESC LIMIT 1",
                (caller, tool, now),
            ).fetchone()
        return self._quote_row(row) if row else None

    def quote_get(self, quote_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT quote_id, caller, tool, amount_usd, amount, expires, sig, settled FROM quotes WHERE quote_id = ?",
                (quote_id,),
            ).fetchone()
        return self._quote_row(row) if row else None

    @staticmethod
    def _quote_row(row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "quote_id": row[0], "caller": row[1], "tool": row[2], "amount_usd": row[3], "amount": row[4],
            "expires": row[5], "sig": row[6], "settled": bool(row[7]),
        }

    def quote_put(self, q: dict[str, Any]) -> None:
        with self.write():
            self._db.execute(
                "INSERT OR REPLACE INTO quotes (quote_id, caller, tool, amount_usd, amount, expires, sig, settled) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (q["quote_id"], q["caller"], q["tool"], q["amount_usd"], q["amount"], q["expires"], q["sig"],
                 int(bool(q["settled"]))),
            )

    def quote_mark_settled(self, quote_id: str) -> bool:
        with self.write():
            cur = self._db.execute("UPDATE quotes SET settled = 1 WHERE quote_id = ? AND settled = 0", (quote_id,))
            return cur.rowcount == 1

    def quotes_drop_expired(self, now: float) -> None:
        with self.write():
            self._db.execute("DELETE FROM quotes WHERE expires <= ? AND settled = 0", (now,))

    # demo receipts

    def receipt_spend(self, receipt: str, now: float) -> bool:
        with self.write():
            cur = self._db.execute("INSERT OR IGNORE INTO spent_receipts (receipt, ts) VALUES (?, ?)", (receipt, now))
            return cur.rowcount == 1

    # idempotency

    def idem_get(self, caller: str, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT ts, fingerprint, status, response FROM idempotency WHERE caller = ? AND key = ?", (caller, key)
            ).fetchone()
        if row is None:
            return None
        return {
            "ts": row[0], "fingerprint": row[1],
            "response": None if row[2] is None else (int(row[2]), json.loads(row[3])),
        }

    def idem_begin(self, caller: str, key: str, fingerprint: str, ts: float) -> None:
        with self.write():
            self._db.execute(
                "INSERT OR REPLACE INTO idempotency (caller, key, ts, fingerprint, status, response) VALUES (?, ?, ?, ?, NULL, NULL)",
                (caller, key, ts, fingerprint),
            )

    def idem_finish(self, caller: str, key: str, status: int, payload: dict[str, Any]) -> None:
        with self.write():
            self._db.execute(
                "UPDATE idempotency SET status = ?, response = ? WHERE caller = ? AND key = ?",
                (status, json.dumps(payload), caller, key),
            )

    def idem_delete(self, caller: str, key: str) -> None:
        with self.write():
            self._db.execute("DELETE FROM idempotency WHERE caller = ? AND key = ?", (caller, key))

    def idem_prune(self, before: float, max_entries: int) -> None:
        with self.write():
            self._db.execute("DELETE FROM idempotency WHERE ts < ?", (before,))
            count = self._db.execute("SELECT COUNT(*) FROM idempotency").fetchone()[0]
            if count > max_entries:
                self._db.execute(
                    "DELETE FROM idempotency WHERE rowid IN (SELECT rowid FROM idempotency ORDER BY ts ASC LIMIT ?)",
                    (count - max_entries + max_entries // 10,),
                )

    # rate limit

    def rate_check(self, identity: str, now: float, window: float, limit: int) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds) and record a hit when allowed."""
        # Hold the store lock for the count and insert so two threads cannot
        # both observe a remaining slot. A surrounding write() still groups
        # this with the rest of the request.
        with self._lock:
            since = now - window
            count, oldest = self._db.execute(
                "SELECT COUNT(*), MIN(ts) FROM rate_hits WHERE identity = ? AND ts > ?",
                (identity, since),
            ).fetchone()
            count = int(count)
            if count >= limit:
                retry = max(1, int(window - (now - float(oldest))) + 1)
                return False, 0, retry
            self._db.execute("INSERT INTO rate_hits (identity, ts) VALUES (?, ?)", (identity, now))
            if now - self._last_rate_prune > window:
                self._db.execute("DELETE FROM rate_hits WHERE ts <= ?", (since,))
                self._last_rate_prune = now
            return True, limit - count - 1, 0

    def rate_hits(self, identity: str, since: float) -> list[float]:
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT ts FROM rate_hits WHERE identity = ? AND ts > ? ORDER BY ts", (identity, since))]

    def rate_add(self, identity: str, ts: float) -> None:
        with self.write():
            self._db.execute("INSERT INTO rate_hits (identity, ts) VALUES (?, ?)", (identity, ts))

    def rate_prune(self, before: float) -> None:
        with self.write():
            self._db.execute("DELETE FROM rate_hits WHERE ts <= ?", (before,))

    # totals

    def totals_load(self) -> dict[str, float]:
        with self._lock:
            return {k: v for k, v in self._db.execute("SELECT k, v FROM totals")}

    def totals_save(self, totals: dict[str, Any]) -> None:
        with self.write():
            self._db.executemany(
                "INSERT INTO totals (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                [(k, float(v)) for k, v in totals.items()],
            )
