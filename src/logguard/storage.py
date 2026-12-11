"""Private, bounded, content-addressed syntax cache."""

import json
import logging
import os
import sqlite3
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path

from .model import Module
from .syntax import analyze_source

CACHE_VERSION = "1.0.0-13"
LOG = logging.getLogger("logguard")


def digest(data):
    return sha256(data).hexdigest()


def state_dir():
    base = os.getenv("LOGGUARD_STATE_DIR")
    path = Path(base) if base else Path.home() / ".local" / "state" / "logguard"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise ValueError("LogGuard state directory must be private and owned by the current user.")
    return path


class SyntaxCache:
    def __init__(self, enabled):
        self.db = None
        self.hits = 0
        self.reported_failures = set()
        if enabled:
            try:
                self.db = sqlite3.connect(state_dir() / "syntax.sqlite", timeout=1)
                self.db.execute("PRAGMA journal_mode=WAL")
                self.db.execute("CREATE TABLE IF NOT EXISTS syntax (key TEXT PRIMARY KEY, value TEXT)")
            except (OSError, ValueError, sqlite3.Error):
                self.close()
                self.report_failure("initialize")

    def report_failure(self, phase):
        if phase not in self.reported_failures:
            self.reported_failures.add(phase)
            LOG.warning('{"event":"syntax_cache_degraded","phase":"%s"}', phase)

    def read(self, source):
        key = f"{CACHE_VERSION}:{source.language}:{digest(source.content)}"
        if self.db:
            try:
                row = self.db.execute("SELECT value FROM syntax WHERE key=?", (key,)).fetchone()
                if row:
                    result = Module.from_json(json.loads(row[0]))
                    self.hits += 1
                    return result
            except (sqlite3.Error, TypeError, ValueError, KeyError):
                self.report_failure("read")
        module = analyze_source(source.language, source.content)
        if self.db:
            try:
                payload = json.dumps(asdict(module), separators=(",", ":"))
                if len(payload) <= 512_000:
                    with self.db:
                        self.db.execute("INSERT OR REPLACE INTO syntax VALUES (?, ?)", (key, payload))
            except sqlite3.Error:
                self.report_failure("write")
        return module

    def close(self):
        if self.db:
            try:
                pages = self.db.execute("PRAGMA page_count").fetchone()[0]
                size = self.db.execute("PRAGMA page_size").fetchone()[0]
                if pages * size > 64_000_000:
                    with self.db:
                        self.db.execute("DELETE FROM syntax")
                    self.db.execute("VACUUM")
            except sqlite3.Error:
                self.report_failure("maintenance")
            try:
                self.db.close()
            except sqlite3.Error:
                self.report_failure("close")
            finally:
                self.db = None
