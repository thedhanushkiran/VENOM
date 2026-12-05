"""
session_logger.py — Structured JSON session logging for the VENOM honeypot.

One JSON object per line (JSONL), appended to a daily log file under logs/.
Designed to be trivially stream-parsed by the rule-based classifier.

The log directory defaults to <repo>/logs and can be overridden with the
VENOM_LOG_DIR environment variable.

Everything an attacker sends is untrusted. Fields are length-capped here so a
single hostile client cannot bloat the logs or exhaust memory.
"""

from __future__ import annotations
import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("venom.session_logger")

DEFAULT_LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
LOG_DIR = Path(os.environ.get("VENOM_LOG_DIR", str(DEFAULT_LOG_DIR)))

# Per-session caps (defence against log-bloat / memory exhaustion).
MAX_FIELD_LEN = 1024          # username / password / command / client banner
MAX_AUTH_ATTEMPTS = 100       # auth attempts retained per session
MAX_COMMANDS = 500            # commands retained per session

_write_lock = threading.Lock()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _cap(value: object, limit: int = MAX_FIELD_LEN) -> str:
    text = value if isinstance(value, str) else str(value)
    return text if len(text) <= limit else text[:limit]


def _today_logfile() -> Path:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return LOG_DIR / f"ssh_honeypot_{day}.jsonl"


class SessionRecord:
    """Accumulates events for a single connection, then writes one JSON line on close."""

    def __init__(self, src_ip: str, src_port: int, dst_port: int, client_version: str = ""):
        self.session_id = str(uuid.uuid4())
        self.start_time = _now_iso()
        self.end_time = None
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.client_version = client_version
        self.auth_attempts: list[dict] = []
        self.commands: list[dict] = []
        self.disconnect_reason = None
        self._closed = False
        self._lock = threading.Lock()

    def log_auth_attempt(self, username: str, password: str, accepted: bool):
        with self._lock:
            if len(self.auth_attempts) >= MAX_AUTH_ATTEMPTS:
                return
            self.auth_attempts.append({
                "time": _now_iso(),
                "username": _cap(username),
                "password": _cap(password),
                "accepted": bool(accepted),
            })

    def log_command(self, line: str):
        with self._lock:
            if len(self.commands) >= MAX_COMMANDS:
                return
            self.commands.append({
                "time": _now_iso(),
                "input": _cap(line),
            })

    def close(self, reason: str = "client_closed"):
        """Finalise and persist the session. Idempotent: only the first call writes."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.end_time = _now_iso()
            self.disconnect_reason = _cap(reason, 128)
        self._write()

    def _write(self):
        record = {
            "session_id": self.session_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "client_version": _cap(self.client_version),
            "auth_attempts": self.auth_attempts,
            "commands": self.commands,
            "disconnect_reason": self.disconnect_reason,
        }
        line = json.dumps(record, ensure_ascii=False)
        try:
            with _write_lock:
                with open(_today_logfile(), "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        except OSError:
            # A full disk or bad permissions must never take the honeypot down.
            log.exception("Failed to write session %s to log", self.session_id)
