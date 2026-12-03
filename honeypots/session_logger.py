"""
session_logger.py — Structured JSON session logging for the VENOM honeypot.

One JSON object per line (JSONL), appended to a daily log file under logs/.
Designed to be trivially stream-parsed by the Stage 2 rule-based classifier.
"""

from __future__ import annotations
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
_write_lock = threading.Lock()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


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

    def log_auth_attempt(self, username: str, password: str, accepted: bool):
        self.auth_attempts.append({
            "time": _now_iso(),
            "username": username,
            "password": password,
            "accepted": accepted,
        })

    def log_command(self, line: str):
        self.commands.append({
            "time": _now_iso(),
            "input": line,
        })

    def close(self, reason: str = "client_closed"):
        self.end_time = _now_iso()
        self.disconnect_reason = reason
        self._write()

    def _write(self):
        record = {
            "session_id": self.session_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "client_version": self.client_version,
            "auth_attempts": self.auth_attempts,
            "commands": self.commands,
            "disconnect_reason": self.disconnect_reason,
        }
        line = json.dumps(record, ensure_ascii=False)
        with _write_lock:
            with open(_today_logfile(), "a", encoding="utf-8") as f:
                f.write(line + "\n")
