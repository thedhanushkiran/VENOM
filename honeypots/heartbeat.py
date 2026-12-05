"""
heartbeat.py — liveness file for the VENOM honeypot.

The honeypot rewrites <log dir>/heartbeat.json every few seconds. The API reads
it to report whether the trap is actually listening and for how long, so the
operator console never has to guess or display a placeholder.
"""

from __future__ import annotations
import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("venom.heartbeat")

HEARTBEAT_INTERVAL_S = 5.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Heartbeat:
    def __init__(self, log_dir: Path, host: str, port: int):
        self.path = Path(log_dir) / "heartbeat.json"
        self.host = host
        self.port = port
        self.started_at = _now_iso()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="venom-heartbeat", daemon=True)

    def start(self):
        self._write()
        self._thread.start()

    def stop(self):
        self._stop.set()
        # Mark the trap as stopped so the console shows "offline" immediately
        # instead of waiting for the heartbeat to go stale.
        try:
            self.path.unlink()
        except OSError:
            pass

    def _run(self):
        while not self._stop.wait(HEARTBEAT_INTERVAL_S):
            self._write()

    def _write(self):
        payload = {
            "pid": os.getpid(),
            "host": self.host,
            "port": self.port,
            "started_at": self.started_at,
            "updated_at": _now_iso(),
        }
        tmp = self.path.with_suffix(".json.tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(tmp, self.path)  # atomic: readers never see a half-written file
        except OSError:
            log.exception("Failed to write heartbeat")
