#!/usr/bin/env python3
"""
server.py — VENOM read-only API + operator console host.

Serves the console (webui/) and a small JSON API computed from the honeypot's
real session logs. Nothing here is mocked: every figure comes from the log
files and the honeypot heartbeat, and an empty log directory yields empty
results, not placeholder data.

Endpoints
    GET /                    operator console
    GET /healthz             liveness probe (no auth, no data)
    GET /api/overview        trap status + 24h summary + newest sessions
    GET /api/sessions        sessions; ?limit=1..200 &label=<label> &ip=<addr>

Security posture
    * read-only: GET/HEAD only, nothing here ever contacts a source IP
    * binds to 127.0.0.1 by default; to bind elsewhere you MUST set
      VENOM_CONSOLE_USER and VENOM_CONSOLE_PASSWORD (HTTP Basic auth), and
      should front it with TLS or use an SSH tunnel
    * static files are served from a fixed whitelist (no path traversal)
    * strict CSP + nosniff; the console renders attacker data via textContent

Usage:
    python3 api/server.py [--host 127.0.0.1] [--port 8080] [--log-dir DIR]
"""

from __future__ import annotations

import argparse
import base64
import hmac
import ipaddress
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from classifier import classifier as clf  # noqa: E402

log = logging.getLogger("venom.api")

DEFAULT_LOG_DIR = Path(os.environ.get("VENOM_LOG_DIR", str(REPO_ROOT / "logs")))
WEBUI_DIR = REPO_ROOT / "webui"

SUMMARY_WINDOW = timedelta(hours=24)
HEARTBEAT_STALE_S = 20.0
CACHE_TTL_S = 2.0
DEFAULT_LIMIT = 50
MAX_LIMIT = 200

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}

CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


# ---- data layer --------------------------------------------------------------

def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def read_trap_status(log_dir: Path, now: datetime) -> dict:
    """Derive trap state from the honeypot's heartbeat file. Never fabricates a value."""
    status = {"state": "offline", "port": None, "uptime_s": None, "last_heartbeat": None}
    try:
        raw = json.loads((log_dir / "heartbeat.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return status
    if not isinstance(raw, dict):
        return status

    updated = _parse_iso(raw.get("updated_at"))
    started = _parse_iso(raw.get("started_at"))
    port = raw.get("port")
    status["port"] = port if isinstance(port, int) and 0 < port < 65536 else None
    if updated is not None:
        status["last_heartbeat"] = updated.isoformat()
        if (now - updated).total_seconds() <= HEARTBEAT_STALE_S:
            status["state"] = "armed"
            if started is not None:
                status["uptime_s"] = max(0, int((now - started).total_seconds()))
    return status


class Snapshot:
    """Cached, consistent view of logs + heartbeat so concurrent requests share one parse."""

    def __init__(self, log_dir: Path):
        self.log_dir = log_dir
        self._lock = threading.Lock()
        self._built_at = 0.0
        self._data: dict | None = None

    def get(self) -> dict:
        with self._lock:
            if self._data is None or time.monotonic() - self._built_at > CACHE_TTL_S:
                self._data = self._build()
                self._built_at = time.monotonic()
            return self._data

    def _build(self) -> dict:
        now = datetime.now(timezone.utc)
        since = now - 2 * SUMMARY_WINDOW  # current window + previous window for the trend
        sessions, skipped = clf.load_sessions(self.log_dir, since=since)
        newest_first = sorted(sessions, key=lambda s: s.start_time, reverse=True)
        return {
            "generated_at": now.isoformat(),
            "trap": read_trap_status(self.log_dir, now),
            "summary": clf.summarize(sessions, now, SUMMARY_WINDOW),
            "sessions": newest_first,
            "skipped_lines": skipped,
        }


# ---- http layer --------------------------------------------------------------

class Config:
    def __init__(self, log_dir: Path, webui_dir: Path, user: str | None, password: str | None):
        self.log_dir = log_dir
        self.webui_dir = webui_dir
        self.user = user
        self.password = password
        self.snapshot = Snapshot(log_dir)

    @property
    def auth_enabled(self) -> bool:
        return bool(self.user and self.password)


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def make_handler(config: Config):
    class Handler(BaseHTTPRequestHandler):
        server_version = "VENOM"
        sys_version = ""
        timeout = 10  # drop slow/stalled clients

        # -- plumbing ---------------------------------------------------------
        def log_message(self, fmt, *args):  # route access logs through logging
            log.info("%s %s", self.address_string(), fmt % args)

        def _security_headers(self):
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")

        def _send(self, status: int, body: bytes, content_type: str, head_only: bool, extra: dict | None = None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._security_headers()
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _json(self, status: int, payload: object, head_only: bool, extra: dict | None = None):
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8", head_only, extra)

        def _error(self, status: HTTPStatus, message: str, head_only: bool, extra: dict | None = None):
            self._json(int(status), {"error": message}, head_only, extra)

        def _authorized(self) -> bool:
            if not config.auth_enabled:
                return True
            header = self.headers.get("Authorization", "")
            scheme, _, token = header.partition(" ")
            if scheme.lower() != "basic" or not token:
                return False
            try:
                user, _, password = base64.b64decode(token.strip(), validate=True).decode("utf-8").partition(":")
            except (ValueError, UnicodeDecodeError):
                return False
            # Evaluate both comparisons so timing doesn't reveal which half was wrong.
            user_ok = hmac.compare_digest(user.encode(), (config.user or "").encode())
            pass_ok = hmac.compare_digest(password.encode(), (config.password or "").encode())
            return user_ok and pass_ok

        # -- routing ----------------------------------------------------------
        def do_GET(self):
            self._dispatch(head_only=False)

        def do_HEAD(self):
            self._dispatch(head_only=True)

        def _reject_method(self):
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "read-only API", False, {"Allow": "GET, HEAD"})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _reject_method

        def _dispatch(self, head_only: bool):
            try:
                parts = urlsplit(self.path)
                path = parts.path

                if path == "/healthz":
                    self._json(200, {"status": "ok"}, head_only)
                    return

                if not self._authorized():
                    self._error(
                        HTTPStatus.UNAUTHORIZED, "authentication required", head_only,
                        {"WWW-Authenticate": 'Basic realm="VENOM console", charset="UTF-8"'},
                    )
                    return

                if path in STATIC_FILES:
                    self._serve_static(path, head_only)
                elif path == "/api/overview":
                    self._overview(parts.query, head_only)
                elif path == "/api/sessions":
                    self._sessions(parts.query, head_only)
                else:
                    self._error(HTTPStatus.NOT_FOUND, "not found", head_only)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                log.exception("Unhandled error serving %s", self.path)
                try:
                    self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal error", head_only)
                except Exception:
                    pass

        # -- handlers ---------------------------------------------------------
        def _serve_static(self, path: str, head_only: bool):
            filename, ctype = STATIC_FILES[path]
            try:
                body = (config.webui_dir / filename).read_bytes()
            except OSError:
                self._error(HTTPStatus.NOT_FOUND, "console files missing", head_only)
                return
            self._send(200, body, ctype, head_only)

        def _limit(self, qs: dict) -> int | None:
            raw = qs.get("limit", [str(DEFAULT_LIMIT)])[0]
            try:
                n = int(raw)
            except ValueError:
                return None
            return n if 1 <= n <= MAX_LIMIT else None

        def _overview(self, query: str, head_only: bool):
            qs = parse_qs(query, max_num_fields=10)
            limit = self._limit(qs)
            if limit is None:
                self._error(HTTPStatus.BAD_REQUEST, f"limit must be 1-{MAX_LIMIT}", head_only)
                return
            snap = config.snapshot.get()
            self._json(200, {
                "generated_at": snap["generated_at"],
                "trap": snap["trap"],
                "summary": snap["summary"],
                "sessions": [s.to_dict() for s in snap["sessions"][:limit]],
                "skipped_lines": snap["skipped_lines"],
            }, head_only)

        def _sessions(self, query: str, head_only: bool):
            qs = parse_qs(query, max_num_fields=10)
            limit = self._limit(qs)
            if limit is None:
                self._error(HTTPStatus.BAD_REQUEST, f"limit must be 1-{MAX_LIMIT}", head_only)
                return

            label = qs.get("label", [None])[0]
            if label is not None and label not in clf.LABELS:
                self._error(HTTPStatus.BAD_REQUEST, "unknown label", head_only)
                return

            ip = qs.get("ip", [None])[0]
            if ip is not None:
                try:
                    ip = str(ipaddress.ip_address(ip))
                except ValueError:
                    self._error(HTTPStatus.BAD_REQUEST, "invalid ip", head_only)
                    return

            sessions = config.snapshot.get()["sessions"]
            picked = []
            for s in sessions:
                if label is not None and s.label != label:
                    continue
                if ip is not None and s.src_ip != ip:
                    continue
                picked.append(s.to_dict())
                if len(picked) >= limit:
                    break
            self._json(200, {"sessions": picked}, head_only)

    return Handler


def build_server(host: str, port: int, log_dir: Path, webui_dir: Path = WEBUI_DIR,
                 user: str | None = None, password: str | None = None) -> ThreadingHTTPServer:
    config = Config(log_dir, webui_dir, user, password)
    if not _is_loopback(host) and not config.auth_enabled:
        raise SystemExit(
            f"Refusing to bind to {host}: the console exposes captured credentials and attacker "
            "commands. Set VENOM_CONSOLE_USER and VENOM_CONSOLE_PASSWORD, or bind to 127.0.0.1 "
            "and reach it over an SSH tunnel."
        )
    httpd = ThreadingHTTPServer((host, port), make_handler(config))
    httpd.daemon_threads = True
    return httpd


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    parser = argparse.ArgumentParser(description="VENOM operator console + read-only API")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="bind port (default 8080)")
    parser.add_argument("--log-dir", default=str(DEFAULT_LOG_DIR), help="honeypot log directory")
    args = parser.parse_args()

    httpd = build_server(
        args.host, args.port, Path(args.log_dir),
        user=os.environ.get("VENOM_CONSOLE_USER"),
        password=os.environ.get("VENOM_CONSOLE_PASSWORD"),
    )
    log.info("VENOM console on http://%s:%d  (logs: %s, auth: %s)",
             args.host, httpd.server_address[1], args.log_dir,
             "on" if os.environ.get("VENOM_CONSOLE_USER") and os.environ.get("VENOM_CONSOLE_PASSWORD") else "off")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
