#!/usr/bin/env python3
"""
ssh_honeypot.py — VENOM Stage 1: fake SSH honeypot.

Accepts ANY username/password combination, drops the attacker into a fake
interactive shell (see fake_shell.py), and logs the whole session as
structured JSON (see session_logger.py).

This server never executes attacker input against the real system, never
connects out to anything the attacker references, and never touches a real
shell, filesystem or process. It only returns templated text.

Resource limits (all attacker-reachable, so all bounded):
  * global and per-source-IP concurrent connection caps
  * handshake / auth / idle timeouts
  * hard cap on session duration, commands per session and line length

Usage:
    python3 ssh_honeypot.py [--host 0.0.0.0] [--port 2222] [--key host_key.pem]

Run on a VM you own, never on your home network/LAN (see README).
"""

from __future__ import annotations
import argparse
import logging
import signal
import socket
import threading
import time
from collections import defaultdict
from pathlib import Path

import paramiko

from fake_shell import FakeShell
from heartbeat import Heartbeat
from session_logger import LOG_DIR, SessionRecord

HERE = Path(__file__).resolve().parent
DEFAULT_HOST_KEY = HERE / "host_key.pem"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("venom.ssh_honeypot")

BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"

# ---- limits -----------------------------------------------------------------
MAX_CONNECTIONS = 200          # concurrent connections, all sources
MAX_CONNECTIONS_PER_IP = 10    # concurrent connections, one source
SESSION_MAX_SECONDS = 300      # hard cap on a single session
IDLE_TIMEOUT_SECONDS = 60      # no input from client for this long -> drop
CHANNEL_POLL_SECONDS = 5       # recv() wake-up interval for deadline checks
MAX_COMMANDS_PER_SESSION = 200
MAX_LINE_LENGTH = 1024
HANDSHAKE_TIMEOUT_SECONDS = 15
AUTH_TIMEOUT_SECONDS = 30
CHANNEL_ACCEPT_TIMEOUT_SECONDS = 20


def _ensure_host_key(path: Path) -> paramiko.RSAKey:
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    log.info("No host key found at %s — generating one (one-time).", path)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    return key


class ConnectionLimiter:
    """Thread-safe global + per-IP concurrent connection accounting.

    acquire() and release() must be paired exactly once per accepted socket;
    handle_client's caller (_run_client) owns that pairing so a handler path
    can never release twice.
    """

    def __init__(self, max_total: int, max_per_ip: int):
        self._max_total = max_total
        self._max_per_ip = max_per_ip
        self._lock = threading.Lock()
        self._total = 0
        self._per_ip: dict[str, int] = defaultdict(int)

    def acquire(self, ip: str) -> bool:
        with self._lock:
            if self._total >= self._max_total or self._per_ip[ip] >= self._max_per_ip:
                return False
            self._total += 1
            self._per_ip[ip] += 1
            return True

    def release(self, ip: str) -> None:
        with self._lock:
            self._total = max(0, self._total - 1)
            remaining = self._per_ip[ip] - 1
            if remaining <= 0:
                self._per_ip.pop(ip, None)
            else:
                self._per_ip[ip] = remaining

    @property
    def active(self) -> int:
        with self._lock:
            return self._total


class HoneypotServer(paramiko.ServerInterface):
    """paramiko server-side callbacks: auth always succeeds, shell channel always granted."""

    def __init__(self, session: SessionRecord):
        self.session = session
        self.event = threading.Event()
        self._accepted_username: str | None = None
        self._exec_only: str | None = None

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        # Accept everything — that's the point of the trap. Log every attempt.
        self.session.log_auth_attempt(username, password, accepted=True)
        self._accepted_username = username
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        # Log the attempt for visibility, then reject so the client falls back
        # to password auth, which we always accept.
        self.session.log_auth_attempt(username, "<pubkey_auth_attempt>", accepted=False)
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        # Some scanners/bots run a single command instead of an interactive shell.
        text = command.decode(errors="replace")
        self.session.log_command(text)
        try:
            channel.send(b"\n")
        except Exception:
            pass
        self._exec_only = text
        self.event.set()
        return True


def handle_client(client_sock: socket.socket, addr: tuple, host_key: paramiko.RSAKey):
    """Serve one connection. Never raises; always closes the session record and sockets."""
    src_ip, src_port = addr[0], addr[1]
    transport = None
    session = SessionRecord(src_ip=src_ip, src_port=src_port, dst_port=client_sock.getsockname()[1])

    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = BANNER
        transport.banner_timeout = HANDSHAKE_TIMEOUT_SECONDS
        transport.handshake_timeout = HANDSHAKE_TIMEOUT_SECONDS
        transport.auth_timeout = AUTH_TIMEOUT_SECONDS
        transport.add_server_key(host_key)

        server = HoneypotServer(session)
        try:
            transport.start_server(server=server)
        except paramiko.SSHException:
            log.info("[%s] SSH negotiation failed", src_ip)
            session.close(reason="handshake_failed")
            return

        session.client_version = transport.remote_version or ""

        channel = transport.accept(CHANNEL_ACCEPT_TIMEOUT_SECONDS)
        if channel is None:
            log.info("[%s] No channel opened (banner-grab or scanner)", src_ip)
            session.close(reason="no_channel")
            return

        server.event.wait(10)

        if server._exec_only is not None:
            # exec-mode client (e.g. `ssh host command`) — already logged, just close.
            channel.send(b"\n")
            channel.close()
            session.close(reason="exec_command")
            return

        username = server._accepted_username or "root"
        shell = FakeShell(username)

        channel.send(b"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n")
        channel.send(shell.prompt.encode())

        channel.settimeout(CHANNEL_POLL_SECONDS)
        deadline = time.monotonic() + SESSION_MAX_SECONDS
        last_input = time.monotonic()
        commands_run = 0
        buf = b""

        while True:
            now = time.monotonic()
            if now >= deadline:
                channel.send(b"\r\nConnection closed: session time limit reached.\r\n")
                session.close(reason="max_duration")
                return
            if now - last_input >= IDLE_TIMEOUT_SECONDS:
                session.close(reason="idle_timeout")
                return

            try:
                data = channel.recv(1024)
            except socket.timeout:
                continue  # wake-up to re-check deadline / idle limits
            except Exception:
                break
            if not data:
                break
            last_input = time.monotonic()

            # Handle basic line editing (backspace) and echo back like a real TTY.
            for byte in data:
                b = bytes([byte])
                if b in (b"\r", b"\n"):
                    channel.send(b"\r\n")
                    line = buf.decode(errors="replace")
                    buf = b""
                    if line.strip():
                        session.log_command(line.strip())
                        commands_run += 1
                        output = shell.run(line.strip())
                        if output == "__EXIT__":
                            channel.send(b"logout\r\n")
                            channel.close()
                            session.close(reason="client_exit_command")
                            return
                        if output:
                            channel.send(output.replace("\n", "\r\n").encode() + b"\r\n")
                        if commands_run >= MAX_COMMANDS_PER_SESSION:
                            channel.send(b"Connection closed: command limit reached.\r\n")
                            session.close(reason="command_limit")
                            return
                    channel.send(shell.prompt.encode())
                elif b in (b"\x7f", b"\x08"):  # backspace/delete
                    if buf:
                        buf = buf[:-1]
                        channel.send(b"\x08 \x08")
                elif b == b"\x03":  # Ctrl-C
                    channel.send(b"^C\r\n")
                    buf = b""
                    channel.send(shell.prompt.encode())
                elif 32 <= byte < 127:
                    if len(buf) < MAX_LINE_LENGTH:
                        buf += b
                        channel.send(b)
                # else: ignore other control bytes/escape sequences silently

        session.close(reason="client_closed")

    except (EOFError, ConnectionResetError, paramiko.SSHException) as e:
        log.info("[%s] Session ended: %s", src_ip, e)
        session.close(reason=f"error:{type(e).__name__}")
    except Exception as e:
        log.exception("[%s] Unexpected error", src_ip)
        session.close(reason=f"error:{type(e).__name__}")
    finally:
        # close() is idempotent, so this only writes if no branch above already did.
        session.close(reason="closed")
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            client_sock.close()
        except Exception:
            pass


def _run_client(limiter: ConnectionLimiter, client_sock, addr, host_key):
    """Thread entry point: owns the single release() matching the accept-time acquire()."""
    try:
        handle_client(client_sock, addr, host_key)
    finally:
        limiter.release(addr[0])


def serve(host: str, port: int, key_path: Path):
    host_key = _ensure_host_key(key_path)
    limiter = ConnectionLimiter(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP)
    stop = threading.Event()

    def _request_stop(signum, _frame):
        log.info("Signal %s received, shutting down.", signum)
        stop.set()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _request_stop)
        signal.signal(signal.SIGTERM, _request_stop)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(100)
    sock.settimeout(1.0)  # lets the accept loop notice the stop flag

    bound_port = sock.getsockname()[1]
    heartbeat = Heartbeat(LOG_DIR, host, bound_port)
    heartbeat.start()

    log.info("VENOM SSH honeypot listening on %s:%d", host, bound_port)
    log.info("Logging sessions to %s", LOG_DIR / "ssh_honeypot_<date>.jsonl")

    try:
        while not stop.is_set():
            try:
                client_sock, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            if not limiter.acquire(addr[0]):
                log.warning("Connection limit reached, dropping %s:%d", *addr)
                try:
                    client_sock.close()
                except Exception:
                    pass
                continue

            log.info("Connection from %s:%d (active=%d)", addr[0], addr[1], limiter.active)
            try:
                t = threading.Thread(
                    target=_run_client,
                    args=(limiter, client_sock, addr, host_key),
                    daemon=True,
                )
                t.start()
            except Exception:
                # Thread could not start: nothing will release for us, so do it here.
                limiter.release(addr[0])
                try:
                    client_sock.close()
                except Exception:
                    pass
                log.exception("Failed to start handler thread")
    finally:
        heartbeat.stop()
        sock.close()
        log.info("Stopped.")


def main():
    parser = argparse.ArgumentParser(description="VENOM fake SSH honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="bind port (default 2222)")
    parser.add_argument("--key", default=str(DEFAULT_HOST_KEY), help="path to RSA host key (auto-generated if missing)")
    args = parser.parse_args()

    serve(args.host, args.port, Path(args.key))


if __name__ == "__main__":
    main()
