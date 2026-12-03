#!/usr/bin/env python3
"""
ssh_honeypot.py — VENOM Stage 1: fake SSH honeypot.

Accepts ANY username/password combination, drops the attacker into a fake
interactive shell (see fake_shell.py), and logs the whole session as
structured JSON (see session_logger.py).

This server never executes attacker input against the real system, never
connects out to anything the attacker references, and never touches a real
shell, filesystem or process. It only returns templated text.

Usage:
    python3 ssh_honeypot.py [--host 0.0.0.0] [--port 2222] [--key host_key]

Run on a VM you own, never on your home network/LAN (see README).
"""

from __future__ import annotations
import argparse
import logging
import os
import socket
import sys
import threading
from pathlib import Path

import paramiko

from fake_shell import FakeShell
from session_logger import SessionRecord

HERE = Path(__file__).resolve().parent
DEFAULT_HOST_KEY = HERE / "host_key.pem"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("venom.ssh_honeypot")

BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"


def _ensure_host_key(path: Path) -> paramiko.RSAKey:
    if path.exists():
        return paramiko.RSAKey(filename=str(path))
    log.info("No host key found at %s — generating one (one-time).", path)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    return key


class HoneypotServer(paramiko.ServerInterface):
    """paramiko server-side callbacks: auth always succeeds, shell channel always granted."""

    def __init__(self, session: SessionRecord):
        self.session = session
        self.event = threading.Event()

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
        # Log the attempt as a failed password-style entry for visibility, then
        # reject so the client falls back to password auth, which we always accept.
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
        self.session.log_command(command.decode(errors="replace"))
        try:
            channel.send(b"\n")
        except Exception:
            pass
        self.event.set()
        self._exec_only = command.decode(errors="replace")
        return True


def handle_client(client_sock: socket.socket, addr: tuple, host_key: paramiko.RSAKey):
    src_ip, src_port = addr
    transport = None
    session = SessionRecord(src_ip=src_ip, src_port=src_port, dst_port=client_sock.getsockname()[1])

    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = BANNER
        transport.add_server_key(host_key)

        server = HoneypotServer(session)
        try:
            transport.start_server(server=server)
        except paramiko.SSHException:
            log.info("[%s] SSH negotiation failed", src_ip)
            session.close(reason="handshake_failed")
            return

        session.client_version = transport.remote_version or ""

        channel = transport.accept(20)
        if channel is None:
            log.info("[%s] No channel opened (banner-grab or scanner)", src_ip)
            session.close(reason="no_channel")
            return

        server.event.wait(10)

        if getattr(server, "_exec_only", None) is not None:
            # exec-mode client (e.g. `ssh host command`) — already logged, just close.
            channel.send(b"\n")
            channel.close()
            session.close(reason="exec_command")
            return

        username = getattr(server, "_accepted_username", "root")
        shell = FakeShell(username)

        channel.send(f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n".encode())
        channel.send(shell.prompt.encode())

        buf = b""
        while True:
            try:
                data = channel.recv(1024)
            except Exception:
                break
            if not data:
                break

            # Handle basic line editing (backspace) and echo back like a real TTY.
            for byte in data:
                b = bytes([byte])
                if b in (b"\r", b"\n"):
                    channel.send(b"\r\n")
                    line = buf.decode(errors="replace")
                    buf = b""
                    if line.strip():
                        session.log_command(line.strip())
                        output = shell.run(line.strip())
                        if output == "__EXIT__":
                            channel.send(b"logout\r\n")
                            channel.close()
                            session.close(reason="client_exit_command")
                            return
                        if output:
                            channel.send(output.replace("\n", "\r\n").encode() + b"\r\n")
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
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            client_sock.close()
        except Exception:
            pass


def serve(host: str, port: int, key_path: Path):
    host_key = _ensure_host_key(key_path)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(100)

    log.info("VENOM SSH honeypot listening on %s:%d", host, port)
    log.info("Logging sessions to logs/ssh_honeypot_<date>.jsonl")

    try:
        while True:
            client_sock, addr = sock.accept()
            log.info("Connection from %s:%d", *addr)
            t = threading.Thread(target=handle_client, args=(client_sock, addr, host_key), daemon=True)
            t.start()
    except KeyboardInterrupt:
        log.info("Shutting down.")
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="VENOM fake SSH honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="bind port (default 2222)")
    parser.add_argument("--key", default=str(DEFAULT_HOST_KEY), help="path to RSA host key (auto-generated if missing)")
    args = parser.parse_args()

    serve(args.host, args.port, Path(args.key))


if __name__ == "__main__":
    main()
