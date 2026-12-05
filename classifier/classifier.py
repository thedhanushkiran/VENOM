"""
classifier.py — VENOM Stage 2: rule-based session classifier.

Reads the honeypot's JSONL session logs and assigns every session a label,
an attacker "stage", a severity and the human-readable reasons behind the call.
Rules only; no model is involved in any security-relevant decision.

Labels (lowest -> highest severity):
    scanner      connection with no real credential attempt and no commands
                 (banner grab, failed handshake, port probe, pubkey-only probe)
    brute_force  repeated password guessing from one source IP. Counted across
                 sessions, because bots reconnect once per guess and a single
                 session never shows the pattern on its own.
    discovery    attacker got a shell and ran enumeration commands
    intrusion    attacker tried to fetch/run payloads, persist, or escalate

Stages map the label onto the kill chain:
    scanner -> recon, brute_force -> access_attempt, discovery/intrusion -> post_access

Everything read from the logs is attacker-controlled. Output strings are
length-capped and stripped of control characters before they leave this module.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

log = logging.getLogger("venom.classifier")

# ---- labels -----------------------------------------------------------------
SCANNER = "scanner"
BRUTE_FORCE = "brute_force"
DISCOVERY = "discovery"
INTRUSION = "intrusion"

LABELS = (SCANNER, BRUTE_FORCE, DISCOVERY, INTRUSION)

SEVERITY = {SCANNER: 1, BRUTE_FORCE: 2, DISCOVERY: 3, INTRUSION: 4}
STAGE = {
    SCANNER: "recon",
    BRUTE_FORCE: "access_attempt",
    DISCOVERY: "post_access",
    INTRUSION: "post_access",
}

# ---- tunables ---------------------------------------------------------------
BRUTE_FORCE_MIN_ATTEMPTS = 5                     # password attempts from one IP ...
BRUTE_FORCE_WINDOW = timedelta(minutes=10)       # ... within this window
PUBKEY_SENTINEL = "<pubkey_auth_attempt>"        # written by the honeypot for key probes

# Threat score: 100 * (1 - exp(-w / K)) where w = sum of per-session weights
# over the window. Smooth, bounded to 0-100, and one intrusion outweighs many scans.
SCORE_WEIGHT = {SCANNER: 0.5, BRUTE_FORCE: 1.0, DISCOVERY: 3.0, INTRUSION: 8.0}
SCORE_K = 40.0

# ---- input safety limits ----------------------------------------------------
MAX_LINE_BYTES = 512 * 1024      # skip absurd lines instead of parsing them
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_OUT_FIELD = 256              # cap on any attacker string we emit
MAX_OUT_COMMANDS = 8             # commands shown per session
MAX_MATCH_LEN = 1024             # classify on up to this much of each command, so a
                                 # payload can't hide behind 300 characters of padding
MAX_KEPT_COMMANDS = 100          # commands retained per session for classification
MAX_KEPT_CREDENTIALS = 5         # credential pairs retained per session for display

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")

# ---- command rules ----------------------------------------------------------
# Intrusion: fetching payloads, running them, persistence, escalation, tampering.
_INTRUSION_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(wget|curl|tftp|ftpget|fetch)\b.*(https?://|ftp://|\d{1,3}(\.\d{1,3}){3})", re.I), "payload download attempt"),
    (re.compile(r"\b(wget|curl)\b", re.I), "payload download tool used"),
    (re.compile(r"\|\s*(sudo\s+)?(ba|z|da)?sh\b", re.I), "pipes content into a shell"),
    (re.compile(r"\bchmod\s+(\+x|[0-7]*7[0-7]*)\b", re.I), "makes a file executable"),
    (re.compile(r"\b(nohup|setsid|screen\s+-dm)\b", re.I), "starts a detached process"),
    (re.compile(r"\bcrontab\b|/etc/cron", re.I), "touches cron (persistence)"),
    (re.compile(r"authorized_keys", re.I), "touches authorized_keys (persistence)"),
    # Command position only, so `cat /etc/passwd` stays a discovery command.
    (re.compile(r"(^|\|)\s*(sudo\s+)?(useradd|adduser|usermod|passwd|chpasswd)\b", re.I), "modifies user accounts"),
    (re.compile(r"\b(rm\s+-[a-z]*r[a-z]*f?|rm\s+-[a-z]*f[a-z]*r)\b", re.I), "recursive delete"),
    (re.compile(r"\b(history\s+-c|unset\s+HISTFILE|export\s+HISTFILE=/dev/null)\b", re.I), "clears shell history"),
    (re.compile(r"/dev/(tcp|udp)/", re.I), "raw socket reverse-shell pattern"),
    (re.compile(r"\b(nc|ncat|netcat)\b.*\s-[a-z]*e\b", re.I), "netcat with exec (reverse shell)"),
    (re.compile(r"\bbase64\s+(-d|--decode)\b", re.I), "decodes an obfuscated payload"),
    (re.compile(r"\b(busybox|python[0-9.]*\s+-c|perl\s+-e)\b", re.I), "inline interpreter / busybox execution"),
    (re.compile(r"\b(sudo|su)\b", re.I), "privilege escalation attempt"),
    (re.compile(r"\b(iptables|ufw|setenforce|systemctl\s+(stop|disable))\b", re.I), "tampers with defences"),
    (re.compile(r"\b(xmrig|minerd|cpuminer|stratum\+tcp)\b", re.I), "cryptominer indicator"),
]

# Discovery: enumerating the host. Anything else typed in the shell also counts.
_DISCOVERY_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^(whoami|id|hostname|uname|uptime|pwd|w|who|last|env|printenv|lscpu|nproc|free|df)\b", re.I), "host/user enumeration"),
    (re.compile(r"/etc/(passwd|shadow|hosts|issue|os-release)|/proc/(cpuinfo|meminfo|version)", re.I), "reads system files"),
    (re.compile(r"^(ls|cd|find|locate)\b", re.I), "filesystem exploration"),
    (re.compile(r"^(ps|top|netstat|ss|ifconfig|ip\s+(a|addr|route|r)|arp)\b", re.I), "process/network enumeration"),
    (re.compile(r"^(cat|less|more|head|tail|grep)\b", re.I), "reads files"),
    (re.compile(r"^(history)\b", re.I), "reads shell history"),
]


@dataclass
class Session:
    """A parsed, sanitised honeypot session plus its classification."""
    session_id: str
    start_time: datetime
    end_time: datetime | None
    src_ip: str
    src_port: int
    dst_port: int
    client_version: str
    disconnect_reason: str
    password_attempts: int
    pubkey_attempts: int
    usernames: list[str]
    passwords: list[str]
    commands: list[str]
    command_total: int = 0
    label: str = SCANNER
    reasons: list[str] = field(default_factory=list)
    ip_window_attempts: int = 0

    @property
    def stage(self) -> str:
        return STAGE[self.label]

    @property
    def severity(self) -> int:
        return SEVERITY[self.label]

    @property
    def duration_s(self) -> float | None:
        if self.end_time is None:
            return None
        return max(0.0, (self.end_time - self.start_time).total_seconds())

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration_s": None if self.duration_s is None else round(self.duration_s, 1),
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "client_version": self.client_version,
            "disconnect_reason": self.disconnect_reason,
            "label": self.label,
            "stage": self.stage,
            "severity": self.severity,
            "reasons": list(self.reasons),
            "password_attempts": self.password_attempts,
            "pubkey_attempts": self.pubkey_attempts,
            "ip_window_attempts": self.ip_window_attempts,
            "username": self.usernames[0] if self.usernames else None,
            "password": self.passwords[0] if self.passwords else None,
            "command_count": self.command_total,
            "commands": [clean_text(c, MAX_OUT_FIELD) for c in self.commands[:MAX_OUT_COMMANDS]],
        }


# ---- sanitising / parsing ---------------------------------------------------

def clean_text(value: object, limit: int = MAX_OUT_FIELD) -> str:
    """Make an attacker-controlled value safe to store and display.

    Replaces control and bidi-override characters (log/terminal injection) and
    caps length. HTML escaping is the renderer's job; the console uses
    textContent so nothing is ever parsed as markup.
    """
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = _CONTROL_CHARS.sub("�", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _parse_ts(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_int(value: object, default: int = 0) -> int:
    try:
        n = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    return n if 0 <= n <= 2**31 else default


def _valid_ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def parse_record(raw: object) -> Session | None:
    """Turn one decoded JSON log record into a Session, or None if it is unusable."""
    if not isinstance(raw, dict):
        return None
    start = _parse_ts(raw.get("start_time"))
    ip = _valid_ip(raw.get("src_ip"))
    if start is None or ip is None:
        return None

    auth = raw.get("auth_attempts")
    cmds = raw.get("commands")
    auth = auth if isinstance(auth, list) else []
    cmds = cmds if isinstance(cmds, list) else []

    usernames: list[str] = []
    passwords: list[str] = []
    password_attempts = 0
    pubkey = 0
    for a in auth:
        if not isinstance(a, dict):
            continue
        pw = a.get("password")
        if pw == PUBKEY_SENTINEL:
            pubkey += 1
            continue
        password_attempts += 1
        if len(usernames) < MAX_KEPT_CREDENTIALS:
            usernames.append(clean_text(a.get("username")))
            passwords.append(clean_text(pw))

    commands: list[str] = []
    command_total = 0
    for c in cmds:
        text = c.get("input") if isinstance(c, dict) else None
        if isinstance(text, str) and text.strip():
            command_total += 1
            if len(commands) < MAX_KEPT_COMMANDS:
                commands.append(clean_text(text.strip(), MAX_MATCH_LEN))

    return Session(
        session_id=clean_text(raw.get("session_id"), 64) or "unknown",
        start_time=start,
        end_time=_parse_ts(raw.get("end_time")),
        src_ip=ip,
        src_port=_safe_int(raw.get("src_port")),
        dst_port=_safe_int(raw.get("dst_port")),
        client_version=clean_text(raw.get("client_version"), 128),
        disconnect_reason=clean_text(raw.get("disconnect_reason"), 64),
        password_attempts=password_attempts,
        pubkey_attempts=pubkey,
        usernames=usernames,
        passwords=passwords,
        commands=commands,
        command_total=command_total,
    )


# ---- classification ---------------------------------------------------------

def _command_verdict(commands: Iterable[str]) -> tuple[str | None, list[str]]:
    """Return (label, reasons) from what the attacker typed, or (None, []) if nothing."""
    cmds = list(commands)
    if not cmds:
        return None, []
    intrusion_reasons: list[str] = []
    discovery_reasons: list[str] = []
    for cmd in cmds:
        # An exec line may chain several commands: judge each fragment.
        for frag in re.split(r";|&&|\|\||\n", cmd):
            frag = frag.strip()
            if not frag:
                continue
            hit = False
            for pattern, why in _INTRUSION_RULES:
                if pattern.search(frag):
                    if why not in intrusion_reasons:
                        intrusion_reasons.append(why)
                    hit = True
            if not hit:
                for pattern, why in _DISCOVERY_RULES:
                    if pattern.search(frag):
                        if why not in discovery_reasons:
                            discovery_reasons.append(why)
                        hit = True
                        break
            if not hit and "interactive shell commands" not in discovery_reasons:
                discovery_reasons.append("interactive shell commands")
    if intrusion_reasons:
        return INTRUSION, intrusion_reasons
    return DISCOVERY, discovery_reasons


def _correlate_by_ip(sessions: list[Session]) -> None:
    """Fill ip_window_attempts: password attempts from the same IP within +/- window.

    This is the cross-session correlation that makes brute force visible when a
    bot opens a fresh connection per guess.
    """
    by_ip: dict[str, list[Session]] = defaultdict(list)
    for s in sessions:
        by_ip[s.src_ip].append(s)

    for group in by_ip.values():
        group.sort(key=lambda s: s.start_time)
        n = len(group)
        lo = 0
        hi = 0
        running = 0  # attempts inside group[lo:hi]
        for i, s in enumerate(group):
            while hi < n and group[hi].start_time - s.start_time <= BRUTE_FORCE_WINDOW:
                running += group[hi].password_attempts
                hi += 1
            while s.start_time - group[lo].start_time > BRUTE_FORCE_WINDOW:
                running -= group[lo].password_attempts
                lo += 1
            s.ip_window_attempts = running


def classify(sessions: list[Session]) -> list[Session]:
    """Label every session in place and return the list. Order is preserved."""
    _correlate_by_ip(sessions)

    for s in sessions:
        verdict, reasons = _command_verdict(s.commands)
        # A session is part of a brute-force run only if it contributed guesses
        # itself. A credential-less connect (banner grab, key probe) from an IP
        # that guessed elsewhere is still just a scanner connection.
        brute = s.password_attempts > 0 and s.ip_window_attempts >= BRUTE_FORCE_MIN_ATTEMPTS
        brute_reason = (
            f"{s.ip_window_attempts} password attempts from this IP within "
            f"{int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} min"
        )

        if verdict == INTRUSION:
            s.label, s.reasons = INTRUSION, reasons
            if brute:
                s.reasons.append(brute_reason)
        elif verdict == DISCOVERY:
            s.label, s.reasons = DISCOVERY, reasons
            if brute:
                s.reasons.append(brute_reason)
        elif brute:
            s.label, s.reasons = BRUTE_FORCE, [brute_reason]
        else:
            # No commands and not part of a guessing run. Only connections that
            # never presented a real password are scanners by definition;
            # a lone login that typed nothing is still reported as a scanner
            # (it reached no post-access behaviour) with that fact in the reason.
            s.label = SCANNER
            if s.password_attempts == 0 and s.pubkey_attempts:
                s.reasons = ["public-key probe, no password attempt"]
            elif s.password_attempts == 0:
                s.reasons = [f"no credentials presented ({s.disconnect_reason or 'closed'})"]
            else:
                s.reasons = ["logged in but ran no commands"]
    return sessions


# ---- log loading ------------------------------------------------------------

_LOGFILE_RE = re.compile(r"^ssh_honeypot_(\d{4}-\d{2}-\d{2})\.jsonl$")


def _logfiles(log_dir: Path, since: datetime | None) -> list[Path]:
    files: list[Path] = []
    try:
        entries = list(log_dir.iterdir())
    except OSError:
        return files
    cutoff_day = (since - timedelta(days=1)).date() if since else None
    for p in entries:
        m = _LOGFILE_RE.match(p.name)
        if not m or not p.is_file():
            continue
        if cutoff_day is not None:
            try:
                if datetime.strptime(m.group(1), "%Y-%m-%d").date() < cutoff_day:
                    continue
            except ValueError:
                continue
        files.append(p)
    return sorted(files)


def load_sessions(log_dir: Path | str, since: datetime | None = None) -> tuple[list[Session], int]:
    """Load, parse and classify sessions. Returns (sessions sorted oldest->newest, skipped_line_count).

    Malformed, oversized or semantically invalid lines are counted and skipped,
    never raised: a single corrupt line must not blind the operator.
    """
    log_dir = Path(log_dir)
    sessions: list[Session] = []
    skipped = 0
    seen_ids: set[str] = set()

    for path in _logfiles(log_dir, since):
        try:
            size = path.stat().st_size
            offset = max(0, size - MAX_FILE_BYTES)
            with open(path, "rb") as fh:
                if offset:
                    fh.seek(offset)
                    fh.readline()  # drop the partial first line
                for line in fh:
                    if len(line) > MAX_LINE_BYTES:
                        skipped += 1
                        continue
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = json.loads(line)
                    except (ValueError, UnicodeDecodeError):
                        skipped += 1
                        continue
                    session = parse_record(raw)
                    if session is None:
                        skipped += 1
                        continue
                    if session.session_id in seen_ids:
                        continue
                    seen_ids.add(session.session_id)
                    if since is not None and session.start_time < since - BRUTE_FORCE_WINDOW:
                        continue  # kept only as correlation context below
                    sessions.append(session)
        except OSError:
            log.exception("Could not read %s", path)

    sessions.sort(key=lambda s: s.start_time)
    classify(sessions)
    if since is not None:
        sessions = [s for s in sessions if s.start_time >= since]
    return sessions, skipped


# ---- aggregation ------------------------------------------------------------

def threat_score(sessions: Iterable[Session]) -> int:
    w = sum(SCORE_WEIGHT[s.label] for s in sessions)
    return int(round(100.0 * (1.0 - math.exp(-w / SCORE_K))))


def summarize(sessions: list[Session], now: datetime, window: timedelta = timedelta(hours=24)) -> dict:
    """Aggregate statistics for [now-window, now] and the window before it."""
    cur_start = now - window
    prev_start = now - 2 * window
    current = [s for s in sessions if cur_start <= s.start_time <= now]
    previous = [s for s in sessions if prev_start <= s.start_time < cur_start]

    counts = {label: 0 for label in LABELS}
    for s in current:
        counts[s.label] += 1
    total = len(current)

    breakdown = [
        {
            "label": label,
            "count": counts[label],
            "percent": round(100.0 * counts[label] / total, 1) if total else 0.0,
        }
        for label in LABELS
    ]

    top_sources: dict[str, dict] = {}
    for s in current:
        entry = top_sources.setdefault(
            s.src_ip, {"src_ip": s.src_ip, "sessions": 0, "max_severity": 0, "label": SCANNER, "last_seen": None}
        )
        entry["sessions"] += 1
        if s.severity > entry["max_severity"]:
            entry["max_severity"] = s.severity
            entry["label"] = s.label
        ts = s.start_time.isoformat()
        if entry["last_seen"] is None or ts > entry["last_seen"]:
            entry["last_seen"] = ts
    top = sorted(top_sources.values(), key=lambda e: (-e["max_severity"], -e["sessions"], e["src_ip"]))[:5]

    return {
        "window_hours": window.total_seconds() / 3600,
        "sessions": total,
        "unique_ips": len({s.src_ip for s in current}),
        "credentials_captured": sum(s.password_attempts for s in current),
        "threat_score": threat_score(current),
        "previous_threat_score": threat_score(previous) if previous else None,
        "previous_sessions": len(previous),
        "breakdown": breakdown,
        "top_sources": top,
    }
