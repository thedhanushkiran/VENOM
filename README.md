<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=28&duration=2800&pause=1200&color=39FF14&center=true&vCenter=true&width=700&lines=VENOM;Vulnerability+Engagement+%26+Network+Observation+Matrix;Deploy+a+honeypot.+Watch+everything.;Classify.+Report.+Block.;Never+hack+back." alt="Typing SVG" />

<br/>

![Python](https://img.shields.io/badge/Python-3.10%2B-39FF14?style=for-the-badge&logo=python&logoColor=black)
![Status](https://img.shields.io/badge/status-Stages%201--2%20%2B%20console-39FF14?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-black?style=for-the-badge)
![Ethics](https://img.shields.io/badge/hack--back-NEVER-red?style=for-the-badge)

</div>

---

## What is VENOM?

VENOM is a self-hosted honeypot pipeline that **detects, classifies, reports, and
blocks** attackers — entirely on infrastructure you own. It never reaches out to
touch the attacker's system. No hack-back, no scanning back, no retaliation.
Attacker IPs are routinely spoofed, proxied, or belong to innocent compromised
third parties — acting on them directly would be both illegal and wrong.

```
Honeypots (fake SSH / web login / DB / file share)
        │
        ▼
Rule-based classifier  ──  brute force · SQLi · XSS · path traversal · recon
        │
        ▼
Local LLM (Ollama)  ──  plain-English summaries of ambiguous sessions
        │                labels attacker "stage" (recon / access / post-access)
        ▼
Auto-report generator  ──  daily PDF / HTML
        │
        ▼
Auto-response  ──  iptables/ufw block · tarpitting · deeper deception
```

**Design rule:** rules handle fast, certain detection. The local LLM only
handles the fuzzy, "explain-it-to-a-human" cases. Security-critical decisions
never depend solely on an LLM call.

---

## Stack

| Layer | Tech |
|---|---|
| Honeypot | Python (`paramiko` / `twisted`) |
| Classifier | Rule-based, reading structured JSON logs |
| Local inference | [Ollama](https://ollama.com) — Llama 3.1 8B / Mistral 7B, 4-bit quantized |
| Reporting | Auto-generated PDF/HTML, daily |
| Response | `iptables` / `ufw`, tarpitting |

Runs locally on consumer GPU hardware (tested target: RTX 5050, 4-bit quant).

---

## Roadmap

- [x] **Stage 1 — Fake SSH honeypot** — accepts any username/password, logs
      structured JSON (`time`, `src_ip`, `username`, `password`, commands
      typed into the fake shell)
- [x] **Stage 2 — Rule-based classifier** — reads honeypot JSON logs, emits
      attack labels with kill-chain stage and the reasons behind each call,
      correlating guesses across sessions by source IP. Plus a read-only API
      and a live operator console.
- [ ] **Stage 3 — Auto-block** — classifier flags an IP → `iptables`/`ufw`
      rule applied automatically ← **next step**
- [ ] **Stage 4 — Daily report generator** — rules + local-LLM summaries →
      PDF/HTML
- [ ] **Stage 5 — More honeypots** — web login + DB honeypots, extended
      ruleset
- [ ] **Stage 6 — Behavioral attacker profiling** — reconstruct attacker
      *kill-chain* stages from session/sequence data across honeypots
      (the research-flavored contribution)

---

## Running Stage 1 (SSH honeypot)

```bash
pip install -r requirements.txt
cd honeypots
python3 ssh_honeypot.py --host 0.0.0.0 --port 2222
```

A host key is auto-generated on first run (`honeypots/host_key.pem`, gitignored).
Point an attacker (or yourself, for testing) at it:

```bash
ssh any_user@your-host -p 2222
```

Any username/password is accepted. Every session — auth attempts, every
command typed in the fake shell, timestamps, source IP — is appended as one
JSON line to `logs/ssh_honeypot_<date>.jsonl`.

```bash
tail -f logs/ssh_honeypot_*.jsonl | jq .
```

Built-in limits keep a hostile client from exhausting the box: 200 concurrent
connections (10 per source IP), handshake/auth/idle timeouts, a 5-minute cap
per session, 200 commands per session and 1 KiB per input line. The honeypot
writes `logs/heartbeat.json` every 5 s so the console can report real status.

---

## Stage 2 — classifier

`classifier/classifier.py` reads the JSONL logs and labels every session:

| Label | Meaning | Kill-chain stage |
|---|---|---|
| `scanner` | connection with no real credential attempt and no commands | recon |
| `brute_force` | ≥ 5 password attempts from one IP within 10 min, counted **across sessions** (bots reconnect per guess) | access attempt |
| `discovery` | got a shell, enumerated the host | post-access |
| `intrusion` | payload download, persistence, escalation, reverse-shell patterns | post-access |

Rules only — no model is involved in any call. Every label carries its
reasons. A session is only `brute_force` if it contributed guesses itself, so
credential-less probes from a guessing IP stay `scanner`. The threat score is
`100 · (1 − e^(−w/40))`, where `w` sums per-session weights (scanner 0.5,
brute force 1, discovery 3, intrusion 8) over the last 24 h.

---

## Operator console

```bash
python3 api/server.py            # http://127.0.0.1:8080
```

A live view of the real logs: session feed, 24 h threat level and trend,
breakdown, vitals (sessions, unique IPs, credentials captured, honeypot
uptime) and top sources. Every figure is computed from your log files and the
honeypot heartbeat. With no data it shows empty states, never placeholders.

- **Read-only and local by default.** Binds to `127.0.0.1`. Reach it from your
  machine with `ssh -L 8080:127.0.0.1:8080 you@vm`.
- **Binding elsewhere requires auth.** The server refuses to start on a
  non-loopback address unless `VENOM_CONSOLE_USER` and
  `VENOM_CONSOLE_PASSWORD` are set (HTTP Basic). Basic auth is cleartext over
  plain HTTP, so put TLS in front (reverse proxy) or use the tunnel.
- **Attacker data is never trusted.** Usernames, passwords and commands are
  rendered with `textContent` only, served under a strict CSP (no inline
  script, no third-party requests), and tests fail the build if an HTML
  injection sink or mock value is reintroduced.

API: `GET /api/overview`, `GET /api/sessions?limit=&label=&ip=`, `GET /healthz`.

---

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

Unit tests cover the classifier, API, auth and console safety guards. The
end-to-end tests start the real honeypot and drive it with real SSH clients.

---

## Deployment

See `deploy/` for hardened systemd unit templates (non-root user, read-only
filesystem except `logs/`).

Run on a cheap cloud VM **you own**, exposed to the public internet — real
scanners and bots will find it within hours on their own. Move your real SSH
daemon off the ports you expose.

> ⚠️ **Never deploy on your home network.**

Logs contain attacker-supplied strings and any credentials they tried. They
are gitignored; keep them that way.

---

## Why "VENOM"?

**V**ulnerability **E**ngagement & **N**etwork **O**bservation **M**atrix —
picked over COBRA, VIPER, TRAPDOOR, HYDRA, and a dozen other snake/sentry names
that didn't make the cut.

---

<div align="center">

*Built to watch, not to strike back.*

</div>
