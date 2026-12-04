<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=28&duration=2800&pause=1200&color=39FF14&center=true&vCenter=true&width=700&lines=VENOM;Vulnerability+Engagement+%26+Network+Observation+Matrix;Deploy+a+honeypot.+Watch+everything.;Classify.+Report.+Block.;Never+hack+back." alt="Typing SVG" />

<br/>

![Python](https://img.shields.io/badge/Python-3.10%2B-39FF14?style=for-the-badge&logo=python&logoColor=black)
![Status](https://img.shields.io/badge/status-Stage%201%3A%20In%20Progress-yellow?style=for-the-badge)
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
- [ ] **Stage 2 — Rule-based classifier** — reads honeypot JSON logs, emits
      attack labels (brute force, recon, etc.) ← **current step**
- [ ] **Stage 3 — Auto-block** — classifier flags an IP → `iptables`/`ufw`
      rule applied automatically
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

---

## Operator console

A dashboard mock lives in `webui/index.html` — live session feed, threat
breakdown, and setup steps for connecting your own network. Static example
data for now; see `webui/README.md` for what it takes to wire it to real
honeypot logs once the classifier (Stage 2) exists.

---

## Deployment

Run on a cheap cloud VM **you own**, exposed to the public internet — real
scanners and bots will find it within hours on their own.

> ⚠️ **Never deploy on your home network.**

---

## Why "VENOM"?

**V**ulnerability **E**ngagement & **N**etwork **O**bservation **M**atrix —
picked over COBRA, VIPER, TRAPDOOR, HYDRA, and a dozen other snake/sentry names
that didn't make the cut.

---

<div align="center">

*Built to watch, not to strike back.*

</div>
