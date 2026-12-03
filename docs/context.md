# Project VENOM — Context

**V**ulnerability **E**ngagement & **N**etwork **O**bservation **M**atrix

## Goal
Detect any attack hitting a honeypot, classify/label it, generate a report, and
cut off the attacker's progression — via blocking/tarpitting on your own system.
**Not hack-back** (illegal, and attacker IPs are often spoofed/proxied/innocent
third parties — ruled out explicitly).

## Architecture
```
Honeypots (fake SSH / web login / DB / file share)
   → Rule-based classifier (brute force, SQLi, XSS, path traversal, recon, etc.)
   → Local LLM (Ollama — Llama 3.1 8B / Mistral 7B) for:
        - summarizing ambiguous sessions in plain English
        - labeling attacker "stage" (recon / access attempt / post-access)
   → Auto-report generator (daily PDF/HTML)
   → Auto-response (iptables/ufw block, tarpitting, deeper deception)
```

**Design rule:** rules handle fast/certain detection; the local LLM only handles
fuzzy/explain-it-to-a-human cases. Keeps it fast, avoids over-relying on an LLM
for security-critical calls.

Local model serving: **Ollama**, run locally (`ollama pull llama3.1:8b`,
API at `localhost:11434`). Your RTX 5050 handles any of these quantized (4-bit).

## Build order
1. **Stage 1 (next step, not yet built):** fake SSH honeypot in Python
   (paramiko/twisted), accept any username/password, log structured JSON
   (time, src_ip, username, password, commands typed in fake shell)
2. Rule-based classifier reading those JSON logs → attack labels
3. Auto-block script: classifier flags IP → iptables/ufw rule
4. Daily report generator (rules + local-LLM summaries → PDF/HTML)
5. Add web + DB honeypots, extend the ruleset
6. Session/sequence-based attacker profiling across honeypots — the
   research-flavored contribution: reconstruct attacker *behavioral* kill-chain
   stages from what they actually typed into the fake shell

## Deploy notes
Run on a cheap cloud VM you own, exposed to the internet — real scanners/bots
hit it within hours on their own. Never on your home network.

## Alternate names generated (if renaming later)
COBRA, VIPER, FANG, TRAPDOOR, HYDRA, RAVEN, TALON, KRAIT, STINGER, ASPIC,
GARGOYLE, FALCONEYE, BLACKWATCH, NIGHTHAWK, SCORPION, MAMBA, WASP, SENTRY,
HoneyTrace, TrapNet, ChainBreaker, AEGIS-Local, SENTINEL-X — VENOM was the
one picked.

## Where we left off
Next concrete step: write Stage 1, the fake SSH honeypot script.
