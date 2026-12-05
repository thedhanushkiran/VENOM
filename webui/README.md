# VENOM Operator Console

A single-page dashboard for watching honeypot activity at a glance. It is a
live view of the real session logs, not a mock.

```bash
python3 api/server.py        # serves this folder + the API on http://127.0.0.1:8080
```

## Files

| File | Role |
|---|---|
| `index.html` | markup only. No inline script, handlers or styles (strict CSP). |
| `style.css` | design tokens and layout. No third-party fonts or requests. |
| `app.js` | polls `/api/overview` every 5 s and renders it. |

## Where the numbers come from

Everything on the page is computed server-side from `logs/ssh_honeypot_*.jsonl`
and `logs/heartbeat.json`:

- **trap status / uptime** — heartbeat freshness (≤ 20 s old = armed)
- **threat level** — see the formula in the top-level README
- **breakdown, vitals, top sources, feed** — the classifier's output over the last 24 h
  (the feed lists the newest 50 sessions from the last 48 h)

With no data the console shows empty states. If the API is unreachable it says
so and keeps retrying with backoff instead of showing stale numbers as current.

## Rules for changing it

- Render attacker-controlled strings (usernames, passwords, commands) with
  `textContent` only. Never `innerHTML`, never into a class name or attribute.
  `tests/test_api.py::ConsoleStaticTests` fails the build if a sink appears.
- Do not add external URLs (fonts, CDNs, analytics). The console handles
  attacker data and should talk to its own origin only.
- Do not seed sample data. Use the test suite's fixtures for that.
