# VENOM Operator Console

A single-page dashboard for watching honeypot activity at a glance.

**Status:** static mock. The session feed, threat level, and stats on this
page are example data, not live log output — Stage 2 (the classifier) hasn't
shipped yet, so there's nothing to wire it to.

Open `index.html` in a browser to view it as-is. Once the classifier and
session logs exist, this page should fetch from `logs/ssh_honeypot_*.jsonl`
(or a small API in front of them) instead of using the hardcoded `sessions`
array in its inline script.
