/*
 * VENOM operator console — client.
 *
 * Every number and row on the page comes from /api/overview. Nothing is
 * seeded or simulated: with no data the console shows empty states.
 *
 * Security: the session feed contains attacker-controlled strings (usernames,
 * passwords, shell commands). They are only ever written with textContent, and
 * attacker data never reaches a class name, attribute or innerHTML. The CSP
 * (script-src 'self') is a second layer, not the first.
 */
(function () {
  'use strict';

  var POLL_MS = 5000;
  var MAX_BACKOFF_MS = 30000;
  var FETCH_TIMEOUT_MS = 8000;
  var FEED_LIMIT = 50;
  var COMMANDS_SHOWN = 3;
  var HONEYPOT_CMD = 'python3 honeypots/ssh_honeypot.py --host 0.0.0.0 --port 2222';

  // Labels come from the server as a closed set; map to display text + CSS class here
  // so nothing from the wire is ever used as a class name.
  var LABELS = {
    scanner:     { text: 'scanner',     cls: 'scanner' },
    brute_force: { text: 'brute force', cls: 'brute_force' },
    discovery:   { text: 'discovery',   cls: 'discovery' },
    intrusion:   { text: 'intrusion',   cls: 'intrusion' }
  };
  var LABEL_ORDER = ['scanner', 'brute_force', 'discovery', 'intrusion'];

  var failures = 0;
  var timer = null;
  var inflight = null;

  function $(id) { return document.getElementById(id); }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text !== undefined && text !== null) { n.textContent = String(text); }
    return n;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function pad(n) { return n < 10 ? '0' + n : String(n); }

  function clock(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) { return ''; }
    return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + ' utc';
  }

  function ago(iso, nowMs) {
    var t = new Date(iso).getTime();
    if (isNaN(t)) { return ''; }
    var s = Math.max(0, Math.round((nowMs - t) / 1000));
    if (s < 60) { return s + 's ago'; }
    if (s < 3600) { return Math.floor(s / 60) + 'm ago'; }
    if (s < 86400) { return Math.floor(s / 3600) + 'h ago'; }
    return Math.floor(s / 86400) + 'd ago';
  }

  function uptime(seconds) {
    if (typeof seconds !== 'number') { return '–'; }
    var d = Math.floor(seconds / 86400);
    var h = Math.floor((seconds % 86400) / 3600);
    var m = Math.floor((seconds % 3600) / 60);
    if (d > 0) { return d + 'd ' + pad(h) + 'h'; }
    if (h > 0) { return h + 'h ' + pad(m) + 'm'; }
    if (m > 0) { return m + 'm'; }
    return seconds + 's';
  }

  function num(n) {
    return typeof n === 'number' ? n.toLocaleString('en-US') : '–';
  }

  // ---- rendering ----------------------------------------------------------

  function renderPill(state) {
    var pill = $('trap-pill');
    var known = state === 'armed' || state === 'offline';
    pill.setAttribute('data-state', known ? state : 'checking');
    $('trap-pill-text').textContent = 'trap status: ' + (known ? state : 'unknown');
  }

  function showBanner(message) {
    var b = $('banner');
    if (message) { b.textContent = message; b.hidden = false; } else { b.hidden = true; }
  }

  function renderSession(s, nowMs) {
    var row = el('div', 'session');

    var src = el('span', 'session-src');
    src.appendChild(el('span', 'session-ip', s.src_ip));
    src.appendChild(el('span', 'session-time', clock(s.start_time) + ' · ' + ago(s.start_time, nowMs)));
    row.appendChild(src);

    var detail = el('span', 'session-detail');
    var creds = el('span', 'session-creds');
    if (s.username !== null && s.username !== undefined) {
      creds.appendChild(el('b', null, s.username));
      creds.appendChild(document.createTextNode(' / ' + (s.password === null ? '' : s.password)));
      if (s.password_attempts > 1) {
        creds.appendChild(document.createTextNode('  (' + s.password_attempts + ' attempts)'));
      }
    } else if (!Array.isArray(s.reasons) || !s.reasons.length) {
      creds.textContent = 'no credentials presented';
    }
    if (creds.firstChild) { detail.appendChild(creds); }

    var cmds = Array.isArray(s.commands) ? s.commands : [];
    for (var i = 0; i < cmds.length && i < COMMANDS_SHOWN; i++) {
      detail.appendChild(el('span', 'session-cmd', cmds[i]));
    }
    if (s.command_count > Math.min(cmds.length, COMMANDS_SHOWN)) {
      detail.appendChild(el('span', 'session-why', '+' + (s.command_count - Math.min(cmds.length, COMMANDS_SHOWN)) + ' more commands'));
    }
    if (Array.isArray(s.reasons) && s.reasons.length) {
      detail.appendChild(el('span', 'session-why', s.reasons.join(' · ')));
    }
    row.appendChild(detail);

    var meta = LABELS[s.label] || LABELS.scanner;
    row.appendChild(el('span', 'tag ' + meta.cls, meta.text));
    return row;
  }

  function renderFeed(sessions, nowMs) {
    var list = $('session-list');
    clear(list);
    if (!sessions.length) {
      list.appendChild(el('div', 'empty',
        'No sessions recorded in the last 48 hours. Connections to the honeypot appear here within seconds.'));
      return;
    }
    var frag = document.createDocumentFragment();
    for (var i = 0; i < sessions.length; i++) { frag.appendChild(renderSession(sessions[i], nowMs)); }
    list.appendChild(frag);
  }

  function renderBreakdown(breakdown) {
    var box = $('breakdown');
    clear(box);
    var byLabel = {};
    (breakdown || []).forEach(function (b) { byLabel[b.label] = b; });
    LABEL_ORDER.forEach(function (label) {
      var b = byLabel[label] || { count: 0, percent: 0 };
      var meta = LABELS[label];
      var row = el('div', 'bar-row');
      row.appendChild(el('span', 'bar-label', meta.text));
      var track = el('span', 'bar-track');
      var fill = el('span', 'bar-fill ' + meta.cls);
      fill.style.width = Math.max(0, Math.min(100, Number(b.percent) || 0)) + '%';
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el('span', 'bar-val', (Number(b.percent) || 0).toFixed(0) + '%'));
      box.appendChild(row);
    });
  }

  function renderTopSources(sources, nowMs) {
    var box = $('top-sources');
    clear(box);
    if (!sources || !sources.length) {
      box.appendChild(el('div', 'empty', 'none yet'));
      return;
    }
    sources.forEach(function (s) {
      var meta = LABELS[s.label] || LABELS.scanner;
      var row = el('div', 'source-row');
      row.appendChild(el('span', 'source-ip', s.src_ip));
      row.appendChild(el('span', 'source-meta',
        s.sessions + (s.sessions === 1 ? ' session' : ' sessions') + ' · ' + meta.text));
      box.appendChild(row);
    });
  }

  function dominantLabel(breakdown) {
    var best = null;
    (breakdown || []).forEach(function (b) {
      if (b.count > 0 && (best === null || b.count > best.count)) { best = b; }
    });
    return best ? LABELS[best.label].text : null;
  }

  function threatCaption(summary) {
    if (!summary.sessions) { return 'no sessions in the last 24h'; }
    var parts = [];
    var prev = summary.previous_threat_score;
    if (prev === null || prev === undefined) {
      parts.push('no sessions in the 24h before');
    } else if (summary.threat_score > prev) {
      parts.push('up from ' + prev + ' the day before');
    } else if (summary.threat_score < prev) {
      parts.push('down from ' + prev + ' the day before');
    } else {
      parts.push('unchanged from the day before');
    }
    var dom = dominantLabel(summary.breakdown);
    if (dom) { parts.push('mostly ' + dom); }
    return parts.join(' — ');
  }

  function render(data) {
    var nowMs = Date.parse(data.generated_at) || Date.now();
    var trap = data.trap || {};
    var summary = data.summary || {};

    renderPill(trap.state);
    $('feed-meta').textContent =
      (trap.port ? 'ssh/' + trap.port + ' :: ' : '') + 'updated ' + clock(data.generated_at);

    $('threat-figure').textContent = num(summary.threat_score);
    $('threat-caption').textContent = threatCaption(summary);
    renderBreakdown(summary.breakdown);

    $('stat-sessions').textContent = num(summary.sessions);
    $('stat-ips').textContent = num(summary.unique_ips);
    $('stat-creds').textContent = num(summary.credentials_captured);
    $('stat-uptime').textContent = trap.state === 'armed' ? uptime(trap.uptime_s) : 'offline';

    renderTopSources(summary.top_sources, nowMs);
    renderFeed(Array.isArray(data.sessions) ? data.sessions : [], nowMs);

    var notices = [];
    if (trap.state === 'offline') {
      notices.push('The honeypot is not running (no recent heartbeat). Showing recorded sessions only.');
    }
    if (data.skipped_lines > 0) {
      notices.push(data.skipped_lines + ' malformed log line(s) were skipped.');
    }
    showBanner(notices.join(' '));
  }

  // ---- polling ------------------------------------------------------------

  function schedule(delay) {
    if (timer !== null) { clearTimeout(timer); }
    timer = setTimeout(poll, delay);
  }

  function poll() {
    timer = null;
    if (document.hidden) { return; }
    if (inflight) { inflight.abort(); }

    var ctrl = new AbortController();
    inflight = ctrl;
    var killer = setTimeout(function () { ctrl.abort(); }, FETCH_TIMEOUT_MS);

    fetch('/api/overview?limit=' + FEED_LIMIT, {
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' },
      signal: ctrl.signal
    }).then(function (res) {
      if (res.status === 401) { throw new Error('authentication required — reload the page to sign in'); }
      if (!res.ok) { throw new Error('API returned HTTP ' + res.status); }
      return res.json();
    }).then(function (data) {
      failures = 0;
      render(data);
      schedule(POLL_MS);
    }).catch(function (err) {
      failures += 1;
      renderPill('unknown');
      var reason = err && err.name === 'AbortError' ? 'request timed out' : (err && err.message) || 'unknown error';
      showBanner('Cannot reach the VENOM API (' + reason + '). Retrying. Figures below may be stale.');
      schedule(Math.min(MAX_BACKOFF_MS, POLL_MS * Math.pow(2, failures)));
    }).then(function () {
      clearTimeout(killer);
      if (inflight === ctrl) { inflight = null; }
    });
  }

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) { schedule(0); }
  });

  // ---- controls -----------------------------------------------------------

  var copyBtn = $('copy-cmd');
  copyBtn.addEventListener('click', function () {
    function flash(msg) {
      copyBtn.textContent = msg;
      setTimeout(function () { copyBtn.textContent = 'copy honeypot command'; }, 1600);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(HONEYPOT_CMD).then(
        function () { flash('copied'); },
        function () { flash('copy blocked — see setup below'); }
      );
    } else {
      flash('clipboard unavailable — see setup below');
    }
  });

  $('view-docs').addEventListener('click', function () {
    $('setup').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  poll();
})();
