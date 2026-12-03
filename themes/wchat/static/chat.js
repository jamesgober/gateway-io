// The chatroom: one WebSocket to the messenger, one room the site keeps
// (its name is the page's data-lobby, its owner the site itself). Everything
// a person wrote goes on the page as text, never as markup.
'use strict';
(function () {
  const root = document.getElementById('chat');
  if (!root) return;
  const $ = (id) => document.getElementById(id);
  const log = $('log');
  const list = $('messages');
  const older = $('older');
  const start = $('start');
  const pill = $('pill');
  const online = $('online');
  const counts = [$('online-count'), $('online-count-2')];
  const conn = $('conn');
  const form = $('composer');
  const text = $('text');
  const sendButton = $('send');
  const toggle = $('people-toggle');
  const people = $('people');
  const scrim = $('scrim');
  const switches = [...document.querySelectorAll('.layout [data-layout]')];

  const LOBBY = root.dataset.lobby;
  const SITE = '0'.repeat(32);
  const PAGE = 50;
  const GROUP_MS = 5 * 60 * 1000;
  const url = (location.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + location.host + root.dataset.socket;
  const touch = window.matchMedia('(pointer: coarse)').matches;

  let ws = null;
  let me = '';
  let room = null;
  let more = null; // where older messages start, or null at the start
  let loadingOlder = false;
  let retry = 0;
  let timer = null;
  let counter = 0;
  let unseen = 0;
  const names = new Map(); // account -> name
  const asked = new Set();
  const present = new Set();
  const shown = new Map(); // number -> li
  const pending = new Map(); // nonce -> { li, text, sent }
  const early = new Map(); // number -> my message pushed before its `sent`

  const say = (t, kind) => { conn.textContent = t; conn.className = 'conn ' + (kind || ''); };
  const send = (frame) => {
    if (ws && ws.readyState === 1) { ws.send(JSON.stringify(frame)); return true; }
    return false;
  };

  // Names.
  const nameOf = (a) => names.get(a) || 'someone';
  function want(accounts) {
    const need = [...new Set(accounts)].filter((a) => a && a !== SITE && !names.has(a) && !asked.has(a));
    for (let i = 0; i < need.length; i += 100) {
      const part = need.slice(i, i + 100);
      part.forEach((a) => asked.add(a));
      send({ op: 'names', accounts: part });
    }
  }
  function rename() {
    document.querySelectorAll('[data-account]').forEach((el) => {
      el.textContent = nameOf(el.dataset.account) + (el.dataset.you ? ' (you)' : '');
    });
    drawPeople();
  }

  // Every name has its own color, picked from the account, so it stays the
  // same on every page and for everyone. Your own name has a set color.
  const COLORS = 11;
  function paint(el, a) {
    if (a === me) { el.dataset.c = 'me'; return; }
    let h = 2166136261;
    for (let i = 0; i < a.length; i += 1) { h ^= a.charCodeAt(i); h = Math.imul(h, 16777619); }
    el.dataset.c = String((h >>> 0) % COLORS);
  }

  // Spans: what a message is made of.
  function span(s) {
    let node = document.createTextNode(s.text);
    const marks = s.marks || [];
    const wrap = (tag) => { const el = document.createElement(tag); el.appendChild(node); node = el; };
    if (marks.includes('code')) wrap('code');
    if (marks.includes('bold')) wrap('strong');
    if (marks.includes('italic')) wrap('em');
    if (marks.includes('strike')) wrap('s');
    if (marks.includes('link') && typeof s.href === 'string' && /^https?:\/\//.test(s.href) && !/\\|%5c/i.test(s.href)) {
      const a = document.createElement('a');
      a.href = s.href;
      a.target = '_blank';
      a.rel = 'noopener noreferrer nofollow';
      a.appendChild(node);
      node = a;
    }
    return node;
  }
  // What someone typed, as spans: web addresses become links.
  function spansOf(t) {
    const out = [];
    const re = /https?:\/\/[^\s<>"]+/g;
    let last = 0;
    let m;
    while ((m = re.exec(t))) {
      const u = m[0].replace(/[.,!?;:)\]]+$/, '');
      if (m.index > last) out.push({ text: t.slice(last, m.index) });
      out.push({ text: u, marks: ['link'], href: u });
      last = m.index + u.length;
      re.lastIndex = last;
    }
    if (last < t.length) out.push({ text: t.slice(last) });
    return out.length ? out : [{ text: t }];
  }

  const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const stamp = (ms) => new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

  function item(m) {
    const li = document.createElement('li');
    li.className = 'msg' + (m.author === me ? ' mine' : '');
    li.dataset.author = m.author;
    li.dataset.at = m.at;
    if (m.number) li.dataset.number = m.number;
    const head = document.createElement('div');
    head.className = 'head';
    const who = document.createElement('span');
    who.className = 'who';
    who.dataset.account = m.author;
    who.textContent = nameOf(m.author);
    paint(who, m.author);
    const when = document.createElement('time');
    when.textContent = clock(m.at);
    when.dateTime = new Date(m.at).toISOString();
    when.title = stamp(m.at);
    head.append(who, when);
    const body = document.createElement('div');
    body.className = 'text';
    (m.body || []).forEach((s) => body.appendChild(span(s)));
    li.append(head, body);
    return li;
  }

  // A message follows the one before it under the same name when the same
  // person wrote both within a few minutes.
  function group(li) {
    const prev = li.previousElementSibling;
    const same = prev && prev.dataset.author === li.dataset.author
      && Math.abs(Number(li.dataset.at) - Number(prev.dataset.at)) < GROUP_MS;
    li.classList.toggle('cont', !!same);
  }
  function regroup(from) {
    for (let li = from; li; li = li.nextElementSibling) group(li);
  }

  // Scrolling: stuck to the bottom unless the reader scrolled up.
  const atBottom = () => log.scrollHeight - log.scrollTop - log.clientHeight < 80;
  const toBottom = (smooth) => log.scrollTo({ top: log.scrollHeight, behavior: smooth ? 'smooth' : 'auto' });
  function seen() { unseen = 0; pill.hidden = true; }
  log.addEventListener('scroll', () => {
    if (atBottom()) seen();
    if (log.scrollTop < 40 && more !== null && !loadingOlder && room) loadOlder();
  }, { passive: true });
  pill.addEventListener('click', () => { toBottom(true); seen(); });

  // Two layouts. Classic: one line a message, the name, a colon, then the
  // text, every message under its own name. Modern: messages grouped under a
  // name with the time beside it. The choice stays in this browser.
  const KEY = 'chat.layout';
  function layout(which, keep) {
    if (which !== 'classic' && which !== 'modern') which = root.dataset.layout === 'modern' ? 'modern' : 'classic';
    const stick = atBottom();
    root.classList.toggle('classic', which === 'classic');
    switches.forEach((b) => b.setAttribute('aria-pressed', b.dataset.layout === which ? 'true' : 'false'));
    if (keep) { try { localStorage.setItem(KEY, which); } catch (_) { /* private mode */ } }
    if (stick) toBottom(false);
  }
  switches.forEach((b) => b.addEventListener('click', () => layout(b.dataset.layout, true)));
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (_) { /* private mode */ }
  layout(saved, false);
  // In classic the time shows on hover, or on a tap on a phone.
  list.addEventListener('click', (e) => {
    if (!root.classList.contains('classic') || e.target.closest('a, button')) return;
    if (window.getSelection && String(window.getSelection())) return;
    const li = e.target.closest('.msg');
    if (!li) return;
    const open = li.classList.contains('show-time');
    list.querySelectorAll('.show-time').forEach((x) => x.classList.remove('show-time'));
    if (!open) li.classList.add('show-time');
  });

  // Puts messages on the page in number order. `stick`: the reader was at
  // the bottom, so the page follows them down.
  function place(messages, how) {
    const stick = atBottom();
    const before = log.scrollHeight;
    const top = log.scrollTop;
    let first = null;
    let fresh = 0;
    for (const m of messages) {
      if (m.conversation !== room || shown.has(m.number)) continue;
      const li = item(m);
      shown.set(m.number, li);
      const after = [...list.children].find((x) => !x.dataset.number || Number(x.dataset.number) > m.number);
      list.insertBefore(li, after || null);
      if (!first || Number(first.dataset.number) > m.number) first = li;
      if (m.author !== me) fresh += 1;
    }
    if (!first) return;
    regroup(first.previousElementSibling || first);
    want(messages.map((m) => m.author));
    if (how === 'older') {
      log.scrollTop = top + (log.scrollHeight - before);
    } else if (how === 'first' || stick) {
      toBottom(how !== 'first');
    } else if (fresh > 0) {
      unseen += fresh;
      pill.textContent = unseen === 1 ? '1 new message' : unseen + ' new messages';
      pill.hidden = false;
    }
  }

  function loadOlder() {
    if (more === null || !room) return;
    loadingOlder = true;
    send({ op: 'history', conversation: room, before: more, limit: PAGE });
  }
  older.addEventListener('click', loadOlder);
  function edge() {
    older.hidden = more === null;
    start.hidden = more !== null;
  }

  // Who is here.
  function drawPeople() {
    online.textContent = '';
    const sorted = [...present].sort((a, b) => (a === me ? -1 : b === me ? 1 : nameOf(a).localeCompare(nameOf(b))));
    for (const a of sorted) {
      const li = document.createElement('li');
      const dot = document.createElement('span');
      dot.className = 'dot';
      const n = document.createElement('span');
      n.dataset.account = a;
      if (a === me) n.dataset.you = '1';
      paint(n, a);
      n.textContent = nameOf(a) + (a === me ? ' (you)' : '');
      li.append(dot, n);
      online.appendChild(li);
    }
    counts.forEach((c) => { c.textContent = String(present.size); });
  }

  // Sending: on the page at once, confirmed when the server numbers it.
  function post(t, nonce) {
    const m = { conversation: room, number: 0, author: me, at: Date.now(), body: spansOf(t) };
    const li = item(m);
    li.classList.add('pending');
    li.dataset.nonce = nonce;
    list.appendChild(li);
    group(li);
    pending.set(nonce, { li, text: t, sent: false });
    toBottom(true);
    seen();
    push(nonce);
  }
  function push(nonce) {
    const p = pending.get(nonce);
    if (!p || !room) return;
    p.sent = send({ op: 'send', conversation: room, body: spansOf(p.text), nonce });
  }
  function failed(nonce, why) {
    const p = pending.get(nonce);
    if (!p) return;
    p.sent = false;
    p.li.classList.remove('pending');
    p.li.classList.add('failed');
    let note = p.li.querySelector('.retry');
    if (!note) {
      note = document.createElement('button');
      note.type = 'button';
      note.className = 'retry';
      note.addEventListener('click', () => {
        p.li.classList.remove('failed');
        p.li.classList.add('pending');
        note.remove();
        push(nonce);
      });
      p.li.appendChild(note);
    }
    note.textContent = (why ? why + ' ' : '') + 'Tap to send again.';
  }
  function confirmed(nonce, number) {
    const p = pending.get(nonce);
    if (!p) return;
    pending.delete(nonce);
    early.delete(number);
    p.li.classList.remove('pending', 'failed');
    p.li.dataset.number = number;
    delete p.li.dataset.nonce;
    shown.set(number, p.li);
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const t = text.value.replace(/\s+$/, '');
    if (!t.trim()) return;
    counter += 1;
    post(t, 'n' + Date.now().toString(36) + counter);
    text.value = '';
    fit();
    text.focus();
  });
  // Enter sends on a keyboard; Shift+Enter is a new line. On a phone Enter
  // is a new line and the Send button sends.
  text.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !touch) {
      e.preventDefault();
      form.requestSubmit();
    }
  });
  // The button keeps the keyboard up: it never takes the focus.
  sendButton.addEventListener('pointerdown', (e) => { e.preventDefault(); });
  function fit() {
    text.style.height = 'auto';
    text.style.height = Math.min(text.scrollHeight, 160) + 'px';
    text.style.overflowY = text.scrollHeight > 160 ? 'auto' : 'hidden';
  }
  text.addEventListener('input', fit);

  // The list of who is online folds into a drawer on a narrow screen.
  function drawer(open) {
    people.classList.toggle('open', open);
    scrim.hidden = !open;
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  toggle.addEventListener('click', () => drawer(!people.classList.contains('open')));
  scrim.addEventListener('click', () => drawer(false));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') drawer(false); });

  // The page is as tall as what is visible, so the box stays above an
  // on-screen keyboard.
  const vv = window.visualViewport;
  function viewport() {
    const stick = atBottom();
    const h = vv ? vv.height : window.innerHeight;
    document.documentElement.style.setProperty('--app-h', h + 'px');
    document.documentElement.style.setProperty('--app-top', (vv ? vv.offsetTop : 0) + 'px');
    if (stick) toBottom(false);
  }
  if (vv) {
    vv.addEventListener('resize', viewport);
    vv.addEventListener('scroll', viewport);
  }
  window.addEventListener('resize', viewport);
  viewport();

  // The connection: reconnects with a growing wait, then catches up.
  function connect() {
    clearTimeout(timer);
    timer = null;
    if (ws && (ws.readyState === 0 || ws.readyState === 1)) return;
    say(retry ? 'Reconnecting…' : 'Connecting…', 'wait');
    ws = new WebSocket(url);
    ws.addEventListener('message', (e) => {
      let f;
      try { f = JSON.parse(e.data); } catch (_) { return; }
      handle(f);
    });
    ws.addEventListener('close', (e) => {
      room = null;
      for (const [nonce, p] of pending) if (p.sent) failed(nonce, 'Not sent.');
      if (e.code === 1008 || e.code === 4401 || e.code === 4403) {
        say('Signed out', 'bad');
        location.href = '/sign-in?next=/chat';
        return;
      }
      const wait = Math.min(30000, 1000 * 2 ** Math.min(retry, 5)) * (0.5 + Math.random() / 2);
      retry += 1;
      say('Offline. Trying again…', 'bad');
      timer = setTimeout(connect, wait);
    });
  }
  function soon() {
    if (!ws || ws.readyState === 3) { retry = 0; connect(); }
  }
  window.addEventListener('online', soon);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) soon(); });

  function handle(f) {
    switch (f.op) {
      case 'conversations':
        if (f.me && !me) {
          me = f.me;
          want([me]);
        }
        if (!room) send({ op: 'rooms' });
        break;
      case 'rooms': {
        const items = f.items || [];
        const r = items.find((x) => x.name === LOBBY && x.owner === SITE) || items.find((x) => x.name === LOBBY);
        if (r) send({ op: 'enter', room: r.id });
        else say('The chatroom is not open yet', 'bad');
        break;
      }
      case 'room':
        room = f.id;
        retry = 0;
        say('Live', 'ok');
        send({ op: 'who', room });
        send({ op: 'history', conversation: room, limit: PAGE });
        for (const [nonce, p] of pending) if (!p.sent && !p.li.classList.contains('failed')) push(nonce);
        break;
      case 'history': {
        if (f.conversation !== room) break;
        const firstLoad = shown.size === 0;
        const how = loadingOlder ? 'older' : firstLoad ? 'first' : 'catch-up';
        if (how === 'older' || firstLoad) more = f.more === undefined ? null : f.more;
        loadingOlder = false;
        place(f.messages || [], how);
        edge();
        break;
      }
      case 'message': {
        const m = f.message;
        if (!m || m.conversation !== room || shown.has(m.number)) break;
        if (m.author === me && [...pending.values()].some((p) => p.sent)) {
          // Mine, here before the server's `sent`: wait for that a moment.
          early.set(m.number, m);
          setTimeout(() => {
            if (early.has(m.number)) { early.delete(m.number); place([m], 'live'); }
          }, 3000);
          break;
        }
        place([m], 'live');
        break;
      }
      case 'sent':
        confirmed(f.nonce, f.number);
        break;
      case 'who':
        if (f.room !== room) break;
        present.clear();
        (f.items || []).forEach((a) => present.add(a));
        want([...present]);
        drawPeople();
        break;
      case 'entered':
        if (f.room !== room) break;
        present.add(f.account);
        want([f.account]);
        drawPeople();
        break;
      case 'exited':
        if (f.room !== room) break;
        present.delete(f.account);
        drawPeople();
        break;
      case 'names':
        (f.items || []).forEach((x) => { names.set(x.account, x.name); asked.delete(x.account); });
        rename();
        break;
      case 'error':
        if (f.nonce && pending.has(f.nonce)) {
          if (f.code === 'chat.slow_down' && f.retry_ms) {
            const n = f.nonce;
            setTimeout(() => push(n), Math.min(f.retry_ms, 10000));
          } else {
            failed(f.nonce, f.message || 'Not sent.');
          }
        } else if (f.code === 'chat.slow_down') {
          say('Slow down a moment…', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, f.retry_ms || 2000);
        } else if (!room) {
          say(f.message || 'The chatroom is not available', 'bad');
        }
        loadingOlder = false;
        break;
      case 'room_closed':
      case 'kicked':
      case 'banned':
      case 'account_banned':
        say('You are out of the chatroom', 'bad');
        break;
      default:
        break;
    }
  }

  fit();
  connect();
})();
