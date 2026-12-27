// The chatroom: one WebSocket to the messenger, one room the site keeps
// (its name is the page's data-lobby, its owner the site itself), the rooms
// people make, and private messages with anyone. Everything a person wrote goes on the
// page as text, never as markup.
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
  const convs = $('convs');
  const roomList = $('room-list');
  const noDms = $('no-dms');
  const title = $('room-name');
  const total = $('unread-total');
  const leave = $('leave');
  const dir = $('directory');
  const dirList = $('dir-list');
  const dirCats = $('dir-cats');
  const dirMore = $('dir-more');
  const dirQ = $('dir-q');
  const make = $('make');
  const makeCat = $('make-cat');
  const makeError = $('make-error');
  const roomInfo = $('room-info');
  const roomTopic = $('room-topic');
  const roomOpen = $('room-open');
  const pinCount = $('pin-count');
  const roomPanel = $('room-panel');
  const roomAbout = $('room-about');
  const roomEdit = $('room-edit');
  const roomEditOpen = $('room-edit-open');
  const editTopic = $('edit-topic');
  const editAbout = $('edit-about');
  const editError = $('edit-error');
  const pinsHead = $('pins-head');
  const pinsList = $('pins-list');
  const pinsNone = $('pins-none');

  const LOBBY = root.dataset.lobby;
  const SITE = '0'.repeat(32);
  const PAGE = 50;
  const GROUP_MS = 5 * 60 * 1000;
  const url = (location.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + location.host + root.dataset.socket;
  const touch = window.matchMedia('(pointer: coarse)').matches;

  let ws = null;
  let lobbyId = null;
  let me = '';
  let room = null; // the chatroom, once entered on this connection
  let view = null; // the conversation on screen: a room or a private one
  const dms = new Map(); // conversation -> { other, unread, at, last }
  const rooms = new Map(); // room -> { name, topic, unread, entered } (the chatroom first)
  const presence = new Map(); // room -> Set of accounts in it
  const roomAdmins = new Map(); // room -> Set of the site's admins in it
  const ROOMS_KEY = 'chat.rooms';
  let dirCat = '';
  let dirAfter = null;
  let dirOpen = false;
  let editingRoom = false; // a change to the room's topic or about, sent
  let more = null; // where older messages start, or null at the start
  let loadingOlder = false;
  let retry = 0;
  let timer = null;
  // This connection is the one more try after a 1008 (see afterClose).
  let second = false;
  let counter = 0;
  let unseen = 0;
  const names = new Map(); // account -> name
  const asked = new Set();
  const shown = new Map(); // number -> li
  const pending = new Map(); // nonce -> { li, text, sent, conv }
  const early = new Map(); // number -> my message pushed before its `sent`

  const say = (t, kind) => { conn.textContent = t; conn.className = 'conn ' + (kind || ''); };
  const send = (frame) => {
    if (ws && ws.readyState === 1) { ws.send(JSON.stringify(frame)); return true; }
    return false;
  };

  // Names.
  // A removed account's messages stay, from a "Deleted user"; "someone"
  // is only a name still on its way.
  const removed = new Set();
  const nameOf = (a) => names.get(a) || (removed.has(a) ? 'Deleted user' : 'someone');
  function want(accounts) {
    const need = [...new Set(accounts)].filter((a) => a && a !== SITE && !names.has(a) && !asked.has(a));
    for (let i = 0; i < need.length; i += 100) {
      const part = need.slice(i, i + 100);
      part.forEach((a) => asked.add(a));
      send({ op: 'names', accounts: part });
    }
  }
  // A deleted message from a removed account, with no replies, says
  // nothing: it isn't shown.
  function vanish(li) {
    li.classList.toggle('vanished', li.classList.contains('gone') && removed.has(li.dataset.author) && !(li.replies > 0));
  }
  function rename() {
    document.querySelectorAll('li.msg.gone').forEach(vanish);
    document.querySelectorAll('[data-account]').forEach((el) => {
      el.textContent = nameOf(el.dataset.account) + (el.dataset.you ? ' (you)' : '');
      el.classList.toggle('left', removed.has(el.dataset.account));
    });
    drawPeople();
    drawConvs();
    heading();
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

  // Files: uploaded first, then sent as a span with the file's id. The
  // server serves a picture to show and anything else as a download.
  const FILES = root.dataset.files || '';
  const CSRF = root.dataset.csrf || '';
  const FILES_AT = FILES || new URL('chat/files', document.querySelector('.brand').href).pathname;
  const IMAGE_NAME = /\.(png|jpe?g|webp|gif)$/i;
  function fileSpan(s) {
    const url = FILES_AT + '/' + s.file;
    const link = document.createElement('a');
    link.className = 'file';
    link.href = url;
    link.setAttribute('download', '');
    link.textContent = '\u{1F4CE} ' + s.text;
    if (!IMAGE_NAME.test(s.text)) return link;
    const a = document.createElement('a');
    a.className = 'shot';
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener';
    const img = document.createElement('img');
    img.alt = s.text;
    img.loading = 'lazy';
    img.decoding = 'async';
    img.src = url;
    // Not a picture after all (or gone): the download link instead.
    img.addEventListener('error', () => a.replaceWith(link));
    img.addEventListener('load', () => { if (atBottom()) toBottom(true); });
    a.appendChild(img);
    // Opened over the chat, not in a new tab: on a phone (and in the app
    // put on the home screen) a new tab leaves the chat behind.
    a.addEventListener('click', (e) => {
      if (e.ctrlKey || e.metaKey || e.shiftKey || e.button !== 0) return;
      if (!openViewer(url, s.text)) return;
      e.preventDefault();
    });
    return a;
  }

  // The picture viewer: fitted to the screen, or full size to pan around;
  // pinch zoom is the browser's own.
  const viewer = document.getElementById('viewer');
  const viewerImg = document.getElementById('viewer-img');
  const viewerPic = document.getElementById('viewer-pic');
  const viewerSize = document.getElementById('viewer-size');
  function viewerFull(full) {
    viewerPic.classList.toggle('full', full);
    viewerSize.setAttribute('aria-pressed', full ? 'true' : 'false');
    viewerSize.textContent = full ? 'Fit' : 'Full size';
  }
  function openViewer(url, name) {
    if (!viewer || typeof viewer.showModal !== 'function') return false;
    viewerImg.src = url;
    viewerImg.alt = name;
    document.getElementById('viewer-name').textContent = name;
    const save = document.getElementById('viewer-save');
    save.href = url;
    save.setAttribute('download', name);
    viewerFull(false);
    viewer.showModal();
    return true;
  }
  if (viewer) {
    viewerSize.addEventListener('click', () => viewerFull(!viewerPic.classList.contains('full')));
    document.getElementById('viewer-close').addEventListener('click', () => viewer.close());
    // A tap beside the picture closes it, as does Escape (the dialog's own).
    viewerPic.addEventListener('click', (e) => { if (e.target === viewerPic) viewer.close(); });
    viewer.addEventListener('close', () => { viewerImg.removeAttribute('src'); });
  }

  // Spans: what a message is made of.
  function span(s) {
    const marks = s.marks || [];
    // A forwarded message starts with who wrote the original.
    if (marks.includes('forward') && typeof s.account === 'string') {
      const el = document.createElement('div');
      el.className = 'forwarded';
      el.append('Forwarded from ');
      const who = document.createElement('span');
      who.dataset.account = s.account;
      who.textContent = nameOf(s.account);
      paint(who, s.account);
      el.appendChild(who);
      want([s.account]);
      return el;
    }
    if (marks.includes('file') && typeof s.file === 'string' && /^[0-9a-f]{32}$/.test(s.file)) return fileSpan(s);
    if (marks.includes('mention') && typeof s.account === 'string') {
      const el = document.createElement('span');
      el.className = 'mention' + (s.account === me ? ' me' : '');
      el.dataset.mention = s.account;
      el.textContent = s.text;
      return el;
    }
    let node = document.createTextNode(s.text);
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
  // What someone typed, as spans: web addresses become links, **this** is
  // bold and _this_ (or *this*) italic. Never HTML.
  const MARKED = /\*\*(?=\S)([^*\n]*?\S)\*\*|(?<![\w*])\*(?=[^\s*])([^*\n]*?[^\s*])\*(?![\w*])|(?<![\w])_(?=[^\s_])([^_\n]*?[^\s_])_(?!\w)/g;
  function marked(t, marks, out) {
    const re = new RegExp(MARKED.source, 'g');
    let last = 0;
    let m;
    const plain = (s) => { if (s) out.push(marks.length ? { text: s, marks: [...marks] } : { text: s }); };
    while ((m = re.exec(t))) {
      plain(t.slice(last, m.index));
      if (m[1] !== undefined) marked(m[1], marks.includes('bold') ? marks : [...marks, 'bold'], out);
      else marked(m[2] !== undefined ? m[2] : m[3], marks.includes('italic') ? marks : [...marks, 'italic'], out);
      last = m.index + m[0].length;
    }
    plain(t.slice(last));
  }
  function spansOf(t) {
    const out = [];
    const re = /https?:\/\/[^\s<>"]+/g;
    let last = 0;
    let m;
    while ((m = re.exec(t))) {
      const u = m[0].replace(/[.,!?;:)\]]+$/, '');
      marked(t.slice(last, m.index), [], out);
      out.push({ text: u, marks: ['link'], href: u });
      last = m.index + u.length;
      re.lastIndex = last;
    }
    marked(t.slice(last), [], out);
    const done = mentionSpans(out);
    // A message holds at most 64 spans: past that it goes as it was typed.
    return done.length && done.length <= 64 ? done : [{ text: t }];
  }
  // Mentions: `@Name` picked from the list while typing (or kept from the
  // message being edited) goes as a mention of that account. Typed by
  // hand, it's plain text.
  const drafted = new Map(); // '@Name' -> account
  function mentionSpans(spans) {
    if (!drafted.size) return spans;
    const tags = [...drafted.keys()].sort((a, b) => b.length - a.length);
    const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp('(' + tags.map(esc).join('|') + ')(?![\\p{L}\\p{N}_])', 'gu');
    const out = [];
    let count = 0;
    for (const sp of spans) {
      if ((sp.marks || []).length) { out.push(sp); continue; }
      let last = 0;
      let m;
      re.lastIndex = 0;
      while ((m = re.exec(sp.text)) && count < 20) {
        if (m.index > last) out.push({ text: sp.text.slice(last, m.index) });
        out.push({ text: m[1], marks: ['mention'], account: drafted.get(m[1]) });
        count += 1;
        last = m.index + m[1].length;
      }
      if (last < sp.text.length) out.push({ text: sp.text.slice(last) });
    }
    return out;
  }

  const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const stamp = (ms) => new Date(ms).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

  function item(m, inPanel) {
    const li = document.createElement('li');
    li.className = 'msg' + (m.author === me ? ' mine' : '') + (m.thread ? ' reply' : '');
    li.inPanel = !!inPanel;
    if (m.thread) li.dataset.thread = m.thread;
    li.dataset.author = m.author;
    li.dataset.at = m.at;
    if (m.number) li.dataset.number = m.number;
    const head = document.createElement('div');
    head.className = 'head';
    const who = document.createElement('span');
    who.className = 'who';
    who.dataset.account = m.author;
    who.textContent = nameOf(m.author);
    who.classList.toggle('left', removed.has(m.author));
    who.tabIndex = 0;
    who.setAttribute('role', 'button');
    paint(who, m.author);
    const when = document.createElement('time');
    when.textContent = clock(m.at);
    when.dateTime = new Date(m.at).toISOString();
    when.title = stamp(m.at);
    head.append(who, when);
    const body = document.createElement('div');
    body.className = 'text';
    li.append(head, body);
    fill(li, m);
    return li;
  }

  // A message's text, its edited mark, or what stands in its place once
  // it's deleted. Kept on the element for an edit.
  // `pushed`: from an edit pushed to everyone, whose reactions don't say
  // which are mine, so the ones I knew stay.
  function fill(li, m, pushed) {
    const body = li.querySelector('.text');
    body.textContent = '';
    li.last = m;
    li.body = m.body || [];
    li.classList.toggle('gone', !!m.deleted);
    if (m.reactions !== undefined || m.deleted || !pushed) {
      const was = li.reacts || new Map();
      li.reacts = new Map();
      if (!m.deleted) {
        for (const r of m.reactions || []) {
          const mine = pushed ? !!(was.get(r.emoji) || {}).mine : !!r.mine;
          li.reacts.set(r.emoji, { count: r.count, mine });
        }
      }
    }
    drawReacts(li);
    if (m.deleted) li.poll = null;
    else if (m.poll) li.poll = keepMine(li.poll, m.poll);
    drawPoll(li);
    if (m.replies !== undefined) { li.replies = m.replies; li.replyAt = m.reply_at || 0; }
    drawReplies(li);
    vanish(li);
    if (m.deleted) {
      body.textContent = m.deleted === 'moderator' ? 'Removed by a moderator' : 'Message deleted';
      return;
    }
    // Someone I muted, outside a private conversation: folded until asked.
    const folded = hushed.has(li.dataset.author) && !li.unfolded && !dms.has(m.conversation || view);
    li.classList.toggle('hushed', folded);
    if (folded) {
      const open = document.createElement('button');
      open.type = 'button';
      open.className = 'unfold';
      open.textContent = 'Muted. Show';
      open.addEventListener('click', (e) => { e.stopPropagation(); li.unfolded = true; fill(li, li.last, true); });
      body.appendChild(open);
      return;
    }
    li.body.forEach((s) => body.appendChild(span(s)));
    if (m.thread && !li.inPanel) {
      // Classic shows a reply where it came; this goes to its thread.
      const go = document.createElement('button');
      go.type = 'button';
      go.className = 'in-thread';
      go.textContent = '↳ in thread';
      go.addEventListener('click', (e) => { e.stopPropagation(); openThread(Number(li.dataset.thread)); });
      body.appendChild(go);
    }
    li.classList.toggle('mentions-me', li.body.some((s) => s.account === me && (s.marks || []).includes('mention')));
    if (m.edited) {
      const mark = document.createElement('span');
      mark.className = 'edited';
      mark.textContent = ' (edited)';
      mark.title = 'Edited ' + stamp(m.edited);
      body.appendChild(mark);
    }
  }

  // Reactions: a few emoji anyone here may put on a message, one of each.
  const REACTIONS = ['\u{1F44D}', '\u{2764}\u{FE0F}', '\u{1F602}', '\u{1F62E}', '\u{1F622}', '\u{1F389}'];
  function drawReacts(li) {
    let row = li.querySelector('.reacts');
    const have = li.reacts ? [...li.reacts].filter(([, r]) => r.count > 0) : [];
    if (!have.length) { if (row) row.remove(); return; }
    if (!row) {
      row = document.createElement('div');
      row.className = 'reacts';
      li.querySelector('.text').after(row);
    }
    row.textContent = '';
    // In the order they were first given, as the server keeps them.
    for (const [emoji, r] of have) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'react' + (r.mine ? ' mine' : '');
      b.setAttribute('aria-pressed', r.mine ? 'true' : 'false');
      b.textContent = emoji + ' ' + r.count;
      b.title = r.mine ? 'Take yours off' : 'Add yours';
      b.addEventListener('click', (e) => { e.stopPropagation(); react(li, emoji, !r.mine); });
      row.appendChild(b);
    }
  }
  function react(li, emoji, on) {
    if (!li.dataset.number) return;
    send({ op: 'react', conversation: view, number: Number(li.dataset.number), emoji, on });
  }
  // Every copy of a message here, in the list and in an open thread.
  function reactCopies(f) {
    if (f.conversation !== view) return [];
    const all = [...threadCopies(f.conversation, f.number)];
    const li = shown.get(f.number);
    if (li) all.push(li);
    return all.filter((x) => !x.classList.contains('gone'));
  }
  function redrawReacts(f, change) {
    const stick = atBottom();
    for (const li of reactCopies(f)) {
      if (!li.reacts) li.reacts = new Map();
      change(li);
      drawReacts(li);
    }
    if (stick) toBottom(false);
  }
  // My own reaction, from any of my devices: whether it's mine, and the count.
  function reacted(f) {
    redrawReacts(f, (li) => {
      const r = li.reacts.get(f.emoji) || { count: 0, mine: false };
      r.count = f.count;
      r.mine = !!f.on;
      li.reacts.set(f.emoji, r);
    });
  }
  // The counts, sent in batches: mine stay as I know them.
  function reactionCounts(f) {
    redrawReacts(f, (li) => {
      const was = li.reacts;
      li.reacts = new Map();
      for (const r of f.reactions || []) {
        li.reacts.set(r.emoji, { count: r.count, mine: !!(was.get(r.emoji) || {}).mine });
      }
    });
  }
  function picker(li, acts) {
    const old = acts.querySelector('.pick');
    if (old) { old.remove(); return; }
    const pick = document.createElement('div');
    pick.className = 'pick';
    pick.addEventListener('click', (e) => e.stopPropagation());
    const choose = (emoji) => {
      const mine = li.reacts && li.reacts.get(emoji);
      react(li, emoji, !(mine && mine.mine));
      pick.remove();
    };
    const offer = (emoji, into) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = emoji;
      b.addEventListener('click', () => choose(emoji));
      into.appendChild(b);
      return b;
    };
    for (const emoji of REACTIONS) offer(emoji, pick);
    // Any other emoji: the message box's picker, its groups as tabs.
    if (GROUPS.length) {
      const more = document.createElement('button');
      more.type = 'button';
      more.className = 'more';
      more.textContent = '+';
      more.title = 'More emoji';
      more.setAttribute('aria-label', 'More emoji');
      more.setAttribute('aria-expanded', 'false');
      let all = null;
      let group = 0;
      const drawAll = () => {
        all.textContent = '';
        const tabs = document.createElement('div');
        tabs.className = 'emoji-tabs';
        tabs.role = 'tablist';
        GROUPS.forEach(([name], i) => {
          const t = document.createElement('button');
          t.type = 'button';
          t.role = 'tab';
          t.textContent = name;
          t.setAttribute('aria-selected', i === group ? 'true' : 'false');
          t.addEventListener('click', () => { group = i; drawAll(); });
          tabs.appendChild(t);
        });
        const grid = document.createElement('div');
        grid.className = 'emoji-grid';
        const seen = new Set();
        for (const [code, e] of GROUPS[group][1]) {
          if (seen.has(e)) continue;
          seen.add(e);
          const b = offer(e, grid);
          b.title = ':' + code + ':';
          b.setAttribute('aria-label', code.replace(/_/g, ' '));
        }
        all.append(tabs, grid);
      };
      more.addEventListener('click', () => {
        if (all) { all.remove(); all = null; more.setAttribute('aria-expanded', 'false'); return; }
        all = document.createElement('div');
        all.className = 'pick-all';
        drawAll();
        pick.appendChild(all);
        more.setAttribute('aria-expanded', 'true');
        // Upward when the list has more room above the message than below.
        let box = li.parentElement;
        while (box && !/auto|scroll/.test(getComputedStyle(box).overflowY)) box = box.parentElement;
        const area = (box || document.documentElement).getBoundingClientRect();
        const at = pick.getBoundingClientRect();
        const tall = all.getBoundingClientRect().height;
        if (area.bottom - at.bottom < tall && at.top - area.top > area.bottom - at.bottom) all.classList.add('up');
      });
      pick.appendChild(more);
    }
    acts.appendChild(pick);
  }

  // Polls: the question is the message, the answers follow it. Votes are
  // counted, never named. A pushed poll doesn't say which are mine, so the
  // ones I knew stay.
  function keepMine(was, p) {
    const out = { ...p, options: (p.options || []).map((o) => ({ ...o })) };
    if (was && was.options && !out.options.some((o) => o.mine !== undefined)) {
      out.options.forEach((o, i) => { o.mine = !!(was.options[i] && was.options[i].mine); });
    }
    return out;
  }
  function drawPoll(li) {
    let box = li.querySelector(':scope > .poll');
    const p = li.poll;
    if (!p || li.classList.contains('gone')) { if (box) box.remove(); return; }
    if (!box) {
      box = document.createElement('div');
      box.className = 'poll';
      li.querySelector('.text').after(box);
    }
    box.textContent = '';
    clearTimeout(li.pollTimer);
    const ended = !!p.closed || (!!p.ends && Date.now() >= p.ends);
    const total = p.voters || 0;
    const answers = document.createElement('div');
    answers.className = 'poll-answers';
    answers.setAttribute('role', 'group');
    answers.setAttribute('aria-label', p.multi ? 'Answers, choose any' : 'Answers, choose one');
    p.options.forEach((o, i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'poll-option' + (o.mine ? ' mine' : '');
      b.setAttribute('aria-pressed', o.mine ? 'true' : 'false');
      b.disabled = ended || !li.dataset.number;
      const share = total ? Math.round((o.count * 100) / total) : 0;
      const bar = document.createElement('span');
      bar.className = 'poll-bar';
      bar.style.width = share + '%';
      const label = document.createElement('span');
      label.className = 'poll-label';
      label.textContent = (p.multi ? (o.mine ? '☑ ' : '☐ ') : (o.mine ? '● ' : '○ ')) + o.text;
      const count = document.createElement('span');
      count.className = 'poll-count';
      count.textContent = total ? o.count + ' · ' + share + '%' : '0';
      b.append(bar, label, count);
      if (!b.disabled) b.title = o.mine ? 'Take your vote back' : 'Vote for this';
      b.addEventListener('click', (e) => { e.stopPropagation(); vote(li, i); });
      answers.appendChild(b);
    });
    const foot = document.createElement('p');
    foot.className = 'poll-foot';
    const bits = [total === 1 ? '1 vote' : total + ' votes', 'anonymous', p.multi ? 'choose any' : 'choose one'];
    if (ended) bits.push('ended');
    else if (p.ends) bits.push('ends ' + stamp(p.ends));
    foot.textContent = bits.join(' · ');
    const closer = li.dataset.author === me || !!(rooms.get(view) || {}).moderates;
    if (!ended && closer && li.dataset.number) {
      const close = document.createElement('button');
      close.type = 'button';
      close.className = 'poll-close';
      close.textContent = 'End poll';
      close.addEventListener('click', (e) => {
        e.stopPropagation();
        if (!window.confirm('End this poll now? Nobody can vote after that.')) return;
        counter += 1;
        send({ op: 'close_poll', conversation: view, number: Number(li.dataset.number), nonce: 'v' + counter });
      });
      foot.append(' ', close);
    }
    box.append(answers, foot);
    // Redrawn as it ends, so the answers stop taking votes on time.
    if (!ended && p.ends) {
      const wait = p.ends - Date.now() + 500;
      if (wait < 2147483647) li.pollTimer = setTimeout(() => drawPoll(li), wait);
    }
  }
  function vote(li, i) {
    const p = li.poll;
    if (!p || !li.dataset.number) return;
    let picked = p.options.map((o) => !!o.mine);
    if (p.multi) picked[i] = !picked[i];
    else { const was = picked[i]; picked = picked.map(() => false); picked[i] = !was; }
    const choices = picked.map((on, k) => (on ? k : -1)).filter((k) => k >= 0);
    counter += 1;
    send({ op: 'vote', conversation: view, number: Number(li.dataset.number), choices, nonce: 'v' + counter });
  }
  // Each copy of the message on the page: the list's and a thread's.
  function pollCopies(f) {
    if (f.conversation !== view) return [];
    const out = [...threadCopies(f.conversation, f.number)];
    const li = shown.get(f.number);
    if (li) out.push(li);
    return out.filter((li) => !li.classList.contains('gone'));
  }
  function polled(f) {
    for (const li of pollCopies(f)) {
      li.poll = keepMine(li.poll, f.poll);
      drawPoll(li);
    }
  }
  function voted(f) {
    for (const li of pollCopies(f)) {
      if (!li.poll) continue;
      li.poll.options.forEach((o, k) => { o.mine = (f.choices || []).includes(k); });
      drawPoll(li);
    }
  }

  // The spans back as they'd be typed, for the edit box.
  function asTyped(body) {
    return body.map((s) => {
      const marks = s.marks || [];
      if (marks.includes('forward')) return '';
      if (marks.includes('mention') && s.account) { drafted.set(s.text, s.account); return s.text; }
      if (marks.includes('link') && s.href) return s.href;
      let t = s.text;
      if (marks.includes('italic')) t = '_' + t + '_';
      if (marks.includes('bold')) t = '**' + t + '**';
      return t;
    }).join('');
  }

  // Changing a message: its author edits or deletes it, a room's
  // moderators delete any. The server says no when it's too late.
  const mayDelete = (li) => li.dataset.author === me || !!(rooms.get(view) || {}).moderates;
  function actions(li) {
    let acts = li.querySelector('.acts');
    if (acts) acts.remove();
    if (!li.dataset.number || li.classList.contains('gone') || li.classList.contains('editing')) return;
    const mine = li.dataset.author === me;
    acts = document.createElement('div');
    acts.className = 'acts';
    const button = (label, act) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = label;
      if (label === 'Delete') b.className = 'del';
      b.addEventListener('click', (e) => { e.stopPropagation(); act(); });
      acts.appendChild(b);
    };
    button('React', () => picker(li, acts));
    if (!li.inPanel && threadsHere()) button('Reply', () => openThread(Number(li.dataset.thread || li.dataset.number)));
    if (!li.inPanel && threadsHere()) {
      const n = Number(li.dataset.number);
      const on = !keptForLater.has(view + '.' + n);
      button(on ? 'Save' : 'Saved', () => saveIt(view, n, on));
      button('Link', () => copyLink(n));
      if (!li.poll) button('Forward', () => openForward(view, n));
    }
    // A message with a file is deleted, never edited: an edit would drop it.
    if (mine && editable(li)) button('Edit', () => startEdit(li));
    if (!mine) button('Report', () => openReport(
      { conversation: view, number: Number(li.dataset.number) },
      'Report this message from ' + nameOf(li.dataset.author) + ' to the site’s admins.'));
    const kept = li.inPanel ? null : rooms.get(view);
    if (kept && kept.moderates && kept.persistent) {
      const n = Number(li.dataset.number);
      const on = !(kept.pins || []).includes(n);
      button(on ? 'Pin' : 'Unpin', () => send({ op: 'pin', room: view, number: n, on }));
    }
    if (mine || mayDelete(li)) button('Delete', () => {
      if (!window.confirm(mine ? 'Delete your message?' : 'Remove this message for everyone?')) return;
      counter += 1;
      send({ op: 'delete', conversation: view, number: Number(li.dataset.number), nonce: 'x' + counter });
    });
    li.appendChild(acts);
  }
  // Your own message, still within the site's edit time, with no poll or
  // file in it (a file is deleted, never edited: an edit would drop it).
  let editMinutes = 15;
  function editable(li) {
    if (li.dataset.author !== me || li.poll || (li.body || []).some((s) => s.file)) return false;
    const at = (li.last && li.last.at) || 0;
    return editMinutes > 0 && (!at || Date.now() - at < editMinutes * 60000);
  }
  function startEdit(li) {
    if (li.classList.contains('editing')) return;
    li.classList.add('editing');
    const acts = li.querySelector('.acts');
    if (acts) acts.remove();
    const body = li.querySelector('.text');
    body.hidden = true;
    const box = document.createElement('form');
    box.className = 'edit';
    const area = document.createElement('textarea');
    area.rows = 2;
    area.maxLength = 4000;
    area.value = asTyped(li.body || []);
    area.setAttribute('aria-label', 'Edit your message');
    const save = document.createElement('button');
    save.type = 'submit';
    save.textContent = 'Save';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'quiet';
    cancel.textContent = 'Cancel';
    const done = () => {
      // Back to the box below when the edit had the keyboard.
      const back = box.contains(document.activeElement) && !touch;
      box.remove(); body.hidden = false; li.classList.remove('editing'); actions(li);
      if (back) text.focus();
    };
    cancel.addEventListener('click', done);
    area.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { e.preventDefault(); done(); }
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !touch) { e.preventDefault(); box.requestSubmit(); }
    });
    box.addEventListener('submit', (e) => {
      e.preventDefault();
      const t = area.value.replace(/\s+$/, '');
      if (!t.trim()) return;
      if (t === asTyped(li.body || [])) { done(); return; }
      counter += 1;
      const nonce = 'e' + counter;
      editing.set(nonce, done);
      send({ op: 'edit', conversation: view, number: Number(li.dataset.number), body: spansOf(t), nonce });
    });
    box.append(area, save, cancel);
    li.appendChild(box);
    area.focus();
    area.setSelectionRange(area.value.length, area.value.length);
  }
  const editing = new Map(); // nonce -> closes its edit box
  function changed(m) {
    if (m.conversation !== view) return;
    for (const copy of threadCopies(m.conversation, m.number)) { fill(copy, m, true); actions(copy); }
    const li = shown.get(m.number);
    if (!li) return;
    const stick = atBottom();
    fill(li, m, true);
    actions(li);
    if (stick) toBottom(false);
  }

  // A message follows the one before it under the same name when the same
  // person wrote both within a few minutes.
  function group(li) {
    let prev = li.previousElementSibling;
    if (li.parentNode === list && !root.classList.contains('classic')) {
      while (prev && prev.classList.contains('reply')) prev = prev.previousElementSibling;
    }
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
    if (log.scrollTop < 40 && more !== null && !loadingOlder && view) loadOlder();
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
    regroup(list.firstElementChild);
    if (stick) toBottom(false);
  }
  switches.forEach((b) => b.addEventListener('click', () => layout(b.dataset.layout, true)));
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (_) { /* private mode */ }
  layout(saved, false);
  // The look: light, dark, or as the device is set (Auto). theme.js sets
  // it before the page draws; this keeps the buttons and the choice.
  const looks = [...document.querySelectorAll('[data-look]')];
  function look(which, keepIt) {
    if (which !== 'light' && which !== 'dark') which = 'auto';
    if (which === 'auto') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', which);
    looks.forEach((b) => b.setAttribute('aria-pressed', b.dataset.look === which ? 'true' : 'false'));
    if (keepIt) { try { localStorage.setItem('chat.theme', which); } catch (_) { /* private mode */ } }
  }
  looks.forEach((b) => b.addEventListener('click', () => look(b.dataset.look, true)));
  let savedLook = null;
  try { savedLook = localStorage.getItem('chat.theme'); } catch (_) { /* private mode */ }
  look(savedLook, false);
  // In classic the time shows on hover, or on a tap on a phone.
  list.addEventListener('click', (e) => {
    if (e.target.closest('a, button, form')) return;
    const tapped = e.target.closest('.msg');
    if (touch && tapped) {
      const was = tapped.classList.contains('show-acts');
      list.querySelectorAll('.show-acts').forEach((x) => x.classList.remove('show-acts'));
      if (!was) tapped.classList.add('show-acts');
    }
    if (!root.classList.contains('classic')) return;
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
      if (m.conversation !== view || shown.has(m.number)) continue;
      const li = item(m);
      shown.set(m.number, li);
      actions(li);
      const after = [...list.children].find((x) => !x.dataset.number || Number(x.dataset.number) > m.number);
      list.insertBefore(li, after || null);
      if (!first || Number(first.dataset.number) > m.number) first = li;
      if (m.author !== me && !(m.thread && !root.classList.contains('classic'))) fresh += 1;
    }
    if (!first) return;
    regroup(first.previousElementSibling || first);
    markRead();
    want(messages.map((m) => m.author));
    if (rooms.has(view)) { askSeen(); drawRecent(); }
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
    if (more === null || !view) return;
    loadingOlder = true;
    send({ op: 'history', conversation: view, before: more, limit: PAGE });
  }
  older.addEventListener('click', loadOlder);
  function edge() {
    older.hidden = more === null;
    start.hidden = more !== null;
  }

  // Who is here: in the room on screen, or the chatroom.
  const shownRoom = () => (rooms.has(view) ? view : room);
  // Each one's part in the room: its owner, a site admin, one of its
  // moderators, or none. The list goes in that order, then by name.
  const ROLES = { owner: 'owner', admin: 'admin', moderator: 'mod' };
  function roleIn(id, a) {
    const r = rooms.get(id);
    if (r && r.owner === a) return 'owner';
    if ((roomAdmins.get(id) || new Set()).has(a)) return 'admin';
    if (r && (r.moderators || []).includes(a)) return 'moderator';
    return '';
  }
  const ROLE_ORDER = { owner: 0, admin: 1, moderator: 2, '': 3 };
  // Statuses: a few words and an emoji someone shows for a while. Kept
  // here until they end; the server sends none across a block.
  const statuses = new Map(); // account -> { text, emoji, until }
  function statusOf(a) {
    const s = statuses.get(a);
    if (s && s.until && s.until <= Date.now()) { statuses.delete(a); return null; }
    return s || null;
  }
  function noteStatus(a, s) {
    if (!a) return;
    if (s && (s.text || s.emoji)) {
      statuses.set(a, { text: s.text || '', emoji: s.emoji || '', until: Number(s.until) || 0 });
    } else {
      statuses.delete(a);
    }
  }
  const statusLine = (s) => [s.emoji, s.text].filter(Boolean).join(' ');
  function statusTag(a) {
    const s = statusOf(a);
    if (!s) return null;
    const t = document.createElement('span');
    t.className = 'status';
    t.textContent = statusLine(s);
    return t;
  }
  // When a status ends: the time today, the day and time this week, or
  // the date.
  function untilText(ms) {
    const d = new Date(ms);
    const now = new Date();
    if (d.toDateString() === now.toDateString()) return clock(ms);
    if (ms - now.getTime() < 6 * 86400000) {
      return d.toLocaleString([], { weekday: 'short', hour: 'numeric', minute: '2-digit' });
    }
    return d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  }
  function drawPeople() {
    online.textContent = '';
    const at = shownRoom();
    const present = presence.get(at) || new Set();
    const roles = new Map([...present].map((a) => [a, roleIn(at, a)]));
    const sorted = [...present].sort((a, b) =>
      ROLE_ORDER[roles.get(a)] - ROLE_ORDER[roles.get(b)]
      || (a === me ? -1 : b === me ? 1 : nameOf(a).localeCompare(nameOf(b))));
    for (const a of sorted) {
      const li = document.createElement('li');
      const dot = document.createElement('span');
      const isAway = awayPeople.has(a);
      dot.className = isAway ? 'dot away' : 'dot';
      const n = document.createElement('span');
      n.className = 'label';
      n.dataset.account = a;
      if (a === me) n.dataset.you = '1';
      paint(n, a);
      n.textContent = nameOf(a) + (a === me ? ' (you)' : '');
      const b = document.createElement('button');
      b.type = 'button';
      const role = roles.get(a);
      const st = statusOf(a);
      b.title = (a === me ? 'Your profile' : 'Profile of ' + nameOf(a))
        + (role ? ' (' + (role === 'admin' ? 'site admin' : role === 'owner' ? 'room owner' : 'moderator') + ')' : '')
        + (isAway ? ' (away)' : '')
        + (st ? ': ' + statusLine(st) : '');
      b.append(dot, n);
      const tag = statusTag(a);
      if (tag) b.append(tag);
      if (role) {
        const r = document.createElement('span');
        r.className = 'role role-' + role;
        r.textContent = ROLES[role];
        b.append(r);
      }
      b.addEventListener('click', () => openCard(a));
      li.appendChild(b);
      online.appendChild(li);
    }
    counts.forEach((c) => { c.textContent = String(present.size); });
    askSeen();
    drawRecent();
  }

  // Recently here: who wrote in the room on screen lately but isn't in it
  // now, with when they were last on the site.
  const RECENT_MAX = 20;
  const recentList = $('recent');
  const recentHead = $('recent-head');
  const lastSeen = new Map(); // account -> { online, at, got }
  let seenTimer = 0;
  function recentAuthors() {
    if (!rooms.has(view)) return [];
    const present = presence.get(view) || new Set();
    const out = [];
    const numbers = [...shown.keys()].sort((a, b) => b - a);
    for (const n of numbers) {
      const a = shown.get(n).dataset.author;
      if (!a || a === me || a === SITE || present.has(a) || removed.has(a) || out.includes(a)) continue;
      out.push(a);
      if (out.length >= RECENT_MAX) break;
    }
    return out;
  }
  function askSeen() {
    clearTimeout(seenTimer);
    seenTimer = setTimeout(() => {
      const now = Date.now();
      const need = recentAuthors().filter((a) => { const s = lastSeen.get(a); return !s || now - s.got > 60000; });
      if (need.length) {
        need.forEach((a) => lastSeen.set(a, Object.assign(lastSeen.get(a) || {}, { got: now })));
        send({ op: 'seen', accounts: need });
      }
    }, 300);
  }
  function ago(at) {
    const s = Math.max(0, Math.round((Date.now() - at) / 1000));
    if (s < 60) return 'just now';
    const m = Math.round(s / 60);
    if (m < 60) return m + ' min ago';
    const h = Math.round(m / 60);
    if (h < 48) return h + ' h ago';
    const d = Math.round(h / 24);
    return d < 60 ? d + ' days ago' : 'a while ago';
  }
  function drawRecent() {
    recentList.textContent = '';
    const people = recentAuthors();
    for (const a of people) {
      const s = lastSeen.get(a) || {};
      const li = document.createElement('li');
      const dot = document.createElement('span');
      dot.className = s.online ? 'dot' : 'dot off';
      const n = document.createElement('span');
      n.className = 'label';
      n.dataset.account = a;
      paint(n, a);
      n.textContent = nameOf(a);
      const when = document.createElement('span');
      when.className = 'ago';
      when.textContent = s.online ? 'online' : s.at ? ago(s.at) : '';
      const b = document.createElement('button');
      b.type = 'button';
      const st = statusOf(a);
      b.title = 'Profile of ' + nameOf(a) + (st ? ': ' + statusLine(st) : '');
      b.append(dot, n);
      const tag = statusTag(a);
      if (tag) b.append(tag);
      b.addEventListener('click', () => openCard(a));
      li.append(b, when);
      recentList.appendChild(li);
    }
    recentHead.hidden = people.length === 0;
  }
  setInterval(() => { if (!recentHead.hidden) drawRecent(); }, 60000);

  // Away: five minutes with no key, click or touch here, or with the tab
  // hidden that long, and the others in your rooms see you as away until
  // you are back. The server forgets it when you close the page.
  const AWAY_MS = 5 * 60 * 1000;
  const awayPeople = new Set();
  let lastActive = Date.now();
  let awaySaid = false;
  function setAway(on) {
    if (awaySaid === on) return;
    awaySaid = on;
    send({ op: 'away', on });
    if (me) { if (on) awayPeople.add(me); else awayPeople.delete(me); }
    drawPeople();
  }
  function active() {
    lastActive = Date.now();
    if (awaySaid) setAway(false);
  }
  for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
    document.addEventListener(ev, active, { passive: true });
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden) active(); });
  setInterval(() => {
    if (!awaySaid && Date.now() - lastActive > AWAY_MS) setAway(true);
  }, 30000);

  // Typing: while you write, the others in the conversation see that you
  // are, said at most every few seconds; a line above the box shows who is
  // typing in the one on screen, gone after six quiet seconds or with
  // their message.
  const typingLine = $('typing');
  const typers = new Map(); // conversation -> Map(account -> until)
  let typingSaid = 0;
  let typingFor = null;
  let typingTimer = null;
  text.addEventListener('input', () => {
    if (!view || !text.value.trim()) return;
    const now = Date.now();
    if (typingFor === view && now - typingSaid < 3500) return;
    typingSaid = now;
    typingFor = view;
    send({ op: 'typing', conversation: view });
  });
  function drawTyping() {
    clearTimeout(typingTimer);
    typingTimer = null;
    const now = Date.now();
    const here = typers.get(view);
    const who = [];
    let next = Infinity;
    if (here) {
      for (const [a, until] of here) {
        if (until <= now || blocked.has(a)) { here.delete(a); continue; }
        who.push(nameOf(a));
        next = Math.min(next, until);
      }
    }
    if (!who.length) { typingLine.hidden = true; typingLine.textContent = ''; return; }
    typingLine.textContent = who.length === 1 ? who[0] + ' is typing…'
      : who.length === 2 ? who[0] + ' and ' + who[1] + ' are typing…'
        : 'Several people are typing…';
    typingLine.hidden = false;
    typingTimer = setTimeout(drawTyping, next - now + 50);
  }
  function typed(conv, account, on) {
    if (!conv || !account || account === me) return;
    if (!typers.has(conv)) typers.set(conv, new Map());
    if (on) { typers.get(conv).set(account, Date.now() + 6000); want([account]); } else typers.get(conv).delete(account);
    if (conv === view) drawTyping();
  }

  // A name opens that person's profile card: what they chose to show
  // others, and a button to message them.
  const card = $('profile');
  const cardName = $('profile-name');
  const cardPic = $('profile-pic');
  const cardFields = $('profile-fields');
  const cardEmpty = $('profile-empty');
  const cardTalk = $('profile-talk');
  const cardEdit = $('profile-edit');
  const cardInviteButton = $('profile-invite');
  const cardStatus = $('profile-status');
  const cardStatusSet = $('profile-status-set');
  function drawCardStatus() {
    const s = cardFor ? statusOf(cardFor) : null;
    cardStatus.hidden = !s;
    if (s) cardStatus.textContent = statusLine(s) + (s.until ? ' · until ' + untilText(s.until) : '');
    cardStatusSet.hidden = !me || cardFor !== me;
    cardStatusSet.textContent = s ? 'Change your status' : 'Set a status';
  }
  // On a private room you keep, the card can put the person on its list.
  function cardInvite() {
    const r = keeper(view);
    const a = cardFor;
    cardInviteButton.hidden = !r || !a || a === me || r.list.includes(a);
    if (r) cardInviteButton.textContent = 'Invite to #' + r.name;
  }
  cardInviteButton.addEventListener('click', () => {
    if (keeper(view) && cardFor) send({ op: 'room_invite', room: view, account: cardFor });
  });
  let cardFor = null;
  const PICTURE = /^(https:\/\/|\/(?!\/))\S+$/;
  function openCard(a) {
    cardFor = a;
    cardName.dataset.account = a;
    cardName.textContent = nameOf(a);
    paint(cardName, a);
    cardPic.hidden = true;
    cardPic.removeAttribute('src');
    cardFields.textContent = '';
    cardEmpty.hidden = true;
    cardTalk.hidden = a === me;
    cardEdit.hidden = a !== me;
    drawCardStatus();
    cardInvite();
    cardModeration();
    if (!card.open) card.showModal();
    send({ op: 'profile', account: a });
  }
  function drawCard(f) {
    if (f.account !== cardFor) return;
    if (f.name) names.set(f.account, f.name);
    cardName.textContent = nameOf(f.account);
    drawCardStatus();
    cardFields.textContent = '';
    for (const x of f.fields || []) {
      if (x.name === 'avatar' && x.type === 'media') {
        if (PICTURE.test(x.value)) { cardPic.src = x.value; cardPic.hidden = false; }
        continue;
      }
      const dt = document.createElement('dt');
      dt.textContent = x.label;
      const dd = document.createElement('dd');
      if (x.type === 'bool') {
        dd.textContent = x.value === 'true' ? 'Yes' : 'No';
      } else if (x.type === 'url' && /^https?:\/\/\S+$/.test(x.value)) {
        const l = document.createElement('a');
        l.href = x.value;
        l.rel = 'nofollow noopener noreferrer ugc';
        l.target = '_blank';
        l.textContent = x.value;
        dd.appendChild(l);
      } else {
        dd.textContent = x.value;
      }
      cardFields.append(dt, dd);
    }
    if (!cardFields.childNodes.length) {
      cardEmpty.textContent = f.account === me ? 'Your profile is empty. Others see only your name.' : 'Nothing else shared yet.';
      cardEmpty.hidden = false;
    }
  }
  cardTalk.addEventListener('click', () => {
    const a = cardFor;
    card.close();
    if (a && a !== me) talkTo(a);
  });

  // Your status: set from the drawer or your own card. A quick pick
  // fills the boxes; Save sends it, and the rooms you are in see it.
  const statusPanel = $('status-panel');
  const statusForm = $('status-form');
  const statusEmoji = $('status-emoji');
  const statusText = $('status-text');
  const statusFor = $('status-for');
  const statusKeep = statusFor.querySelector('option[value="keep"]');
  const statusError = $('status-error');
  const statusClear = $('status-clear');
  const statusOpen = $('status-open');
  let statusSaving = false;
  const PRESETS = [
    ['📅', 'In a meeting', '60'],
    ['🚌', 'Commuting', '30'],
    ['🎧', 'Focusing', '240'],
    ['🤒', 'Out sick', 'today'],
    ['🏠', 'Working from home', 'today'],
    ['🌴', 'On holiday', '0'],
  ];
  for (const [emoji, text, lasts] of PRESETS) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'quiet';
    b.textContent = emoji + ' ' + text;
    b.addEventListener('click', () => {
      statusEmoji.value = emoji;
      statusText.value = text;
      statusFor.value = lasts;
      statusText.focus();
    });
    $('status-picks').appendChild(b);
  }
  // Minutes from now to the end of the choice: today ends at midnight,
  // this week at the start of Monday.
  function minutesFor(v) {
    const now = new Date();
    let end;
    if (v === 'keep') {
      const s = statusOf(me);
      if (!s || !s.until) return 0;
      end = new Date(s.until);
    } else if (v === 'today' || v === 'week') {
      end = new Date(now);
      end.setHours(24, 0, 0, 0);
      if (v === 'week') end.setDate(end.getDate() + ((8 - end.getDay()) % 7));
    } else {
      return Number(v) || 0;
    }
    return Math.min(43200, Math.max(1, Math.ceil((end - now) / 60000)));
  }
  function statusSays(t) {
    statusError.textContent = t;
    statusError.hidden = !t;
  }
  function openStatus() {
    const s = me ? statusOf(me) : null;
    statusEmoji.value = s ? s.emoji : '';
    statusText.value = s ? s.text : '';
    statusKeep.hidden = !(s && s.until);
    if (s && s.until) statusKeep.textContent = 'As set (until ' + untilText(s.until) + ')';
    statusFor.value = s ? (s.until ? 'keep' : '0') : 'today';
    statusClear.hidden = !s;
    statusSays('');
    statusSaving = false;
    if (card.open) card.close();
    drawer(false);
    if (!statusPanel.open) statusPanel.showModal();
    statusText.focus();
  }
  function drawStatusButton() {
    const s = me ? statusOf(me) : null;
    statusOpen.textContent = s ? statusLine(s) : 'Set a status';
    statusOpen.title = s ? 'Your status: change or clear it' : 'Show the people in your rooms what you are up to';
  }
  function statusChanged() {
    drawPeople();
    drawStatusButton();
    if (card.open) drawCardStatus();
  }
  // Ended statuses go when they end.
  setInterval(() => {
    const now = Date.now();
    let ended = false;
    for (const [a, s] of statuses) if (s.until && s.until <= now) { statuses.delete(a); ended = true; }
    if (ended) statusChanged();
  }, 30000);
  // Statuses of people who come into a room, asked together.
  const statusWanted = new Set();
  let statusTimer = 0;
  function askStatus(accounts) {
    for (const a of accounts) if (a && a !== me && a !== SITE) statusWanted.add(a);
    clearTimeout(statusTimer);
    if (!statusWanted.size) return;
    statusTimer = setTimeout(() => {
      const need = [...statusWanted].slice(0, 100);
      need.forEach((a) => statusWanted.delete(a));
      send({ op: 'seen', accounts: need });
      if (statusWanted.size) askStatus([]);
    }, 500);
  }
  statusOpen.addEventListener('click', openStatus);
  cardStatusSet.addEventListener('click', openStatus);
  $('status-close').addEventListener('click', () => statusPanel.close());
  statusForm.addEventListener('submit', (e) => {
    e.preventDefault();
    if (statusSaving) return;
    const text = statusText.value.trim();
    const emoji = statusEmoji.value.trim();
    if (!text && !emoji) { statusSays('Write a few words or pick an emoji.'); return; }
    const f = { op: 'status', nonce: 'st1', minutes: minutesFor(statusFor.value) };
    if (text) f.text = text;
    if (emoji) f.emoji = emoji;
    statusSays('');
    statusSaving = send(f);
    if (!statusSaving) statusSays('You are offline. Try again in a moment.');
  });
  statusClear.addEventListener('click', () => {
    if (statusSaving) return;
    statusSays('');
    statusSaving = send({ op: 'status', clear: true, nonce: 'st1' });
    if (!statusSaving) statusSays('You are offline. Try again in a moment.');
  });
  // Keeping the chat civil: anyone blocks or reports anyone; whoever keeps
  // the room you are in mutes, puts out or bans; a site admin bans from the
  // whole site. The server decides; these only ask.
  let blocked = new Set();
  // Muted: for me alone, lighter than a block.
  let hushed = new Set();
  let siteAdmin = false;
  const cardMod = $('profile-mod');
  const cardOwn = $('profile-own');
  const cardBlock = $('profile-block');
  const cardHush = $('profile-hush');
  const cardSiteBan = $('profile-site-ban');
  const cardNote = $('profile-note');
  const roomBan = $('profile-ban');
  function cardModeration() {
    const a = cardFor;
    const other = !!a && a !== me;
    const r = rooms.get(view);
    cardOwn.hidden = !other;
    cardBlock.textContent = blocked.has(a) ? 'Unblock' : 'Block';
    cardHush.textContent = hushed.has(a) ? 'Unmute' : 'Mute for me';
    cardMod.hidden = !other || !r || !r.moderates;
    if (r) roomBan.textContent = 'Ban from #' + r.name;
    cardSiteBan.hidden = !other || !siteAdmin;
    cardNote.hidden = true;
  }
  function cardSays(t) {
    if (card.open) { cardNote.textContent = t; cardNote.hidden = false; return; }
    say(t, 'wait');
    setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
  }
  // Moderation asks carry a nonce, so a refusal comes back to the card.
  const moderate = (f) => {
    counter += 1;
    f.nonce = 'm' + counter;
    if (!send(f)) cardSays('Not connected. Try again in a moment.');
  };
  cardBlock.addEventListener('click', () => {
    if (cardFor) moderate({ op: 'block', account: cardFor, on: !blocked.has(cardFor) });
  });
  cardHush.addEventListener('click', () => {
    if (cardFor) moderate({ op: 'hush', account: cardFor, on: !hushed.has(cardFor) });
  });
  // Folds or unfolds what someone wrote, once they are muted or unmuted.
  function refold(account) {
    document.querySelectorAll('li.msg').forEach((li) => {
      if (li.dataset.author !== account || !li.last) return;
      li.unfolded = false;
      fill(li, li.last, true);
    });
  }
  const hold = (op, minutes) => {
    if (!cardFor || !rooms.get(view)) return;
    const f = { op, room: view, account: cardFor };
    if (minutes) f.minutes = minutes;
    moderate(f);
  };
  $('profile-mute').addEventListener('click', () => hold('room_mute', 10));
  $('profile-kick').addEventListener('click', () => hold('room_kick', 10));
  roomBan.addEventListener('click', () => {
    if (window.confirm('Ban ' + nameOf(cardFor) + ' from this room?')) hold('room_ban', 0);
  });
  cardSiteBan.addEventListener('click', () => {
    if (!cardFor || !window.confirm('Ban ' + nameOf(cardFor) + ' from the whole site? They are signed out and cannot come back.')) return;
    const f = { op: 'ban_account', account: cardFor };
    if (rooms.get(view)) f.room = view;
    moderate(f);
  });
  $('profile-report').addEventListener('click', () => {
    const a = cardFor;
    if (!a) return;
    card.close();
    openReport({ account: a }, 'Report ' + nameOf(a) + ' to the site’s admins.');
  });

  // A report goes to the site's admins, with what you say about it.
  const reportBox = $('report');
  const reportForm = $('report-form');
  const reportReason = $('report-reason');
  const reportError = $('report-error');
  const reportSend = $('report-send');
  let reportFor = null;
  let reportNonce = '';
  function openReport(target, what) {
    reportFor = target;
    $('report-what').textContent = what;
    reportReason.value = '';
    reportError.hidden = true;
    reportSend.disabled = false;
    if (!reportBox.open) reportBox.showModal();
    reportReason.focus();
  }
  reportForm.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!reportFor) return;
    counter += 1;
    reportNonce = 'r' + counter;
    const f = Object.assign({ op: 'report', reason: reportReason.value.trim(), nonce: reportNonce }, reportFor);
    reportError.hidden = true;
    reportSend.disabled = true;
    if (!send(f)) {
      reportSend.disabled = false;
      reportError.textContent = 'Not connected. Try again in a moment.';
      reportError.hidden = false;
    }
  });
  $('report-close').addEventListener('click', () => reportBox.close());
  reportBox.addEventListener('click', (e) => { if (e.target === reportBox) reportBox.close(); });

  // A picture the page may not load (another site's, under the site's
  // content policy) is left out rather than shown broken.
  cardPic.addEventListener('error', () => { cardPic.hidden = true; });
  $('profile-close').addEventListener('click', () => card.close());
  card.addEventListener('click', (e) => { if (e.target === card) card.close(); });
  function nameClicked(e) {
    const who = e.target.closest && e.target.closest('.msg .who[data-account]');
    if (!who) return;
    if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') return;
    e.preventDefault();
    openCard(who.dataset.account);
  }
  list.addEventListener('click', nameClicked);
  list.addEventListener('keydown', nameClicked);

  // Private messages: one conversation for any two people. A name in the
  // online list opens it; the list above it shows each one, with how many
  // messages are unread.
  function talkTo(a) {
    for (const [id, d] of dms) if (d.other === a) { show(id); return; }
    // A refusal says so in the status line, the server's words: it never
    // says why (a block either way, or an account gone).
    send({ op: 'open', with: a, nonce: 'o1' });
  }
  function known(id, other, unread, at, last) {
    const d = dms.get(id) || { other, unread: 0, at: 0, last: 0 };
    if (other) d.other = other;
    if (unread !== undefined) d.unread = unread;
    if (at) d.at = Math.max(d.at, at);
    if (last) d.last = Math.max(d.last, last);
    dms.set(id, d);
    want([d.other]);
    return d;
  }
  function convButton(id, label, unread, account, at) {
    const li = document.createElement('li');
    const b = document.createElement('button');
    b.type = 'button';
    if (id === view) b.setAttribute('aria-current', 'true');
    if (unread) b.classList.add('has-unread');
    const l = document.createElement('span');
    l.className = 'label';
    if (account) { l.dataset.account = account; paint(l, account); l.textContent = nameOf(account); } else { l.textContent = label; }
    b.appendChild(l);
    if (unread) {
      const c = document.createElement('span');
      c.className = 'count unread';
      c.textContent = unread > 99 ? '99+' : String(unread);
      b.appendChild(c);
    }
    if (at && at.count) {
      b.classList.add('has-unread');
      const c = document.createElement('span');
      c.className = 'count at';
      c.textContent = '@' + (at.count > 99 ? '99+' : String(at.count));
      b.appendChild(c);
    }
    b.setAttribute('aria-label', (account ? nameOf(account) : label) + (unread ? ', ' + unread + ' unread' : '')
      + (at && at.count ? ', mentioned you ' + (at.count === 1 ? 'once' : at.count + ' times') : ''));
    b.addEventListener('click', () => {
      if (!account && !rooms.has(id)) { wantView = id; send({ op: 'enter', room: id }); return; }
      show(id);
    });
    li.appendChild(b);
    return li;
  }
  // Alerts: what's waiting for you in the tab's title, a short sound, and
  // (if you turn them on) desktop notifications while the tab is in the
  // background. Only for what's addressed to you: private messages, and
  // messages that mention you. The choices stay in this browser.
  const TITLE = document.title;
  let baseTitle = TITLE; // where you are, as heading() last put it
  const soundButton = $('sound');
  const notifyButton = $('notify');
  const canNotify = 'Notification' in window;
  const pref = (k, d) => { try { const v = localStorage.getItem(k); return v === null ? d : v === '1'; } catch (_) { return d; } };
  const keep = (k, on) => { try { localStorage.setItem(k, on ? '1' : '0'); } catch (_) { /* private mode */ } };
  const titleButton = $('title-count');
  let soundOn = pref('chat.sound', false);
  let titleOn = pref('chat.title', false);
  let notifyOn = canNotify && pref('chat.notify', false) && Notification.permission === 'granted';
  // Each conversation's alerts: `all` (every message), `mentions` (only
  // what names you) or `off`. A private conversation alerts on everything
  // and a room on mentions until you choose. Kept in this browser.
  const ALERTS_KEY = 'chat.alerts';
  let alertChoices = {};
  try {
    const v = JSON.parse(localStorage.getItem(ALERTS_KEY) || '{}');
    if (v && typeof v === 'object' && !Array.isArray(v)) alertChoices = v;
  } catch (_) { /* nothing kept */ }
  const alertsSelect = $('alerts');
  function alertsOf(id) {
    const c = alertChoices[id];
    if (dms.has(id)) return c === 'off' ? 'off' : 'all';
    return c === 'all' || c === 'off' ? c : 'mentions';
  }
  function drawAlertChoice() {
    const dm = dms.has(view);
    const mentions = alertsSelect.querySelector('option[value="mentions"]');
    mentions.hidden = dm;
    mentions.disabled = dm;
    alertsSelect.value = alertsOf(view);
  }
  alertsSelect.addEventListener('change', () => {
    if (!view) return;
    const v = alertsSelect.value;
    const usual = dms.has(view) ? 'all' : 'mentions';
    if (v === usual) delete alertChoices[view]; else alertChoices[view] = v;
    const keys = Object.keys(alertChoices);
    if (keys.length > 200) for (const k of keys.slice(0, keys.length - 200)) delete alertChoices[k];
    try { localStorage.setItem(ALERTS_KEY, JSON.stringify(alertChoices)); } catch (_) { /* private mode */ }
  });
  // Rooms where someone mentioned me and I haven't looked since:
  // id -> { name, count, last }. Kept by the server for rooms that keep
  // their messages, so it survives a reload.
  const atMe = new Map();
  let hiddenNew = 0; // for me, in the conversation on screen, while the tab was hidden
  function drawAlerts() {
    soundButton.setAttribute('aria-pressed', soundOn ? 'true' : 'false');
    titleButton.setAttribute('aria-pressed', titleOn ? 'true' : 'false');
    notifyButton.hidden = !canNotify;
    notifyButton.setAttribute('aria-pressed', notifyOn ? 'true' : 'false');
    // Blocked in the browser: only its site settings let them back.
    const blocked = canNotify && Notification.permission === 'denied';
    notifyButton.classList.toggle('blocked', blocked);
    notifyButton.title = blocked
      ? "Notifications are blocked for this site: allow them in your browser's site settings, then click here"
      : 'Notifications for private messages and mentions while this tab is in the background';
  }
  // Permission can change in the browser's settings while the page is
  // open: look again when you come back to it.
  function recheckNotify() {
    if (!canNotify) return;
    if (notifyOn && Notification.permission !== 'granted') {
      notifyOn = false;
      keep('chat.notify', false);
    }
    drawAlerts();
  }

  // Notifications in a closed tab (Web Push). With alerts on, and when the
  // site sends pushes (it answers push_key), the browser is asked for a
  // push subscription and the site keeps it. A push carries nothing: the
  // worker asks the site what to say, with this browser's own cookie.
  const canPush = canNotify && 'serviceWorker' in navigator && 'PushManager' in window;
  const PUSH_ROOT = new URL('.', document.querySelector('.brand').href);
  function keyBytes(key) {
    const b64 = key.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (key.length % 4)) % 4);
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }
  function sameKey(a, b) {
    if (!a) return false;
    const x = new Uint8Array(a);
    return x.length === b.length && x.every((v, i) => v === b[i]);
  }
  function askPush() {
    if (canPush && notifyOn) send({ op: 'push_key' });
  }
  async function pushWith(key) {
    if (!canPush || !notifyOn || !key) return;
    try {
      const reg = await navigator.serviceWorker.register(new URL('chat-sw.js', PUSH_ROOT).pathname, { scope: PUSH_ROOT.pathname });
      const want = keyBytes(key);
      let sub = await reg.pushManager.getSubscription();
      // Made under another key (the site's changed): made again.
      if (sub && !sameKey(sub.options && sub.options.applicationServerKey, want)) {
        await sub.unsubscribe();
        sub = null;
      }
      if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: want });
      send({ op: 'push_on', endpoint: sub.endpoint });
    } catch (_) {
      // Refused, or not offered here: alerts still come while the tab is open.
    }
  }
  async function pushOff() {
    if (!canPush) return;
    try {
      const reg = await navigator.serviceWorker.getRegistration(PUSH_ROOT.pathname);
      const sub = reg && await reg.pushManager.getSubscription();
      if (sub) {
        send({ op: 'push_off', endpoint: sub.endpoint });
        await sub.unsubscribe();
      }
    } catch (_) {
      // Nothing to take off.
    }
  }
  window.addEventListener('focus', recheckNotify);
  soundButton.addEventListener('click', () => {
    soundOn = !soundOn;
    keep('chat.sound', soundOn);
    drawAlerts();
    if (soundOn) chime();
  });
  titleButton.addEventListener('click', () => {
    titleOn = !titleOn;
    keep('chat.title', titleOn);
    drawAlerts();
    drawTitle();
  });
  notifyButton.addEventListener('click', async () => {
    if (notifyOn) { notifyOn = false; keep('chat.notify', false); drawAlerts(); pushOff(); return; }
    let p = Notification.permission;
    if (p === 'default') { try { p = await Notification.requestPermission(); } catch (_) { /* old browsers */ } }
    notifyOn = p === 'granted';
    keep('chat.notify', notifyOn);
    drawAlerts();
    if (notifyOn) {
      askPush();
      try {
        const n = new Notification('Desktop alerts are on', {
          body: 'Private messages and mentions show here while this tab is in the background.',
          tag: 'chat-alerts-on',
        });
        setTimeout(() => n.close(), 5000);
      } catch (_) { /* some browsers notify only from a service worker */ }
    } else {
      say(p === 'denied'
        ? "Notifications are blocked for this site: allow them in your browser's site settings"
        : 'Notifications were not allowed', 'wait');
      setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
    }
  });
  // A two-note chime, made here: no sound file. A browser plays sound
  // only after the page has been clicked or typed in once.
  let audio = null;
  const unlock = () => {
    if (audio) return;
    try { audio = new (window.AudioContext || window.webkitAudioContext)(); } catch (_) { audio = null; }
  };
  document.addEventListener('pointerdown', unlock, { once: true });
  document.addEventListener('keydown', unlock, { once: true });
  let lastChime = 0;
  function chime() {
    if (!audio) return;
    try {
      if (audio.state === 'suspended') audio.resume();
      const t = audio.currentTime;
      const o = audio.createOscillator();
      const g = audio.createGain();
      o.type = 'sine';
      o.frequency.setValueAtTime(880, t);
      o.frequency.setValueAtTime(660, t + 0.09);
      g.gain.setValueAtTime(0.0001, t);
      g.gain.exponentialRampToValueAtTime(0.12, t + 0.01);
      g.gain.exponentialRampToValueAtTime(0.0001, t + 0.28);
      o.connect(g).connect(audio.destination);
      o.start(t);
      o.stop(t + 0.3);
    } catch (_) { /* no sound, then */ }
  }
  // A message for me arrived: `why` is 'dm', 'mention', 'everyone', or
  // 'room' (any message in a room set to alert on all).
  function alertFor(m, why) {
    if (m.author === me || hushed.has(m.author)) return;
    const how = alertsOf(m.conversation);
    if (how === 'off' || (why === 'room' && how !== 'all')) return;
    // Not looking: the tab is hidden, or the window is behind another.
    const elsewhere = document.hidden || !document.hasFocus();
    const away = elsewhere || m.conversation !== view;
    const now = Date.now();
    if (soundOn && away && now - lastChime > 1500) { lastChime = now; chime(); }
    if (notifyOn && elsewhere && Notification.permission === 'granted') {
      const said = (m.body || []).map((s) => s.text).join('');
      try {
        const from = nameOf(m.author);
      const head = why === 'mention' ? from + ' mentioned you' : why === 'everyone' ? from + ' called everyone' : from;
      const n = new Notification(head, {
          body: said.length > 140 ? said.slice(0, 139) + '…' : said,
          tag: 'chat-' + m.conversation,
        });
        n.addEventListener('click', () => { window.focus(); if (m.conversation !== view) show(m.conversation); n.close(); });
      } catch (_) { /* some browsers notify only from a service worker */ }
    }
  }
  function drawTitle() {
    let sum = hiddenNew;
    for (const x of atMe.values()) sum += x.count;
    for (const d of dms.values()) sum += d.unread;
    document.title = titleOn && sum > 0 ? '(' + (sum > 99 ? '99+' : sum) + ') ' + baseTitle : baseTitle;
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && hiddenNew) { hiddenNew = 0; drawTitle(); }
  });
  drawAlerts();

  function drawConvs() {
    convs.textContent = '';
    roomList.textContent = '';
    let sum = 0;
    for (const [id, r] of rooms) {
      roomList.appendChild(convButton(id, '# ' + r.name, r.unread + threadsIn(id), undefined, atMe.get(id)));
      sum += r.unread + threadsIn(id);
    }
    // Mentioned in a room you're not in on this page: one click enters it.
    for (const [id, x] of atMe) {
      if (!rooms.has(id)) roomList.appendChild(convButton(id, '# ' + x.name, 0, undefined, x));
    }
    const sorted = [...dms].sort((x, y) => y[1].at - x[1].at);
    for (const [id, d] of sorted) {
      convs.appendChild(convButton(id, '', d.unread + threadsIn(id), d.other));
      sum += d.unread + threadsIn(id);
    }
    noDms.hidden = dms.size > 0;
    // On a phone the list is in the drawer: the button says what's unread.
    total.hidden = sum === 0;
    total.textContent = sum > 99 ? '99+' : String(sum);
    total.title = sum === 1 ? '1 unread message' : sum + ' unread messages';
    drawTitle();
  }
  // The heading, the start line and the box's hint say where you are.
  function heading() {
    const d = dms.get(view);
    const r = rooms.get(view);
    const site = TITLE.split(' | ').slice(-1)[0];
    if (d) {
      const label = nameOf(d.other);
      title.textContent = '@ ' + label;
      title.title = '';
      start.textContent = 'This is the start of your conversation with ' + label + '.';
      text.placeholder = 'Message ' + label;
      baseTitle = label + ' | ' + site;
    } else {
      const name = r ? r.name : LOBBY;
      title.textContent = '# ' + name;
      title.title = r && r.topic ? r.topic : '';
      start.textContent = view === room || !r ? 'This is the start of the chatroom.' : 'This is the start of #' + name + '.';
      text.placeholder = view === room || !r ? 'Message the chatroom' : 'Message #' + name;
      baseTitle = name + ' | ' + site;
    }
    leave.hidden = !r || view === room;
    inviteButton.hidden = !keeper(view);
    drawAlertChoice();
    drawRoomInfo();
    drawTitle();
    drawPeople();
  }
  // What you were writing stays with each conversation while you look at
  // another, and over a reload of this tab, never past it: a shared
  // computer keeps nothing once the tab is closed.
  const DRAFTS_KEY = 'chat.drafts';
  const drafts = new Map(); // conversation -> { text, at: [['@Name', account]] }
  try {
    const v = JSON.parse(sessionStorage.getItem(DRAFTS_KEY) || '{}');
    for (const [id, d] of Object.entries(v)) {
      if (id.length <= 64 && d && typeof d.text === 'string') drafts.set(id, { text: d.text.slice(0, 4000), at: Array.isArray(d.at) ? d.at : [] });
    }
  } catch (_) { /* nothing kept */ }
  function keepDraft() {
    if (!view) return;
    if (text.value.trim()) drafts.set(view, { text: text.value, at: [...drafted] }); else drafts.delete(view);
    try { sessionStorage.setItem(DRAFTS_KEY, JSON.stringify(Object.fromEntries([...drafts].slice(-30)))); } catch (_) { /* private mode */ }
  }
  function takeDraft(id) {
    const d = drafts.get(id);
    drafted.clear();
    for (const x of (d && d.at) || []) {
      if (Array.isArray(x) && typeof x[0] === 'string' && typeof x[1] === 'string') drafted.set(x[0], x[1]);
    }
    text.value = d ? d.text : '';
    fit();
  }

  // Where the unread messages begin, in the conversation just opened: a
  // line above the first one, and a button up to it while it's off screen.
  let newMark = null; // { id, number, count }
  const jump = $('jump');
  function markNew() {
    if (!newMark || newMark.id !== view) return;
    const at = [...shown.keys()].filter((n) => n >= newMark.number).sort((a, b) => a - b)[0];
    const li = at === undefined ? null : shown.get(at);
    list.querySelectorAll('.first-new').forEach((x) => { if (x !== li) x.classList.remove('first-new'); });
    if (li && (at === newMark.number || more === null || [...shown.keys()].some((n) => n < newMark.number))) li.classList.add('first-new');
    drawJump();
  }
  function drawJump() {
    const li = list.querySelector('.first-new');
    const above = li ? li.getBoundingClientRect().top < log.getBoundingClientRect().top : newMark && newMark.id === view;
    jump.hidden = !newMark || newMark.id !== view || !above;
    if (!jump.hidden) jump.textContent = (newMark.count === 1 ? '1 unread message' : newMark.count + ' unread messages') + ' · Jump up';
  }
  jump.addEventListener('click', () => {
    if (!newMark) return;
    const li = list.querySelector('.first-new');
    if (li) { li.scrollIntoView({ block: 'start' }); jump.hidden = true; return; }
    flash = { id: view, number: newMark.number };
    pointAt();
  });
  log.addEventListener('scroll', () => { if (!jump.hidden) drawJump(); }, { passive: true });

  // Puts `id` on screen: its history from the server, read up to its end.
  function show(id) {
    drawer(false);
    closeDirectory();
    closeFinder();
    closeRoomPanel();
    if (!id || id === view) return;
    if (threadView) closeThread();
    keepDraft();
    {
      const r = rooms.get(id);
      const d = dms.get(id);
      const count = (r ? r.unread : 0) + (d ? d.unread : 0);
      // A private conversation knows where you stopped reading; a room is
      // counted from its newest message once the page is here.
      newMark = count > 0 ? { id, count, number: d && d.read ? d.read + 1 : 0 } : null;
    }
    jump.hidden = true;
    view = id;
    list.textContent = '';
    shown.clear();
    early.clear();
    more = null;
    loadingOlder = false;
    seen();
    older.hidden = true;
    start.hidden = true;
    const r = rooms.get(id);
    if (r) r.unread = 0;
    if (r) readMentions(id);
    const d = dms.get(id);
    if (d) d.unread = 0;
    heading();
    takeDraft(id);
    drawConvs();
    drawTyping();
    send({ op: 'history', conversation: id, limit: PAGE });
    for (const [nonce, p] of pending) if (p.conv === id && !p.sent && !p.li.classList.contains('failed')) push(nonce);
    if (!touch) text.focus();
  }
  // Looking at a room clears the mentions of you in it, here and on the
  // server.
  function readMentions(id) {
    const x = atMe.get(id);
    if (!x) return;
    atMe.delete(id);
    send({ op: 'read', conversation: id, number: Math.max(1, x.last || 1) });
  }
  // Rooms you joined stay joined in this browser, and are entered again
  // after a reconnect.
  function saveRooms() {
    const ids = [...rooms.keys()].filter((id) => id !== room);
    try { localStorage.setItem(ROOMS_KEY, JSON.stringify(ids.slice(0, 20))); } catch (_) { /* private mode */ }
  }
  function savedRooms() {
    try {
      const v = JSON.parse(localStorage.getItem(ROOMS_KEY) || '[]');
      return Array.isArray(v) ? v.filter((x) => typeof x === 'string' && /^[0-9a-f]{32}$/.test(x)) : [];
    } catch (_) { return []; }
  }
  // The line under the heading: the room's topic, and the way to what it
  // is about and what is pinned.
  function drawRoomInfo() {
    const r = dms.has(view) ? null : rooms.get(view);
    if (!r) { roomInfo.hidden = true; closeRoomPanel(); return; }
    const pins = r.persistent ? (r.pins || []).length : 0;
    roomInfo.hidden = !(r.topic || r.about || pins || r.moderates);
    roomTopic.textContent = r.topic || '';
    roomTopic.title = r.topic || '';
    pinCount.textContent = String(pins);
    pinCount.hidden = pins === 0;
    if (!roomPanel.hidden) drawRoomPanel();
  }
  function openRoomPanel() {
    const r = rooms.get(view);
    if (!r) return;
    drawer(false);
    closeDirectory();
    closeFinder();
    roomPanel.hidden = false;
    roomOpen.setAttribute('aria-expanded', 'true');
    pinsList.textContent = '';
    pinsNone.hidden = true;
    drawRoomPanel();
    if (r.persistent) send({ op: 'pins', room: view });
  }
  function closeRoomPanel() {
    roomPanel.hidden = true;
    roomOpen.setAttribute('aria-expanded', 'false');
    roomEdit.hidden = true;
    editingRoom = false;
  }
  function drawRoomPanel() {
    const r = rooms.get(view);
    if (!r) return;
    $('room-panel-name').textContent = '# ' + r.name;
    roomAbout.textContent = r.about || (r.moderates ? 'Nothing written about this room yet. Edit to say what it is for.' : 'Nothing written about this room yet.');
    roomAbout.hidden = !roomEdit.hidden;
    roomEditOpen.hidden = !r.moderates || !roomEdit.hidden;
    pinsHead.hidden = !r.persistent;
    if (!r.persistent) { pinsList.textContent = ''; pinsNone.hidden = true; }
  }
  roomOpen.addEventListener('click', () => { if (roomPanel.hidden) openRoomPanel(); else closeRoomPanel(); });
  $('room-panel-close').addEventListener('click', closeRoomPanel);
  roomEditOpen.addEventListener('click', () => {
    const r = rooms.get(view);
    if (!r) return;
    editTopic.value = r.topic || '';
    editAbout.value = r.about || '';
    editError.hidden = true;
    roomEdit.hidden = false;
    drawRoomPanel();
    editTopic.focus();
  });
  $('edit-cancel').addEventListener('click', () => { roomEdit.hidden = true; editingRoom = false; drawRoomPanel(); });
  roomEdit.addEventListener('submit', (e) => {
    e.preventDefault();
    editError.hidden = true;
    editingRoom = true;
    send({ op: 'room_settings', room: view, topic: editTopic.value.trim(), about: editAbout.value.trim() });
  });
  // What is pinned in the room on screen, the latest first.
  function drawPins(f) {
    if (f.room !== view || roomPanel.hidden) return;
    const r = rooms.get(view);
    const items = f.items || [];
    pinsList.textContent = '';
    for (const m of items) {
      const li = item(m, true);
      if (r && r.moderates) {
        const acts = document.createElement('div');
        acts.className = 'acts';
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = 'Unpin';
        b.addEventListener('click', () => send({ op: 'pin', room: f.room, number: m.number, on: false }));
        acts.appendChild(b);
        li.appendChild(acts);
      }
      pinsList.appendChild(li);
    }
    want(items.map((m) => m.author));
    pinsNone.hidden = items.length > 0;
  }
  function pinned(f) {
    const r = rooms.get(f.room);
    if (!r || !f.number) return;
    const pins = (r.pins || []).filter((n) => n !== f.number);
    if (f.on) pins.push(f.number);
    r.pins = pins;
    if (f.room !== view) return;
    const li = shown.get(f.number);
    if (li) actions(li);
    drawRoomInfo();
    if (!roomPanel.hidden) send({ op: 'pins', room: view });
  }
  function joined(f) {
    const r = rooms.get(f.id) || { unread: 0 };
    r.name = f.name || r.name || 'room';
    r.topic = f.topic || '';
    r.about = f.about || '';
    r.pins = Array.isArray(f.pins) ? f.pins : [];
    r.entered = true;
    r.access = f.access || 'public';
    r.owner = f.owner || '';
    r.moderators = Array.isArray(f.moderators) ? f.moderators : [];
    r.keeps = r.owner === me || r.moderators.includes(me);
    // The server shows a room's words only to whoever moderates it; a
    // change pushed to everyone leaves them out, so who keeps the room is
    // read from its owner and moderators too.
    r.moderates = Array.isArray(f.words) || r.keeps || (siteAdmin && r.access !== 'private');
    r.persistent = f.persistent !== false;
    r.list = Array.isArray(f.list) ? f.list : null;
    rooms.set(f.id, r);
    if (f.id === view) shown.forEach((li) => actions(li));
    if (shownRoom() === f.id) drawPeople();
    if (r.list) want(r.list);
    invites.delete(f.id);
    drawInvites();
    send({ op: 'who', room: f.id });
  }

  // Private rooms: whoever keeps one (its owner or a moderator) invites
  // people from the panel or from a profile card; the invited see it under
  // Invitations, and join or turn it down.
  const invites = new Map(); // room id -> name
  const inviteBox = $('invites-box');
  const inviteList = $('invites');
  const inviteButton = $('invite');
  const invitePanel = $('invite-panel');
  const panelOn = $('invite-on');
  const panelHere = $('invite-here');
  const panelNone = $('invite-none');
  const panelError = $('invite-error');
  const keeper = (id) => {
    const r = rooms.get(id);
    return r && r.access === 'private' && r.keeps && r.list ? r : null;
  };
  function drawInvites() {
    inviteList.textContent = '';
    for (const [id, name] of invites) {
      if (rooms.has(id)) continue;
      const li = document.createElement('li');
      const n = document.createElement('span');
      n.className = 'label';
      n.textContent = '# ' + name;
      const yes = document.createElement('button');
      yes.type = 'button';
      yes.textContent = 'Join';
      yes.addEventListener('click', () => { wantView = id; send({ op: 'enter', room: id }); });
      const no = document.createElement('button');
      no.type = 'button';
      no.className = 'quiet';
      no.textContent = 'No thanks';
      no.addEventListener('click', () => {
        send({ op: 'room_uninvite', room: id, account: me });
        invites.delete(id);
        drawInvites();
      });
      li.append(n, yes, no);
      inviteList.appendChild(li);
    }
    inviteBox.hidden = !inviteList.children.length;
  }
  function personRow(a, label, act) {
    const li = document.createElement('li');
    const n = document.createElement('span');
    n.className = 'label';
    n.dataset.account = a;
    paint(n, a);
    n.textContent = nameOf(a);
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'quiet';
    b.textContent = label;
    b.addEventListener('click', act);
    li.append(n, b);
    return li;
  }
  function drawList() {
    const r = keeper(view);
    if (!r) { if (invitePanel.open) invitePanel.close(); return; }
    $('invite-title').textContent = 'Who can come in to #' + r.name;
    panelOn.textContent = '';
    for (const a of r.list) panelOn.appendChild(personRow(a, 'Remove', () => send({ op: 'room_uninvite', room: view, account: a })));
    panelNone.hidden = r.list.length > 0;
    panelHere.textContent = '';
    const here = [...(presence.get(room) || new Set())].filter((a) => a !== me && !r.list.includes(a));
    here.sort((x, y) => nameOf(x).localeCompare(nameOf(y)));
    for (const a of here) panelHere.appendChild(personRow(a, 'Invite', () => send({ op: 'room_invite', room: view, account: a })));
    if (!here.length) {
      const li = document.createElement('li');
      li.className = 'hint';
      li.textContent = 'Nobody else is in the chatroom right now.';
      panelHere.appendChild(li);
    }
  }
  inviteButton.addEventListener('click', () => {
    panelError.hidden = true;
    drawList();
    if (keeper(view) && !invitePanel.open) {
      linkList.textContent = '';
      send({ op: 'room_links', room: view });
      invitePanel.showModal();
    }
  });
  // Invite links, made here: a new link shows once, until the panel closes.
  const linkList = $('link-list');
  const linkNew = $('link-new');
  const linkUrl = $('link-url');
  const linkCopy = $('link-copy');
  function drawLinks(f) {
    if (f.room !== view) return;
    linkList.textContent = '';
    for (const l of f.links || []) {
      const li = document.createElement('li');
      const n = document.createElement('span');
      n.className = 'label link-about';
      const ends = new Date(l.until).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
      const used = l.uses ? l.used + ' of ' + l.uses + ' used' : 'used ' + l.used + (l.used === 1 ? ' time' : ' times');
      n.textContent = 'By ' + nameOf(l.by) + ', until ' + ends + ', ' + used;
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'quiet';
      b.textContent = 'Take back';
      b.addEventListener('click', () => send({ op: 'room_unlink', room: view, link: l.id }));
      li.append(n, b);
      linkList.appendChild(li);
    }
    if (!linkList.children.length) {
      const li = document.createElement('li');
      li.className = 'hint';
      li.textContent = 'No links yet.';
      linkList.appendChild(li);
    }
  }
  $('link-make').addEventListener('click', () => {
    if (!keeper(view)) return;
    panelError.hidden = true;
    send({ op: 'room_link', room: view, hours: Number($('link-hours').value), uses: Number($('link-uses').value) });
  });
  linkCopy.addEventListener('click', () => {
    linkUrl.select();
    const done = () => {
      linkCopy.textContent = 'Copied';
      setTimeout(() => { linkCopy.textContent = 'Copy'; }, 2000);
    };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(linkUrl.value).then(done, () => {});
    else if (document.execCommand('copy')) done();
  });
  invitePanel.addEventListener('close', () => {
    linkUrl.value = '';
    linkNew.hidden = true;
  });
  // Opened from an invite link (?join=<room>.<token>): read once, then
  // taken off the address so it stays out of the history.
  let joinLink = null;
  let openLink = null; // ?m=<conversation>.<number>
  {
    const l = new URLSearchParams(location.search).get('m');
    const k = l && /^([0-9a-f]{32})\.([0-9]{1,15})$/.exec(l);
    if (l) history.replaceState(null, '', location.pathname + location.hash);
    if (k) openLink = { conversation: k[1], number: Number(k[2]) };
  }
  {
    const j = new URLSearchParams(location.search).get('join');
    const m = j && /^([0-9a-f]{32})\.([0-9a-f]{32})$/.exec(j);
    if (j) history.replaceState(null, '', location.pathname + location.hash);
    if (m) joinLink = { room: m[1], token: m[2] };
  }
  $('invite-close').addEventListener('click', () => invitePanel.close());
  invitePanel.addEventListener('click', (e) => { if (e.target === invitePanel) invitePanel.close(); });
  function listChanged(f, on) {
    const r = rooms.get(f.room);
    if (!r || !r.list) return;
    r.list = r.list.filter((a) => a !== f.account);
    if (on) r.list.push(f.account);
    if (invitePanel.open) drawList();
    if (card.open && cardFor === f.account) cardInvite();
  }
  function gone(id, why) {
    if (!rooms.has(id) || id === room) return;
    rooms.delete(id);
    presence.delete(id);
    roomAdmins.delete(id);
    saveRooms();
    drafts.delete(id);
    if (view === id) {
      view = null;
      show(room);
    }
    drawConvs();
    if (why) { say(why, 'wait'); setTimeout(() => { if (room) say('Live', 'ok'); }, 4000); }
  }
  leave.addEventListener('click', () => {
    const id = view;
    if (!rooms.has(id) || id === room) return;
    send({ op: 'exit', room: id });
    gone(id);
  });

  // The directory: public rooms by category, the busiest first.
  function openDirectory() {
    drawer(false);
    closeFinder();
    closeRoomPanel();
    dir.hidden = false;
    dirOpen = true;
    send({ op: 'categories' });
    listRooms(false);
    dirQ.focus();
  }
  function closeDirectory() {
    dir.hidden = true;
    dirOpen = false;
  }
  function listRooms(more) {
    const f = { op: 'rooms' };
    if (dirCat) f.category = dirCat;
    if (dirQ.value.trim()) f.q = dirQ.value.trim();
    if (more && dirAfter !== null) f.after = dirAfter;
    if (!more) { dirList.textContent = ''; dirAfter = null; }
    send(f);
  }
  function drawCategories(items) {
    dirCats.textContent = '';
    makeCat.textContent = '';
    const chip = (value, label) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = label;
      b.setAttribute('aria-pressed', dirCat === value ? 'true' : 'false');
      b.addEventListener('click', () => { dirCat = value; drawCategories(items); listRooms(false); });
      dirCats.appendChild(b);
    };
    chip('', 'All');
    for (const c of items) {
      chip(c.name, c.name + (c.rooms ? ' (' + c.rooms + ')' : ''));
      const o = document.createElement('option');
      o.value = c.name;
      o.textContent = c.name;
      makeCat.appendChild(o);
    }
  }
  function drawDirectory(f) {
    for (const r of f.items || []) {
      if (r.id === room) continue;
      const li = document.createElement('li');
      const about = document.createElement('div');
      about.className = 'about';
      const n = document.createElement('div');
      n.className = 'name';
      n.textContent = '# ' + r.name;
      about.appendChild(n);
      if (r.topic) {
        const tp = document.createElement('div');
        tp.className = 'topic';
        tp.textContent = r.topic;
        about.appendChild(tp);
      }
      const count = document.createElement('span');
      count.className = 'people-n';
      count.textContent = r.people === 1 ? '1 here' : (r.people || 0) + ' here';
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = rooms.has(r.id) ? 'Open' : 'Join';
      b.addEventListener('click', () => {
        if (rooms.has(r.id)) { show(r.id); return; }
        wantView = r.id;
        send({ op: 'enter', room: r.id });
      });
      li.append(about, count, b);
      dirList.appendChild(li);
    }
    dirAfter = f.more === undefined ? null : f.more;
    dirMore.hidden = dirAfter === null;
    if (!dirList.children.length) {
      const li = document.createElement('li');
      li.className = 'empty';
      li.textContent = 'No rooms here yet. Make one below.';
      dirList.appendChild(li);
    }
  }
  let wantView = null; // a room to show once it is entered
  $('browse').addEventListener('click', openDirectory);
  $('dir-close').addEventListener('click', closeDirectory);

  // Search in your own messages: the server looks through what you can
  // read and answers with the newest matches.
  const finder = $('finder');
  const findQ = $('find-q');
  const findList = $('find-list');
  const findNote = $('find-note');
  let flash = null; // { id, number } to point at once its page is on screen
  // The panel searches, or lists what you saved.
  let listingSaved = false;
  function openFinder(mine) {
    drawer(false);
    closeDirectory();
    closeRoomPanel();
    listingSaved = mine;
    $('find-title').textContent = mine ? 'Saved messages' : 'Search messages';
    $('find-hint').textContent = mine
      ? 'What you saved, the latest first. Only you see this list.'
      : 'Your private messages and the rooms you can read, newest first.';
    $('find-form').hidden = mine;
    findList.textContent = '';
    findNote.textContent = mine ? 'Loading…' : '';
    finder.hidden = false;
    if (mine) { send({ op: 'saves' }); return; }
    findQ.focus();
    findQ.select();
  }
  function closeFinder() { finder.hidden = true; }
  $('find').addEventListener('click', () => openFinder(false));
  $('saved-open').addEventListener('click', () => openFinder(true));
  $('find-close').addEventListener('click', closeFinder);
  $('find-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const q = findQ.value.trim();
    findList.textContent = '';
    if ([...q].length < 2) { findNote.textContent = 'Type at least two letters.'; return; }
    findNote.textContent = 'Searching…';
    send({ op: 'search', q });
  });
  // Jump to: Ctrl+K (Cmd+K on a Mac) finds a room you're in, a private
  // conversation or someone in your rooms by name, and opens it. Only what
  // this page already knows; nothing goes to the server until you pick.
  const jumper = $('jumpto');
  const jumpQ = $('jumpto-q');
  const jumpList = $('jumpto-list');
  const jumpNone = $('jumpto-none');
  const JUMP_MAX = 20;
  let jumpPicks = [];
  let jumpAt = 0;
  function jumpChoices() {
    const out = [];
    const people = new Set([me]);
    for (const [id, r] of rooms) out.push({ kind: 'room', id, name: r.name, unread: r.unread + threadsIn(id), at: 0 });
    for (const [id, x] of atMe) if (!rooms.has(id)) out.push({ kind: 'enter', id, name: x.name, unread: x.count || 0, at: x.last || 0 });
    for (const [id, d] of dms) {
      people.add(d.other);
      out.push({ kind: 'dm', id, account: d.other, name: nameOf(d.other), unread: d.unread + threadsIn(id), at: d.at, off: blocked.has(d.other) });
    }
    for (const here of presence.values()) {
      for (const a of here) {
        if (people.has(a)) continue;
        people.add(a);
        out.push({ kind: 'person', account: a, name: nameOf(a), unread: 0, at: 0, off: blocked.has(a) });
      }
    }
    return out;
  }
  // Cmd+K on a Mac, Ctrl+K elsewhere: a Mac's Ctrl+K in a text box deletes
  // to the end of the line, and stays that.
  const MAC = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
  const jumpKey = (e) => e.key && e.key.toLowerCase() === 'k' && !e.altKey && !e.shiftKey && !e.isComposing
    && (MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey);
  let jumpFrom = null; // where the focus goes back to when the box closes unused
  let jumped = false;
  // Names that begin with what you typed first, then a word in them that
  // does, then any that hold it; unread before read, recent before older.
  function jumpRank(name, q) {
    const n = name.toLowerCase();
    if (!q) return 0;
    if (n.startsWith(q)) return 0;
    if (n.split(/[\s._-]+/).some((w) => w.startsWith(q))) return 1;
    return n.includes(q) ? 2 : -1;
  }
  function drawJumpTo() {
    const q = jumpQ.value.trim().toLowerCase();
    jumpPicks = jumpChoices()
      .map((c) => ({ c, rank: jumpRank(c.name, q) }))
      .filter((x) => x.rank >= 0 && (q || x.c.kind !== 'person'))
      .sort((x, y) => x.rank - y.rank || (y.c.unread > 0) - (x.c.unread > 0) || y.c.at - x.c.at
        || x.c.name.localeCompare(y.c.name))
      .slice(0, JUMP_MAX)
      .map((x) => x.c);
    jumpAt = Math.min(jumpAt, Math.max(0, jumpPicks.length - 1));
    jumpList.textContent = '';
    jumpPicks.forEach((c, i) => {
      const li = document.createElement('li');
      li.id = 'jumpto-' + i;
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', i === jumpAt ? 'true' : 'false');
      const l = document.createElement('span');
      l.className = 'label';
      if (c.account) {
        l.dataset.account = c.account;
        paint(l, c.account);
        l.textContent = '@ ' + c.name;
      } else {
        l.textContent = '# ' + c.name;
      }
      li.appendChild(l);
      const what = document.createElement('span');
      what.className = 'what';
      // Someone you blocked: greyed, and picking them opens their profile
      // (where Unblock is), never a conversation.
      if (c.off) li.classList.add('off');
      what.textContent = c.off ? 'blocked' : c.kind === 'person' ? (awayPeople.has(c.account) ? 'away' : 'online')
        : c.kind === 'dm' ? 'private' : c.kind === 'enter' ? 'mentioned you' : '';
      if (c.unread) {
        const n = document.createElement('span');
        n.className = 'count unread';
        n.textContent = c.unread > 99 ? '99+' : String(c.unread);
        li.appendChild(n);
      }
      li.appendChild(what);
      li.addEventListener('mousedown', (e) => e.preventDefault());
      li.addEventListener('click', () => jumpTo(c));
      jumpList.appendChild(li);
    });
    jumpQ.setAttribute('aria-activedescendant', jumpPicks.length ? 'jumpto-' + jumpAt : '');
    jumpNone.hidden = jumpPicks.length > 0;
    const on = jumpList.children[jumpAt];
    if (on) on.scrollIntoView({ block: 'nearest' });
  }
  function openJumpTo() {
    if (!jumper || typeof jumper.showModal !== 'function') return;
    // Not over another box that's waiting on you (a report, the invites).
    if (document.querySelector('dialog[open]:not(#jumpto):not(#profile)')) return;
    if (card.open) card.close();
    jumpFrom = document.activeElement;
    jumped = false;
    drawer(false);
    jumpQ.value = '';
    jumpAt = 0;
    drawJumpTo();
    if (!jumper.open) jumper.showModal();
    jumpQ.focus();
  }
  function jumpTo(c) {
    jumped = true;
    jumper.close();
    if (c.off) { openCard(c.account); return; }
    if (c.kind === 'person') { talkTo(c.account); return; }
    if (c.kind === 'enter') { wantView = c.id; send({ op: 'enter', room: c.id }); return; }
    show(c.id);
  }
  if (jumper) {
    jumpQ.addEventListener('input', () => { jumpAt = 0; drawJumpTo(); });
    jumpQ.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        if (!jumpPicks.length) return;
        jumpAt = (jumpAt + (e.key === 'ArrowDown' ? 1 : jumpPicks.length - 1)) % jumpPicks.length;
        drawJumpTo();
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (jumpPicks[jumpAt]) jumpTo(jumpPicks[jumpAt]);
      }
    });
    $('jumpto-close').addEventListener('click', () => jumper.close());
    jumper.addEventListener('click', (e) => { if (e.target === jumper) jumper.close(); });
    $('jumpto-open').addEventListener('click', openJumpTo);
    // Closed without a pick (Esc, Close, a click outside, the keys again):
    // back to where you were, the message box most often.
    jumper.addEventListener('close', () => {
      if (!jumped && jumpFrom && jumpFrom.isConnected && typeof jumpFrom.focus === 'function') jumpFrom.focus();
      jumpFrom = null;
    });
    document.addEventListener('keydown', (e) => {
      if (!jumpKey(e)) return;
      e.preventDefault();
      if (jumper.open) jumper.close(); else openJumpTo();
    });
  }
  function drawFound(f) {
    if (listingSaved || f.q !== findQ.value.trim()) return;
    findList.textContent = '';
    const items = f.items || [];
    want(items.map((x) => x.message.author));
    const needle = f.q.toLowerCase();
    for (const x of items) findList.appendChild(foundItem(x, needle));
    findNote.textContent = !items.length ? 'Nothing found.'
      : (f.complete ? '' : 'These are the newest matches; older messages were not all searched.');
  }
  // One message in the panel, with where it is; a click opens it there.
  function foundItem(x, needle) {
    {
      const m = x.message;
      const li = document.createElement('li');
      const b = document.createElement('button');
      b.type = 'button';
      const where = document.createElement('span');
      where.className = 'where';
      if (x.kind === 'room') where.textContent = '# ' + (x.name || 'room');
      else if (x.kind === 'group') where.textContent = x.name || 'group';
      else {
        const d = dms.get(x.conversation);
        const other = d ? d.other : (m.author !== me ? m.author : null);
        where.textContent = '@ ' + (other ? nameOf(other) : 'private');
      }
      const who = document.createElement('span');
      who.className = 'when';
      who.textContent = nameOf(m.author) + ' · ' + new Date(m.at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
      const said = document.createElement('span');
      said.className = 'said';
      const t = (m.body || []).map((sp) => sp.text).join('');
      const at = needle ? t.toLowerCase().indexOf(needle) : -1;
      if (at >= 0) {
        const from = Math.max(0, at - 60);
        said.append((from > 0 ? '…' : '') + t.slice(from, at));
        const mk = document.createElement('mark');
        mk.textContent = t.slice(at, at + needle.length);
        said.append(mk, t.slice(at + needle.length, at + needle.length + 120));
      } else {
        said.textContent = t.slice(0, 180);
      }
      b.append(where, who, said);
      b.addEventListener('click', () => go(x));
      li.appendChild(b);
      return li;
    }
  }
  // Saved messages: which are, and the list when the panel shows it.
  const keptForLater = new Set(); // saved: '<conversation>.<number>'
  function drawSaved(f) {
    keptForLater.clear();
    const items = f.items || [];
    for (const x of items) keptForLater.add(x.conversation + '.' + x.message.number);
    for (const li of shown.values()) actions(li);
    if (finder.hidden || !listingSaved) return;
    findList.textContent = '';
    want(items.map((x) => x.message.author));
    for (const x of items) {
      const li = foundItem(x, '');
      const off = document.createElement('button');
      off.type = 'button';
      off.className = 'unsave';
      off.textContent = 'Remove';
      off.setAttribute('aria-label', 'Remove from saved messages');
      off.addEventListener('click', () => saveIt(x.conversation, x.message.number, false));
      li.appendChild(off);
      findList.appendChild(li);
    }
    findNote.textContent = items.length ? '' : 'Nothing saved yet. Save a message from its buttons to find it here.';
  }
  function saveIt(conversation, number, on) {
    counter += 1;
    send({ op: 'save', conversation, number, on, nonce: 'sv' + counter });
  }
  function wasSaved(f) {
    const k = f.conversation + '.' + f.number;
    if (f.on) keptForLater.add(k); else keptForLater.delete(k);
    if (f.conversation === view) { const li = shown.get(f.number); if (li) actions(li); }
    if (!finder.hidden && listingSaved) send({ op: 'saves' });
  }
  // A link that opens one message: /chat?m=<conversation>.<number>.
  function copyLink(number) {
    const url = location.origin + location.pathname + '?m=' + view + '.' + number;
    const done = () => { say('Link copied', 'ok'); setTimeout(() => { if (room) say('Live', 'ok'); }, 2500); };
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(url).then(done, () => window.prompt('Link to this message', url));
    else window.prompt('Link to this message', url);
  }
  // Forward: a copy of a message to another room or private conversation
  // you can write to. The server makes the copy, naming who wrote it.
  const fwdPanel = $('forward-panel');
  const fwdQ = $('forward-q');
  const fwdList = $('forward-list');
  const fwdError = $('forward-error');
  let fwdOf = null; // { conversation, number }
  let fwdTo = '';
  let fwdSending = false;
  function fwdSays(t) {
    fwdError.textContent = t;
    fwdError.hidden = !t;
  }
  function forwardChoices() {
    const out = [];
    for (const [id, r] of rooms) {
      if (id !== fwdOf.conversation) out.push({ id, name: r.name, at: 0 });
    }
    for (const [id, d] of dms) {
      if (id !== fwdOf.conversation && !blocked.has(d.other)) {
        out.push({ id, account: d.other, name: nameOf(d.other), at: d.at || 0 });
      }
    }
    return out;
  }
  function drawForward() {
    const q = fwdQ.value.trim().toLowerCase();
    const picks = forwardChoices()
      .map((c) => ({ c, rank: jumpRank(c.name, q) }))
      .filter((x) => x.rank >= 0)
      .sort((x, y) => x.rank - y.rank || y.c.at - x.c.at || x.c.name.localeCompare(y.c.name))
      .slice(0, 30);
    fwdList.textContent = '';
    for (const { c } of picks) {
      const li = document.createElement('li');
      const b = document.createElement('button');
      b.type = 'button';
      const l = document.createElement('span');
      l.className = 'label';
      if (c.account) paint(l, c.account);
      l.textContent = (c.account ? '@ ' : '# ') + c.name;
      const what = document.createElement('span');
      what.className = 'what';
      what.textContent = c.account ? 'private' : 'room';
      b.append(l, what);
      b.addEventListener('click', () => forwardTo(c.id, l.textContent));
      li.appendChild(b);
      fwdList.appendChild(li);
    }
    $('forward-none').hidden = picks.length > 0;
  }
  function openForward(conversation, number) {
    if (!fwdPanel || typeof fwdPanel.showModal !== 'function') return;
    fwdOf = { conversation, number };
    fwdSending = false;
    fwdQ.value = '';
    fwdSays('');
    drawForward();
    fwdPanel.showModal();
    if (!touch) fwdQ.focus();
  }
  function forwardTo(to, label) {
    if (!fwdOf || fwdSending) return;
    fwdSays('');
    fwdTo = label;
    fwdSending = send({ op: 'forward', conversation: fwdOf.conversation, number: fwdOf.number, to, nonce: 'fw1' });
    if (!fwdSending) fwdSays('You are offline. Try again in a moment.');
  }
  if (fwdPanel) {
    fwdQ.addEventListener('input', drawForward);
    $('forward-close').addEventListener('click', () => fwdPanel.close());
  }

  // Opens where a match is, and points at it once it's on the page.
  function go(x) {
    const id = x.conversation;
    const m = x.message;
    closeFinder();
    flash = { id, number: m.number };
    if (x.kind === 'room' && !rooms.has(id)) { wantView = id; send({ op: 'enter', room: id }); return; }
    if (x.kind === 'direct' && !dms.has(id) && m.author !== me) known(id, m.author);
    if (id === view) pointAt(); else show(id);
  }
  function pointAt() {
    if (!flash || flash.id !== view) return;
    const li = list.querySelector('[data-number="' + flash.number + '"]');
    if (!li) {
      // Further back than the page holds: fetch older pages, a few at most.
      flash.tries = (flash.tries || 0) + 1;
      if (flash.tries <= 10 && !older.hidden) older.click(); else flash = null;
      return;
    }
    flash = null;
    li.scrollIntoView({ block: 'center' });
    li.classList.add('flash');
    setTimeout(() => li.classList.remove('flash'), 2500);
    drawJump();
  }
  dirMore.addEventListener('click', () => listRooms(true));
  $('dir-search').addEventListener('submit', (e) => { e.preventDefault(); listRooms(false); });
  make.addEventListener('submit', (e) => {
    e.preventDefault();
    makeError.hidden = true;
    const name = $('make-name').value.trim();
    if (!name) return;
    const f = { op: 'create_room', name, topic: $('make-topic').value.trim(), access: $('make-access').value, persistent: true };
    const about = $('make-about').value.trim();
    if (about) f.about = about;
    if (makeCat.value) f.category = makeCat.value;
    making = true;
    send(f);
  });
  let making = false;

  // Tells the server how far you've read a private conversation.
  function markRead() {
    const d = dms.get(view);
    if (!d || document.hidden || !list.lastElementChild) return;
    const n = Number(list.lastElementChild.dataset.number || 0);
    if (n > 0 && n > (d.read || 0)) { d.read = n; send({ op: 'read', conversation: view, number: n }); }
  }

  // Sending: on the page at once, confirmed when the server numbers it.
  function post(t, nonce, given) {
    const body = given || spansOf(t);
    const m = { conversation: view, number: 0, author: me, at: Date.now(), body };
    const li = item(m);
    li.classList.add('pending');
    li.dataset.nonce = nonce;
    list.appendChild(li);
    group(li);
    pending.set(nonce, { li, text: t, body, sent: false, conv: view });
    toBottom(true);
    seen();
    push(nonce);
  }
  function push(nonce) {
    const p = pending.get(nonce);
    if (!p || !p.conv || !room) return;
    const f = { op: 'send', conversation: p.conv, body: p.body, nonce };
    if (p.thread) f.thread = p.thread;
    p.sent = send(f);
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
    if (p.thread) {
      threadEarly.delete(number);
      p.li.classList.remove('pending', 'failed');
      p.li.dataset.number = number;
      delete p.li.dataset.nonce;
      if (threadView && threadView.conv === p.conv) threadView.shown.set(number, p.li);
      actions(p.li);
      return;
    }
    early.delete(number);
    p.li.classList.remove('pending', 'failed');
    p.li.dataset.number = number;
    delete p.li.dataset.nonce;
    shown.set(number, p.li);
    actions(p.li);
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    // Any :code: still in the text (pasted, say) becomes its emoji too.
    const t = text.value.replace(/\s+$/, '').replace(/(^|[\s(]):([a-z0-9_+-]{1,30}):(?=$|[\s.,!?)])/gi,
      (all, pre, code) => (CODES.has(code.toLowerCase()) ? pre + CODES.get(code.toLowerCase()) : all));
    if (!t.trim() || !view) return;
    if ([...pending.values()].filter((p) => !p.li.classList.contains('failed')).length >= 20) {
      say('Wait for your messages to go out first', 'wait');
      setTimeout(() => { if (room) say('Live', 'ok'); }, 3000);
      return;
    }
    counter += 1;
    post(t, 'n' + Date.now().toString(36) + counter);
    drafted.clear();
    text.value = '';
    keepDraft();
    fit();
    text.focus();
  });
  text.addEventListener('input', keepDraft);
  // Enter sends on a keyboard; Shift+Enter is a new line. On a phone Enter
  // is a new line and the Send button sends.
  text.addEventListener('keydown', (e) => {
    if (!suggest.hidden && picks.length) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        pick = (pick + (e.key === 'ArrowDown' ? 1 : picks.length - 1)) % picks.length;
        drawSuggest();
        return;
      }
      if (e.key === 'Enter' || e.key === 'Tab') { e.preventDefault(); choose(picks[pick]); return; }
      if (e.key === 'Escape') { e.preventDefault(); hideSuggest(); return; }
    }
    // Up in an empty box edits your last message here, if it can still be
    // edited: never an older one, and never a file or a poll.
    if (e.key === 'ArrowUp' && !text.value && !e.shiftKey && !e.altKey && !e.ctrlKey && !e.metaKey) {
      const li = [...list.children].reverse().find((x) => x.dataset.author === me && Number(x.dataset.number) > 0
        && !x.classList.contains('pending') && !x.classList.contains('gone'));
      if (li && (!editable(li) || !li.querySelector('.text'))) return;
      if (li) { e.preventDefault(); li.scrollIntoView({ block: 'nearest' }); startEdit(li); }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'b' || e.key === 'i')) {
      e.preventDefault();
      wrap(e.key === 'b' ? '**' : '_');
      return;
    }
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

  // Formatting: the buttons and Ctrl+B / Ctrl+I put marks around the
  // selection (or a pair to type into).
  function insert(s, from, to) {
    const a = from === undefined ? text.selectionStart : from;
    const b = to === undefined ? text.selectionEnd : to;
    text.setRangeText(s, a, b, 'end');
    text.dispatchEvent(new Event('input'));
    text.focus();
  }
  function wrap(mark) {
    const a = text.selectionStart;
    const b = text.selectionEnd;
    const sel = text.value.slice(a, b);
    text.setRangeText(mark + sel + mark, a, b, 'select');
    text.setSelectionRange(a + mark.length, a + mark.length + sel.length);
    text.dispatchEvent(new Event('input'));
    text.focus();
  }
  document.querySelectorAll('.tools [data-wrap]').forEach((b) => {
    b.addEventListener('pointerdown', (e) => { e.preventDefault(); });
    b.addEventListener('click', () => wrap(b.dataset.wrap));
  });

  // Emoji: plain Unicode, from a picker or a :shortcode: as you type.
  const GROUPS = Array.isArray(window.WCHAT_EMOJI) ? window.WCHAT_EMOJI : [];
  const CODES = new Map();
  GROUPS.forEach(([, list]) => list.forEach(([code, e]) => { if (!CODES.has(code)) CODES.set(code, e); }));
  const panel = $('emoji');
  const panelToggle = $('emoji-toggle');
  const suggest = $('suggest');
  let picks = [];
  let pick = 0;
  let emojiGroup = 0;
  function drawPanel() {
    const tabs = $('emoji-tabs');
    const grid = $('emoji-grid');
    tabs.textContent = '';
    grid.textContent = '';
    GROUPS.forEach(([name], i) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.role = 'tab';
      b.textContent = name;
      b.setAttribute('aria-selected', i === emojiGroup ? 'true' : 'false');
      b.addEventListener('click', () => { emojiGroup = i; drawPanel(); });
      tabs.appendChild(b);
    });
    const seen = new Set();
    for (const [code, e] of (GROUPS[emojiGroup] || ['', []])[1]) {
      if (seen.has(e)) continue;
      seen.add(e);
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = e;
      b.title = ':' + code + ':';
      b.setAttribute('aria-label', code.replace(/_/g, ' '));
      b.addEventListener('pointerdown', (ev) => { ev.preventDefault(); });
      b.addEventListener('click', () => { insert(e); showPanel(false); });
      grid.appendChild(b);
    }
  }
  function showPanel(open) {
    if (open && !GROUPS.length) return;
    if (open) { hideSuggest(); drawPanel(); }
    panel.hidden = !open;
    panelToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  panelToggle.addEventListener('pointerdown', (e) => { e.preventDefault(); });
  panelToggle.addEventListener('click', () => showPanel(panel.hidden));
  document.addEventListener('pointerdown', (e) => {
    if (!panel.hidden && !panel.contains(e.target) && e.target !== panelToggle) showPanel(false);
    if (!suggest.hidden && !suggest.contains(e.target) && e.target !== text) hideSuggest();
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') showPanel(false); });
  function hideSuggest() { suggest.hidden = true; picks = []; }
  function drawSuggest() {
    suggest.textContent = '';
    picks.forEach((p, i) => {
      const li = document.createElement('li');
      li.role = 'option';
      li.setAttribute('aria-selected', i === pick ? 'true' : 'false');
      const g = document.createElement('span');
      g.className = 'glyph';
      if (p.everyone) {
        g.textContent = '@';
        const what = document.createElement('small');
        what.textContent = ' ' + p.what;
        li.append(g, document.createTextNode(p.everyone), what);
      } else if (p.account) {
        g.textContent = '@';
        li.append(g, document.createTextNode(p.name));
      } else {
        g.textContent = p[1];
        li.append(g, document.createTextNode(':' + p[0] + ':'));
      }
      li.addEventListener('pointerdown', (ev) => { ev.preventDefault(); choose(picks[i]); });
      suggest.appendChild(li);
    });
    suggest.hidden = picks.length === 0;
  }
  // The :word or @name being typed just before the caret.
  function typing() {
    const at = text.selectionStart;
    if (at !== text.selectionEnd) return null;
    const before = text.value.slice(0, at);
    const n = /(^|[\s(])@([^\s@]{0,30})$/u.exec(before);
    if (n) return { from: at - n[2].length - 1, to: at, word: n[2].toLowerCase(), at: true };
    const m = /(^|[\s(]):([a-z0-9_+-]{2,30})$/i.exec(before);
    return m ? { from: at - m[2].length - 1, to: at, word: m[2].toLowerCase() } : null;
  }
  function choose(p) {
    const w = typing();
    if (w && p && p.everyone) {
      insert('@' + p.everyone + ' ', w.from, w.to);
    } else if (w && p && p.account) {
      const tag = '@' + p.name;
      insert(tag + ' ', w.from, w.to);
      drafted.set(tag, p.account);
    } else if (w && p) {
      insert(p[1] + ' ', w.from, w.to);
    }
    hideSuggest();
  }
  // Who can be mentioned here: whoever is in the room (or on its list),
  // or the other side of a private conversation.
  function mentionable(word) {
    const d = dms.get(view);
    const r = rooms.get(view);
    const who = new Set(d ? [d.other] : [...(presence.get(view) || [])].concat(r && r.list ? r.list : []));
    who.delete(me);
    const out = [];
    for (const a of who) {
      const name = names.get(a);
      if (!name || name.length > 63) continue;
      const l = name.toLowerCase();
      if (!word || l.startsWith(word)) out.unshift({ account: a, name });
      else if (l.includes(word)) out.push({ account: a, name });
    }
    // Whoever keeps a room can call on everyone in it.
    if (r && !d && r.moderates) {
      const all = [['room', 'everyone in the room'], ['here', 'everyone here now']];
      for (const [w, what] of all.reverse()) if (w.startsWith(word)) out.unshift({ everyone: w, what });
    }
    return out.slice(0, 6);
  }
  text.addEventListener('input', () => {
    // A whole :code: becomes its emoji as soon as it's closed.
    const at = text.selectionStart;
    const done = /(^|[\s(]):([a-z0-9_+-]{1,30}):$/i.exec(text.value.slice(0, at));
    if (done && CODES.has(done[2].toLowerCase())) {
      const from = at - done[2].length - 2;
      text.setRangeText(CODES.get(done[2].toLowerCase()), from, at, 'end');
      fit();
      hideSuggest();
      return;
    }
    const w = typing();
    if (!w) { hideSuggest(); return; }
    if (w.at) {
      picks = mentionable(w.word);
      pick = 0;
      drawSuggest();
      return;
    }
    const all = [...CODES];
    const starts = all.filter(([c]) => c.startsWith(w.word));
    const has = all.filter(([c]) => !c.startsWith(w.word) && c.includes(w.word));
    picks = starts.concat(has).slice(0, 6);
    pick = 0;
    drawSuggest();
  });

  // Sending a file: the paperclip button, or pasting a picture into the box.
  // Asking a poll: a question, two to ten answers, one or several
  // choices, and how long it runs.
  const pollPanel = $('poll-panel');
  const pollForm = $('poll-form');
  const pollQuestion = $('poll-question');
  const pollAnswers = $('poll-answers');
  const pollAdd = $('poll-add');
  const pollError = $('poll-error');
  let pollNonce = '';
  function pollSays(t) { pollError.textContent = t; pollError.hidden = !t; }
  function pollAnswer(value) {
    const input = document.createElement('input');
    input.maxLength = 80;
    input.value = value || '';
    input.placeholder = 'Answer ' + (pollAnswers.children.length + 1);
    input.setAttribute('aria-label', input.placeholder);
    pollAnswers.appendChild(input);
    pollAdd.hidden = pollAnswers.children.length >= 10;
    return input;
  }
  $('poll-open').addEventListener('click', () => {
    if (!view) return;
    const r = rooms.get(view);
    pollQuestion.value = '';
    pollAnswers.textContent = '';
    pollAnswer(); pollAnswer();
    $('poll-multi').checked = false;
    $('poll-for').value = '0';
    pollNonce = '';
    pollSays(r && r.persistent === false ? 'This room keeps no messages, so it takes no polls.' : '');
    pollPanel.showModal();
    pollQuestion.focus();
  });
  pollAdd.addEventListener('click', () => pollAnswer().focus());
  $('poll-close').addEventListener('click', () => pollPanel.close());
  pollForm.addEventListener('submit', (e) => {
    e.preventDefault();
    if (pollNonce || !view) return;
    const question = pollQuestion.value.trim();
    const options = [...pollAnswers.querySelectorAll('input')].map((i) => i.value.trim()).filter(Boolean);
    if (!question) { pollSays('Ask a question.'); return; }
    if (options.length < 2) { pollSays('Give at least two answers.'); return; }
    counter += 1;
    pollNonce = 'pl' + counter;
    pollSays('');
    const poll = { options, multi: $('poll-multi').checked, minutes: Number($('poll-for').value) };
    if (!send({ op: 'send', conversation: view, body: [{ text: question }], poll, nonce: pollNonce })) {
      pollNonce = '';
      pollSays('Not connected. Try again in a moment.');
    }
  });

  const attach = $('attach');
  const attachFile = $('attach-file');
  attach.hidden = !FILES;
  attach.addEventListener('click', () => attachFile.click());
  attachFile.addEventListener('change', () => {
    const picked = [...(attachFile.files || [])];
    attachFile.value = '';
    sendFiles(picked);
  });
  text.addEventListener('paste', (e) => {
    const got = FILES && e.clipboardData && e.clipboardData.files;
    if (!got || !got.length) return;
    e.preventDefault();
    sendFiles([...got].map(pastedName));
  });
  // A pasted picture comes as image.png, or with no name: it gets one with
  // the time it was pasted, such as pasted-2026-12-04-1530-1.png.
  let pastes = 0;
  function pastedName(f) {
    if (f.name && !/^image[.](png|jpe?g|gif|webp)$/i.test(f.name)) return f;
    const ext = ((f.type || '').split('/')[1] || 'png').replace('jpeg', 'jpg').replace(/[^a-z0-9]/g, '') || 'png';
    const d = new Date();
    const two = (n) => String(n).padStart(2, '0');
    pastes += 1;
    const name = 'pasted-' + d.getFullYear() + '-' + two(d.getMonth() + 1) + '-' + two(d.getDate())
      + '-' + two(d.getHours()) + two(d.getMinutes()) + '-' + pastes + '.' + ext;
    try { return new File([f], name, { type: f.type }); } catch (_) { return f; }
  }
  function uploadFailed(why) {
    say(why, 'bad');
    setTimeout(() => { if (room) say('Live', 'ok'); }, 5000);
  }

  // Files dropped anywhere on the page go to the conversation on screen.
  // Without this the browser opens a dropped file itself and leaves the chat.
  const drop = $('drop');
  let dragDepth = 0;
  const carriesFiles = (e) => !!e.dataTransfer && [...(e.dataTransfer.types || [])].includes('Files');
  function dropShown(on) {
    drop.hidden = !on;
    if (on) {
      const where = ($('room-name').textContent || '').trim();
      $('drop-to').textContent = !FILES ? 'Files can’t be sent here'
        : 'Drop to send to ' + (where || 'this conversation');
    }
  }
  window.addEventListener('dragenter', (e) => {
    if (!carriesFiles(e)) return;
    e.preventDefault();
    dragDepth += 1;
    dropShown(!!view);
  });
  window.addEventListener('dragover', (e) => {
    if (!carriesFiles(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = FILES && view ? 'copy' : 'none';
  });
  window.addEventListener('dragleave', (e) => {
    if (!carriesFiles(e)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) dropShown(false);
  });
  window.addEventListener('drop', (e) => {
    if (!carriesFiles(e)) return;
    e.preventDefault();
    dragDepth = 0;
    dropShown(false);
    if (FILES && view) sendFiles([...e.dataTransfer.files]);
  });

  // Several files at once go one after another, each with its line above
  // the box: how far it is, and a button to stop it.
  const MAX_AT_ONCE = 10;
  const tray = $('sending');
  const queue = [];
  let uploading = false;
  function sendFiles(files) {
    const conv = view;
    if (!files.length || !conv || !room) return;
    if (!FILES) { uploadFailed('This site doesn’t take files in chat.'); return; }
    if (files.length > MAX_AT_ONCE) {
      uploadFailed('At most ' + MAX_AT_ONCE + ' files at once: the first ' + MAX_AT_ONCE + ' are going.');
    }
    for (const f of files.slice(0, MAX_AT_ONCE)) queue.push(trayLine(f, conv));
    nextUpload();
  }
  function trayLine(f, conv) {
    const li = document.createElement('li');
    const name = document.createElement('span');
    name.className = 'name';
    name.textContent = f.name || 'file';
    const bar = document.createElement('progress');
    bar.max = 1;
    bar.value = 0;
    const state = document.createElement('span');
    state.className = 'state';
    state.textContent = 'Waiting';
    const stop = document.createElement('button');
    stop.type = 'button';
    stop.className = 'quiet';
    stop.textContent = 'Cancel';
    stop.setAttribute('aria-label', 'Don’t send ' + (f.name || 'this file'));
    const job = { f, conv, li, bar, state, stop, xhr: null, stopped: false };
    stop.addEventListener('click', () => {
      job.stopped = true;
      if (job.xhr) job.xhr.abort();
      const at = queue.indexOf(job);
      if (at >= 0) queue.splice(at, 1);
      dropLine(job, 0);
    });
    li.append(name, bar, state, stop);
    tray.appendChild(li);
    tray.hidden = false;
    return job;
  }
  function dropLine(job, after) {
    setTimeout(() => {
      job.li.remove();
      if (!tray.children.length) tray.hidden = true;
    }, after);
  }
  async function nextUpload() {
    if (uploading) return;
    const job = queue.shift();
    if (!job) return;
    uploading = true;
    try {
      await uploadOne(job);
    } finally {
      uploading = false;
      nextUpload();
    }
  }
  // One file: made smaller if it's a photo, sent with its progress shown,
  // and once the server has it, a message with it in the conversation it
  // was meant for, even if another one is on screen now.
  async function uploadOne(job) {
    job.state.textContent = 'Preparing';
    const f = await fitted(job.f).catch(() => job.f);
    for (let tries = 0; tries < 6 && !job.stopped; tries += 1) {
      job.state.textContent = 'Sending';
      const got = await sendForm(job, f);
      if (job.stopped) return;
      if (got.status === 429) {
        const wait = Math.min(got.retry || 2000, 10000);
        job.state.textContent = 'Waiting a moment';
        await new Promise((r) => setTimeout(r, wait));
        continue;
      }
      const a = got.answer;
      if (got.status >= 200 && got.status < 300 && a && a.id) {
        job.bar.value = 1;
        job.state.textContent = 'Sent';
        job.stop.hidden = true;
        dropLine(job, 1500);
        counter += 1;
        const nonce = 'n' + Date.now().toString(36) + counter;
        const body = [{ text: a.name, marks: ['file'], file: a.id }];
        if (job.conv === view) post(a.name, nonce, body);
        else send({ op: 'send', conversation: job.conv, body, nonce });
        return;
      }
      failedLine(job, (a && a.error && a.error.message) || 'Not sent.');
      return;
    }
    if (!job.stopped) failedLine(job, 'Too many at once. Try again in a moment.');
  }
  // A file that didn't go says why, until it is closed or a while passes.
  function failedLine(job, why) {
    job.li.classList.add('failed');
    job.state.textContent = why;
    job.stop.textContent = 'Close';
    job.stop.setAttribute('aria-label', 'Close');
    dropLine(job, 15000);
  }
  function sendForm(job, f) {
    return new Promise((resolve) => {
      const form = new FormData();
      form.append('conversation', job.conv);
      form.append('file', f, f.name || 'file');
      const x = new XMLHttpRequest();
      job.xhr = x;
      x.open('POST', FILES);
      x.withCredentials = true;
      x.setRequestHeader('X-CSRF-Token', CSRF);
      x.upload.addEventListener('progress', (e) => {
        if (e.lengthComputable && e.total) job.bar.value = e.loaded / e.total;
      });
      const done = () => {
        job.xhr = null;
        let answer = null;
        try { answer = JSON.parse(x.responseText); } catch (_) { /* not JSON */ }
        const after = Number(x.getResponseHeader('Retry-After'));
        const retry = (answer && answer.error && answer.error.retry_ms) || (after > 0 ? after * 1000 : 0);
        resolve({ status: x.status, answer, retry });
      };
      x.addEventListener('load', done);
      x.addEventListener('error', () => { job.xhr = null; resolve({ status: 0, answer: null, retry: 0 }); });
      x.addEventListener('abort', () => { job.xhr = null; resolve({ status: 0, answer: null, retry: 0 }); });
      x.send(form);
    });
  }

  // A photo is made smaller before it goes: at most 2048 pixels on its
  // long side. A JPEG (or a phone's HEIC, where the browser can read it) is
  // always written again as a JPEG, which leaves out what the camera kept
  // in it, such as where it was taken. A PNG or WebP is only written again
  // when it is larger than that, and stays the same kind. The browser
  // decodes it; a GIF (which may move) and anything it can't read go as
  // they are.
  const LONG_SIDE = 2048;
  async function fitted(f) {
    const photo = /^image\/(jpeg|heic|heif)$/.test(f.type);
    if (!(photo || /^image\/(png|webp)$/.test(f.type)) || !window.createImageBitmap) return f;
    let bmp;
    try {
      bmp = await createImageBitmap(f, { imageOrientation: 'from-image' });
    } catch (_) {
      return f;
    }
    const k = Math.min(1, LONG_SIDE / Math.max(bmp.width, bmp.height));
    if (k === 1 && !photo) {
      bmp.close();
      return f;
    }
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(bmp.width * k));
    c.height = Math.max(1, Math.round(bmp.height * k));
    c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
    bmp.close();
    const type = photo ? 'image/jpeg' : f.type;
    const blob = await new Promise((done) => c.toBlob(done, type, 0.85));
    // Not written (or not as asked), or no smaller for a PNG or WebP.
    if (!blob || blob.type !== type) return f;
    if (!photo && blob.size >= f.size) return f;
    return asFile(blob, f.name, photo ? 'jpg' : f.type.slice(6));
  }
  function asFile(blob, name, ext) {
    const base = (name || 'picture').replace(/\.[^.]*$/, '') || 'picture';
    return new File([blob], base + '.' + ext, { type: blob.type });
  }
  // The list of who is online folds into a drawer on a narrow screen.
  function drawer(open) {
    people.classList.toggle('open', open);
    scrim.hidden = !open;
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  toggle.addEventListener('click', () => drawer(!people.classList.contains('open')));
  scrim.addEventListener('click', () => drawer(false));
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    drawer(false);
    closeDirectory();
    closeFinder();
    if (threadView && !e.defaultPrevented && !tPanel.contains(e.target)) closeThread();
  });
  document.addEventListener('visibilitychange', markRead);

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

  // Threads: the replies to one message, in a panel beside the
  // conversation (the whole screen on a phone). Classic shows each reply in
  // the conversation too, with a link to its thread; modern shows only the
  // count under the message it answers.
  const tPanel = $('thread');
  const tLog = $('thread-log');
  const tList = $('thread-list');
  const tHead = $('thread-parent');
  const tOlder = $('thread-older');
  const tForm = $('thread-form');
  const tText = $('thread-text');
  const tFollow = $('thread-follow');
  let threadView = null; // { conv, parent, more, shown, loaded, older, following, head }
  const threadUnread = new Map(); // 'conversation parent' -> replies not read
  const threadEarly = new Map(); // number -> my reply pushed before its `sent`
  const tKey = (c, p) => c + ' ' + p;
  // An ephemeral room keeps no threads.
  const threadsHere = () => { const r = rooms.get(view); return !r || r.persistent !== false; };
  function threadsIn(id) {
    let n = 0;
    for (const [k, c] of threadUnread) if (k.startsWith(id + ' ')) n += c;
    return n;
  }
  // The panel's copies of message `number`: a reply, or the parent.
  function threadCopies(conv, number) {
    const v = threadView;
    if (!v || v.conv !== conv) return [];
    const out = [];
    const r = v.shown.get(number);
    if (r) out.push(r);
    if (v.head && number === v.parent) out.push(v.head);
    return out;
  }
  function drawReplies(li) {
    let b = li.querySelector('.replies-link');
    const n = li.inPanel ? 0 : li.replies || 0;
    if (!n) { if (b) b.remove(); return; }
    if (!b) {
      b = document.createElement('button');
      b.type = 'button';
      b.className = 'replies-link';
      b.addEventListener('click', (e) => { e.stopPropagation(); openThread(Number(li.dataset.number)); });
      li.appendChild(b);
    }
    b.textContent = n === 1 ? '1 reply' : n + ' replies';
    if (li.replyAt) {
      const t = document.createElement('time');
      t.textContent = 'last ' + clock(li.replyAt);
      t.dateTime = new Date(li.replyAt).toISOString();
      t.title = stamp(li.replyAt);
      b.appendChild(t);
    }
    const u = threadUnread.get(tKey(view, li.dataset.number)) || 0;
    if (u) {
      const c = document.createElement('span');
      c.className = 'count unread';
      c.textContent = u > 99 ? '99+' : String(u);
      b.appendChild(c);
    }
    b.setAttribute('aria-label', (n === 1 ? '1 reply' : n + ' replies') + (li.replyAt ? ', the last at ' + stamp(li.replyAt) : '') + (u ? ', ' + u + ' unread' : ''));
  }
  function redrawReplies() { shown.forEach((li) => drawReplies(li)); }
  function openThread(parent) {
    if (!view || !parent || !threadsHere()) return;
    if (threadView && threadView.conv === view && threadView.parent === parent) { tText.focus(); return; }
    if (threadView) closeThread();
    threadView = { conv: view, parent, more: null, shown: new Map(), loaded: false, older: false, following: false, head: null };
    tList.textContent = '';
    tHead.textContent = '';
    tOlder.hidden = true;
    tPanel.hidden = false;
    drawFollow();
    send({ op: 'thread', conversation: view, parent });
    threadUnread.delete(tKey(view, parent));
    redrawReplies();
    drawConvs();
    if (!touch) tText.focus();
  }
  function closeThread() {
    threadView = null;
    tPanel.hidden = true;
    tList.textContent = '';
    tHead.textContent = '';
    threadEarly.clear();
    for (const [n, p] of [...pending]) if (p.thread) pending.delete(n);
  }
  function drawFollow() {
    const on = !!(threadView && threadView.following);
    tFollow.textContent = on ? 'Following' : 'Follow';
    tFollow.setAttribute('aria-pressed', on ? 'true' : 'false');
  }
  const tAtBottom = () => tLog.scrollHeight - tLog.scrollTop - tLog.clientHeight < 80;
  function placeReplies(messages, how) {
    const v = threadView;
    if (!v) return;
    const stick = tAtBottom();
    const before = tLog.scrollHeight;
    const top = tLog.scrollTop;
    let first = null;
    for (const m of messages) {
      if (m.conversation !== v.conv || v.shown.has(m.number)) continue;
      const li = item(m, true);
      v.shown.set(m.number, li);
      actions(li);
      const after = [...tList.children].find((x) => !x.dataset.number || Number(x.dataset.number) > m.number);
      tList.insertBefore(li, after || null);
      if (!first || Number(first.dataset.number) > m.number) first = li;
    }
    if (!first) return;
    regroup(first.previousElementSibling || first);
    want(messages.map((m) => m.author));
    if (how === 'older') tLog.scrollTop = top + (tLog.scrollHeight - before);
    else if (how === 'first' || stick) tLog.scrollTo({ top: tLog.scrollHeight });
  }
  // A reply as it comes: the count under its parent, and the panel.
  function threadMessage(m, replies) {
    if (m.conversation === view && replies) {
      const parent = shown.get(m.thread);
      if (parent) { parent.replies = replies; parent.replyAt = m.at; drawReplies(parent); }
    }
    const v = threadView;
    if (!v || v.conv !== m.conversation || v.parent !== m.thread || v.shown.has(m.number)) return;
    if (m.author === me && [...pending.values()].some((p) => p.sent && p.thread)) {
      // Mine, here before the server's `sent`: wait for that a moment.
      threadEarly.set(m.number, m);
      setTimeout(() => {
        if (threadEarly.has(m.number)) { threadEarly.delete(m.number); placeReplies([m], 'live'); }
      }, 3000);
      return;
    }
    placeReplies([m], 'live');
  }
  function threadLoaded(f) {
    const v = threadView;
    if (!v || f.conversation !== v.conv || f.parent !== v.parent) return;
    v.more = f.more === undefined ? null : f.more;
    v.following = !!f.following;
    drawFollow();
    if (!v.loaded) {
      v.loaded = true;
      tHead.textContent = '';
      if (f.message) {
        v.head = item(f.message, true);
        actions(v.head);
        tHead.appendChild(v.head);
        want([f.message.author]);
      } else {
        const gone = document.createElement('li');
        gone.className = 'msg gone';
        gone.textContent = 'The message this thread answers is not shown.';
        tHead.appendChild(gone);
      }
      placeReplies(f.replies || [], 'first');
    } else {
      placeReplies(f.replies || [], 'older');
    }
    v.older = false;
    tOlder.hidden = v.more === null;
  }
  function olderReplies() {
    const v = threadView;
    if (!v || v.more === null || v.older) return;
    v.older = true;
    send({ op: 'thread', conversation: v.conv, parent: v.parent, before: v.more, limit: PAGE });
  }
  tOlder.addEventListener('click', olderReplies);
  tLog.addEventListener('scroll', () => { if (tLog.scrollTop < 40) olderReplies(); }, { passive: true });
  $('thread-close').addEventListener('click', closeThread);
  tFollow.addEventListener('click', () => {
    const v = threadView;
    if (v) send({ op: 'follow', conversation: v.conv, parent: v.parent, on: !v.following });
  });
  const withCodes = (t) => t.replace(/(^|[\s(]):([a-z0-9_+-]{1,30}):(?=$|[\s.,!?)])/gi,
    (all, pre, code) => (CODES.has(code.toLowerCase()) ? pre + CODES.get(code.toLowerCase()) : all));
  function fitReply() {
    tText.style.height = 'auto';
    tText.style.height = Math.min(tText.scrollHeight, 160) + 'px';
  }
  tText.addEventListener('input', fitReply);
  tForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const v = threadView;
    const t = withCodes(tText.value.replace(/\s+$/, ''));
    if (!v || !t.trim()) return;
    counter += 1;
    const nonce = 'n' + Date.now().toString(36) + counter;
    const body = spansOf(t);
    const li = item({ conversation: v.conv, number: 0, author: me, at: Date.now(), body, thread: v.parent }, true);
    li.classList.add('pending');
    li.dataset.nonce = nonce;
    tList.appendChild(li);
    group(li);
    pending.set(nonce, { li, text: t, body, sent: false, conv: v.conv, thread: v.parent });
    tLog.scrollTo({ top: tLog.scrollHeight });
    push(nonce);
    tText.value = '';
    fitReply();
    tText.focus();
  });
  tText.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.preventDefault(); closeThread(); return; }
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !touch) {
      e.preventDefault();
      tForm.requestSubmit();
    }
  });
  tForm.querySelector('.send').addEventListener('pointerdown', (e) => { e.preventDefault(); });

  // What a closed connection leads to: 'again' (connect now), 'sign-in',
  // or 'wait' (connect after a growing wait). A 1008 is not always a
  // sign-out: a token replaced by a device's proof while the connection
  // opens ends it the same way, before the page hears of the new one. So a
  // first 1008 is tried once more at once, and only a second, or a retry
  // the server won't open, goes to sign-in. The 1008 after a retry counts as
  // a first one again only once that retry stayed open 10 seconds, so a
  // connection cut soon after it opens (over the message rate, say) never
  // connects again and again. 1012 (connect again) takes the growing wait.
  // `lasted`: how long the connection was open, in milliseconds.
  function afterClose(code, renewing, opened, lasted, second) {
    if (renewing) return 'again';
    const out = code === 1008 || code === 4401 || code === 4403;
    const first = !second || (opened && lasted >= 10000);
    if (out && first) return 'again';
    if (out || (second && !opened)) return 'sign-in';
    return 'wait';
  }

  // The connection: reconnects with a growing wait, then catches up.
  function connect() {
    clearTimeout(timer);
    timer = null;
    if (ws && (ws.readyState === 0 || ws.readyState === 1)) return;
    say(retry ? 'Reconnecting…' : 'Connecting…', 'wait');
    ws = new WebSocket(url);
    let openedAt = 0;
    ws.addEventListener('open', () => { openedAt = Date.now(); send({ op: 'status' }); askPush(); });
    ws.addEventListener('message', (e) => {
      let f;
      try { f = JSON.parse(e.data); } catch (_) { return; }
      handle(f);
    });
    ws.addEventListener('close', (e) => {
      room = null;
      for (const r of rooms.values()) r.entered = false;
      for (const [nonce, p] of pending) if (p.sent) failed(nonce, 'Not sent.');
      const lasted = openedAt ? Date.now() - openedAt : 0;
      const next = afterClose(e.code, renewing, openedAt > 0, lasted, second);
      second = next === 'again' && !renewing;
      renewing = false;
      if (next === 'again') { retry = 0; connect(); return; }
      if (next === 'sign-in') {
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
  // The session's token was just replaced (a device's proof). This
  // connection still carries the old one, which the server will end: move
  // to a new connection now, without the offline notice.
  let renewing = false;
  window.addEventListener('wasp-session-renewed', () => {
    if (ws && ws.readyState === 1) { renewing = true; ws.close(1000); }
  });
  window.addEventListener('online', soon);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) soon(); });

  function handle(f) {
    switch (f.op) {
      case 'conversations':
        if (f.me && !me) {
          me = f.me;
          want([me]);
        }
        if (Array.isArray(f.blocked)) blocked = new Set(f.blocked);
        if (Array.isArray(f.hushed)) {
          const was = hushed;
          hushed = new Set(f.hushed);
          for (const a of new Set([...was, ...hushed])) if (was.has(a) !== hushed.has(a)) refold(a);
        }
        if (typeof f.admin === 'boolean') siteAdmin = f.admin;
        if (typeof f.edit_minutes === 'number') editMinutes = f.edit_minutes;
        // Waiting to be confirmed after sign-up: reads, and is told why it
        // can't post.
        if (Array.isArray(f.blocked)) {
          $('unconfirmed-text').textContent = f.unconfirmed || '';
          $('unconfirmed').hidden = !f.unconfirmed;
        }
        // A new connection starts back; still away, say so again.
        if (Array.isArray(f.blocked) && awaySaid) send({ op: 'away', on: true });
        for (const c of f.items || []) {
          if (c.kind !== 'direct' || !Array.isArray(c.members)) continue;
          const other = c.members.find((x) => x !== me) || me;
          const d = known(c.id, other, c.id === view ? 0 : c.unread || 0, c.at, c.last);
          d.read = c.read || 0;
        }
        drawConvs();
        if (!room) send({ op: 'rooms' });
        break;
      case 'conversation': {
        if (!Array.isArray(f.members)) break;
        const other = f.members.find((x) => x !== me) || me;
        known(f.id, other, 0);
        show(f.id);
        break;
      }
      case 'rooms': {
        if (f.invited) {
          for (const x of f.items || []) if (!rooms.has(x.id)) invites.set(x.id, x.name);
          drawInvites();
          break;
        }
        if (room) { if (dirOpen) drawDirectory(f); break; }
        const items = f.items || [];
        const r = items.find((x) => x.name === LOBBY && x.owner === SITE) || items.find((x) => x.name === LOBBY);
        if (r) { lobbyId = r.id; send({ op: 'enter', room: r.id }); } else say('The chatroom is not open yet', 'bad');
        break;
      }
      case 'categories':
        drawCategories(f.items || []);
        break;
      case 'room': {
        if (!f.id) break;
        if (!room && f.id === lobbyId) {
          // The chatroom: first in the list, then every room joined here.
          room = f.id;
          const old = new Map(rooms);
          rooms.clear();
          rooms.set(room, { name: LOBBY, topic: f.topic || '', about: f.about || '', pins: Array.isArray(f.pins) ? f.pins : [], unread: (old.get(room) || {}).unread || 0, entered: true, access: f.access || 'public', moderates: Array.isArray(f.words) || siteAdmin, persistent: f.persistent !== false });
          for (const [id, r] of old) if (id !== room) rooms.set(id, r);
          for (const id of savedRooms()) if (!rooms.has(id)) rooms.set(id, { name: 'room', topic: '', unread: 0, entered: false });
          for (const [id, r] of rooms) if (id !== room && !r.entered) send({ op: 'enter', room: id });
          // A room that won't take you back (closed, or you're kept out)
          // leaves the list.
          setTimeout(() => {
            if (!room) return;
            for (const [id, r] of [...rooms]) if (id !== room && !r.entered) gone(id);
          }, 5000);
          retry = 0;
          say('Live', 'ok');
          send({ op: 'who', room });
          send({ op: 'rooms', invited: true });
          if (joinLink) {
            send({ op: 'join_link', room: joinLink.room, token: joinLink.token, nonce: 'j1' });
            joinLink = null;
          }
          if (openLink) {
            send({ op: 'locate', conversation: openLink.conversation, number: openLink.number, nonce: 'l1' });
            openLink = null;
          }
          send({ op: 'saves' });
          if (!view || (!rooms.has(view) && !dms.has(view))) view = room;
          heading();
          if (!text.value) takeDraft(view);
          drawConvs();
          send({ op: 'history', conversation: view, limit: PAGE });
          for (const [nonce, p] of pending) if (!p.sent && !p.li.classList.contains('failed')) push(nonce);
          if (threadView && threadView.conv === view) { const p = threadView.parent; closeThread(); openThread(p); }
          break;
        }
        if (!room) break;
        if (making) {
          // Made: now go in.
          making = false;
          make.reset();
          wantView = f.id;
          send({ op: 'enter', room: f.id });
          break;
        }
        joined(f);
        saveRooms();
        if (editingRoom && f.id === view) {
          editingRoom = false;
          roomEdit.hidden = true;
          drawRoomPanel();
        }
        if (wantView === f.id) {
          wantView = null;
          show(f.id);
        } else if (view === f.id) {
          heading();
          send({ op: 'history', conversation: f.id, limit: PAGE });
        }
        drawConvs();
        break;
      }
      case 'history': {
        if (f.conversation !== view) break;
        const firstLoad = shown.size === 0;
        const how = loadingOlder ? 'older' : firstLoad ? 'first' : 'catch-up';
        if (how === 'older' || firstLoad) more = f.more === undefined ? null : f.more;
        loadingOlder = false;
        place(f.messages || [], how);
        edge();
        if (newMark && newMark.id === view && !newMark.number && how === 'first') {
          const top = Math.max(0, ...(f.messages || []).map((m) => m.number || 0));
          newMark.number = Math.max(1, top - newMark.count + 1);
        }
        if (newMark && newMark.id === view && newMark.number) markNew();
        if (flash && flash.id === view) pointAt();
        break;
      }
      case 'message': {
        const m = f.message;
        if (!m) break;
        typed(m.conversation, m.author, false);
        if (m.thread) threadMessage(m, f.replies);
        if (m.conversation !== view) {
          // A reply elsewhere counts in its thread, for whoever follows it.
          if (m.thread) break;
          // Somewhere else: counted, for the list.
          if (m.author === me) {
            if (dms.has(m.conversation)) known(m.conversation, undefined, undefined, m.at, m.number);
          } else if (rooms.has(m.conversation)) {
            rooms.get(m.conversation).unread += 1;
            alertFor(m, 'room');
          } else if (!m.group) {
            const d = known(m.conversation, dms.has(m.conversation) ? undefined : m.author, undefined, m.at, m.number);
            d.unread += 1;
            alertFor(m, 'dm');
          }
          drawConvs();
          break;
        }
        if (document.hidden && m.author !== me && dms.has(m.conversation) && !shown.has(m.number)) {
          hiddenNew += 1;
          drawTitle();
          alertFor(m, 'dm');
        }
        if (dms.has(m.conversation)) known(m.conversation, undefined, undefined, m.at, m.number);
        if (shown.has(m.number)) break;
        if (document.hidden && !m.thread && rooms.has(m.conversation)) alertFor(m, 'room');
        if (m.author === me && !m.thread && [...pending.values()].some((p) => p.sent && !p.thread)) {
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
        if (f.nonce === pollNonce) { pollNonce = ''; pollPanel.close(); break; }
        confirmed(f.nonce, f.number);
        break;
      case 'forwarded':
        fwdSending = false;
        if (fwdPanel.open) fwdPanel.close();
        say('Forwarded to ' + fwdTo, 'ok');
        setTimeout(() => { if (room) say('Live', 'ok'); }, 3000);
        break;
      case 'edited':
        if (f.message) changed(f.message);
        break;
      case 'deleted': {
        const li = f.conversation === view && shown.get(f.number);
        if (li) {
          const box = li.querySelector('form.edit');
          if (box) { box.remove(); li.querySelector('.text').hidden = false; li.classList.remove('editing'); }
          changed({ conversation: f.conversation, number: f.number, deleted: f.by || 'author' });
        }
        break;
      }
      case 'saved': {
        const close = editing.get(f.nonce);
        editing.delete(f.nonce);
        if (close) close();
        break;
      }
      case 'removed':
        break;
      case 'reacted':
        reacted(f);
        break;
      case 'reactions':
        reactionCounts(f);
        break;
      case 'poll':
        if (f.poll) polled(f);
        break;
      case 'voted':
        voted(f);
        break;
      case 'poll_closed':
        break;
      case 'mentioned': {
        const m = f.message;
        if (!m || !f.conversation) break;
        if (f.conversation === view && !document.hidden) {
          send({ op: 'read', conversation: f.conversation, number: m.number });
          break;
        }
        const x = atMe.get(f.conversation) || { name: f.name || 'room', count: 0, last: 0 };
        x.count += 1;
        x.last = Math.max(x.last, m.number || 0);
        if (f.name) x.name = f.name;
        atMe.set(f.conversation, x);
        alertFor(m, f.everyone ? 'everyone' : 'mention');
        drawConvs();
        break;
      }
      case 'found':
        drawFound(f);
        break;
      case 'saves':
        drawSaved(f);
        break;
      case 'push_key':
        pushWith(f.key);
        break;
      case 'save':
        wasSaved(f);
        break;
      case 'located':
        go(f);
        break;
      case 'pinned':
        pinned(f);
        break;
      case 'pins':
        drawPins(f);
        break;
      case 'thread':
        threadLoaded(f);
        break;
      case 'follow':
        if (threadView && f.conversation === threadView.conv && f.parent === threadView.parent) {
          threadView.following = !!f.on;
          drawFollow();
        }
        break;
      case 'thread_read':
        break;
      case 'thread_unread': {
        const v = threadView;
        if (v && v.conv === f.conversation && v.parent === f.parent && !document.hidden) {
          send({ op: 'thread_read', conversation: f.conversation, parent: f.parent });
          break;
        }
        threadUnread.set(tKey(f.conversation, f.parent), f.count || 0);
        redrawReplies();
        drawConvs();
        break;
      }
      case 'threads':
        for (const it of f.items || []) {
          if (it.conversation && it.parent && it.count) threadUnread.set(tKey(it.conversation, it.parent), it.count);
        }
        redrawReplies();
        drawConvs();
        break;
      case 'mentions':
        for (const it of f.items || []) {
          if (!it.conversation || !it.count) continue;
          const r = rooms.get(it.conversation);
          atMe.set(it.conversation, { name: r ? r.name : (it.name || 'a room'), count: it.count, last: it.last || 0 });
        }
        drawConvs();
        break;
      case 'typing':
        typed(f.conversation, f.account, true);
        break;
      case 'away':
        if (!f.account) break;
        if (f.on) awayPeople.add(f.account); else awayPeople.delete(f.account);
        drawPeople();
        break;
      case 'who': {
        if (!rooms.has(f.room)) break;
        const set = new Set(f.items || []);
        presence.set(f.room, set);
        roomAdmins.set(f.room, new Set(f.admins || []));
        for (const a of set) if (a !== me) awayPeople.delete(a);
        for (const a of f.away || []) if (a !== me) awayPeople.add(a);
        const shows = new Map((f.statuses || []).map((s) => [s.account, s]));
        for (const a of set) noteStatus(a, shows.get(a));
        want([...set]);
        drawPeople();
        if (invitePanel.open) drawList();
        break;
      }
      case 'entered': {
        if (!rooms.has(f.room)) break;
        if (!presence.has(f.room)) presence.set(f.room, new Set());
        presence.get(f.room).add(f.account);
        if (f.admin) {
          if (!roomAdmins.has(f.room)) roomAdmins.set(f.room, new Set());
          roomAdmins.get(f.room).add(f.account);
        }
        want([f.account]);
        askStatus([f.account]);
        drawPeople();
        if (invitePanel.open) drawList();
        break;
      }
      case 'exited':
        if (presence.has(f.room)) presence.get(f.room).delete(f.account);
        drawPeople();
        if (invitePanel.open) drawList();
        break;
      case 'profile':
        noteStatus(f.account, f.status);
        drawCard(f);
        break;
      case 'status':
        noteStatus(f.account, f);
        if (f.account === me && statusSaving) {
          statusSaving = false;
          statusPanel.close();
        }
        statusChanged();
        break;
      case 'link_joined':
        invites.delete(f.room);
        drawInvites();
        say('You joined #' + (f.name || 'a room'), 'ok');
        setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
        wantView = f.room;
        send({ op: 'enter', room: f.room });
        break;
      case 'room_link':
        linkUrl.value = location.origin + location.pathname + '?join=' + f.room + '.' + f.token;
        linkNew.hidden = false;
        linkUrl.select();
        drawLinks(f);
        break;
      case 'room_links':
      case 'room_unlink':
        drawLinks(f);
        break;
      case 'room_invited':
        if (!rooms.has(f.room)) {
          invites.set(f.room, f.name || 'room');
          drawInvites();
          say((f.by ? nameOf(f.by) : 'Someone') + ' invited you to #' + (f.name || 'a room'), 'ok');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
        }
        break;
      case 'room_invite':
        listChanged(f, true);
        break;
      case 'room_uninvite':
        if (f.account === me) { invites.delete(f.room); drawInvites(); break; }
        listChanged(f, false);
        break;
      case 'seen':
        (f.items || []).forEach((x) => {
          lastSeen.set(x.account, { online: !!x.online, at: Number(x.at) || 0, got: Date.now() });
          noteStatus(x.account, x.status);
        });
        drawPeople();
        drawStatusButton();
        break;
      case 'names':
        (f.items || []).forEach((x) => {
          if (x.gone) removed.add(x.account); else names.set(x.account, x.name);
          asked.delete(x.account);
        });
        rename();
        break;
      case 'error':
        if (f.nonce === 'fw1') {
          fwdSending = false;
          fwdSays(f.code === 'chat.slow_down' ? 'Wait a moment, then try again.'
            : f.code === 'chat.not_in_room' ? 'Go into that room first, then try again.'
            : (f.message || 'It was not forwarded.'));
          break;
        }
        if (f.nonce && f.nonce === pollNonce) {
          pollNonce = '';
          pollSays(f.code === 'chat.slow_down' ? 'Wait a moment, then try again.'
            : f.code === 'chat.not_in_room' ? 'Go into the room first, then try again.'
            : (f.message || 'The poll was not sent.'));
          break;
        }
        if (f.nonce && /^v\d+$/.test(f.nonce)) {
          say(f.code === 'chat.slow_down' ? 'Wait a moment, then vote again' : (f.message || 'That vote did not count'), 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
          break;
        }
        if (f.nonce === 'st1') {
          statusSaving = false;
          statusSays(f.code === 'chat.slow_down' ? 'Wait a moment, then try again.' : (f.message || 'The status was not saved.'));
          break;
        }
        if (f.nonce === 'j1') {
          say(f.message || 'That invite link does not work', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 6000);
          break;
        }
        if (f.nonce === 'o1') {
          if (card.open) { cardSays(f.message || 'You can’t write to them.'); break; }
          say(f.message || 'You can’t write to them', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 6000);
          break;
        }
        if (f.nonce === 'l1' || (f.nonce && /^sv\d+$/.test(f.nonce))) {
          say(f.nonce === 'l1' ? 'That message is gone, or not yours to read' : (f.message || 'Not saved'), 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 6000);
          break;
        }
        if (f.nonce && f.nonce === reportNonce) {
          reportSend.disabled = false;
          reportError.textContent = f.message || 'The report was not sent.';
          reportError.hidden = false;
          break;
        }
        if (f.nonce && /^m\d+$/.test(f.nonce)) {
          cardSays(f.message || 'That was not allowed.');
          break;
        }
        if (f.code === 'chat.no_thread' || f.code === 'chat.bad_thread' || f.code === 'chat.thread_full') {
          if (threadView && !threadView.loaded) closeThread();
          if (f.nonce && pending.has(f.nonce)) { failed(f.nonce, f.message || 'Not sent.'); break; }
          say(f.message || 'There is no such thread', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
          break;
        }
        if (f.nonce && (editing.has(f.nonce) || /^x\d+$/.test(f.nonce))) {
          // An edit or a delete the server turned down: the box stays open.
          editing.delete(f.nonce);
          say(f.message || 'That message can’t be changed', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
          break;
        }
        if (invitePanel.open || (card.open && !cardInviteButton.hidden && f.code !== 'chat.no_account')) {
          if (invitePanel.open) {
            panelError.textContent = f.message || 'That did not work.';
            panelError.hidden = false;
          } else {
            cardEmpty.textContent = f.message || 'That did not work.';
            cardEmpty.hidden = false;
          }
          break;
        }
        if (f.code === 'chat.no_account' && card.open) {
          cardEmpty.textContent = f.message || 'There is no such member.';
          cardEmpty.hidden = false;
          cardTalk.hidden = true;
          break;
        }
        if (editingRoom) {
          editingRoom = false;
          editError.textContent = f.message || 'That was not saved.';
          editError.hidden = false;
          break;
        }
        if (making) {
          making = false;
          makeError.textContent = f.message || 'The room was not made.';
          makeError.hidden = false;
          break;
        }
        if (wantView) {
          wantView = null;
          say(f.message || 'You can’t go in there', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
          break;
        }
        if (f.code === 'chat.reactions_full' || f.code === 'chat.reactions_mine_full') {
          say(f.message || 'No more reactions fit on that message', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
          break;
        }
        if (f.code === 'chat.cannot_write' && !f.nonce) {
          say('You can’t message them', 'wait');
          setTimeout(() => { if (room) say('Live', 'ok'); }, 3000);
          break;
        }
        if (f.nonce && pending.has(f.nonce)) {
          if (f.code === 'chat.slow_down' && f.retry_ms) {
            const n = f.nonce;
            say('You are sending faster than you may. Wait a moment…', 'wait');
            setTimeout(() => { push(n); if (room) say('Live', 'ok'); }, Math.min(f.retry_ms, 10000));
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
      case 'blocked':
        if (f.on) blocked.add(f.account); else blocked.delete(f.account);
        if (card.open && cardFor === f.account) {
          cardBlock.textContent = f.on ? 'Unblock' : 'Block';
          cardSays(f.on ? 'Blocked. You no longer see what they write, and they cannot message you.' : 'Unblocked.');
        }
        break;
      case 'hushed':
        if (f.on) hushed.add(f.account); else hushed.delete(f.account);
        refold(f.account);
        if (card.open && cardFor === f.account) {
          cardHush.textContent = f.on ? 'Unmute' : 'Mute for me';
          cardSays(f.on ? 'Muted, for you alone. Their messages in rooms fold away and set off no alerts. They are not told.' : 'Unmuted.');
        }
        break;
      case 'reported':
        if (reportBox.open) reportBox.close();
        say('Sent to the admins. Thank you.', 'ok');
        setTimeout(() => { if (room) say('Live', 'ok'); }, 4000);
        break;
      case 'muted':
        if (!f.room) break; // a conversation's notifications, not a room hold
        if (f.account) { cardSays('Muted in the room for 10 minutes.'); break; }
        say('A moderator muted you in this room for now', 'wait');
        setTimeout(() => { if (room) say('Live', 'ok'); }, 6000);
        break;
      case 'room_closed':
      case 'room_left':
      case 'kicked':
      case 'banned':
        if (f.account && f.account !== me) {
          // A moderator's answer, not news for me.
          if (f.op === 'kicked') cardSays('Put out of the room for 10 minutes.');
          if (f.op === 'banned') cardSays('Banned from the room.');
          break;
        }
        if (f.room && f.room !== room) {
          gone(f.room, f.op === 'room_closed' ? 'That room was closed' : 'You are out of that room');
          break;
        }
        say('You are out of the chatroom', 'bad');
        break;
      case 'account_banned':
        if (f.account && f.account !== me) { cardSays('Banned from the site.'); break; }
        say('You are out of the chatroom', 'bad');
        break;
      default:
        break;
    }
  }

  fit();
  connect();
})();
