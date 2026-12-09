// Keeps a session bound to the browser that signed in.
//
// On a page with a password field, this makes a P-256 key (once) with
// WebCrypto, never readable from the page (extractable: false), keeps it in
// IndexedDB, and puts its public half in a cookie for the sign-in to bind.
// While a session is bound, it signs a fresh challenge every few minutes, so
// the session holds; a copy of the session cookie on another client can't,
// and is refused once its proof comes due. A browser without WebCrypto or
// IndexedDB does nothing here and signs in unbound.
(function () {
  'use strict';

  var KEY = '__Host-nexdevice';
  var BOUND = '__Host-nexbound';
  var PROVE = '__Host-nexprove';
  // Prove again after this long while the page is in view (a proof holds
  // ten minutes).
  var EVERY = 4 * 60 * 1000;

  var me = document.currentScript;
  var base = me ? me.src.replace(/_device\.js(\?.*)?$/, '') : '/';
  var subtle = window.crypto && window.crypto.subtle;
  var can = !!(subtle && window.indexedDB && window.fetch && window.Promise);

  function cookie(name) {
    var all = document.cookie ? document.cookie.split('; ') : [];
    for (var i = 0; i < all.length; i++) {
      var eq = all[i].indexOf('=');
      if (all[i].slice(0, eq) === name) return all[i].slice(eq + 1);
    }
    return null;
  }

  function setCookie(name, value, seconds) {
    document.cookie = name + '=' + value + '; Path=/; Secure; SameSite=Strict; Max-Age=' + seconds;
  }

  function hex(buf) {
    var b = new Uint8Array(buf);
    var s = '';
    for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s;
  }

  function unhex(text) {
    var b = new Uint8Array(text.length / 2);
    for (var i = 0; i < b.length; i++) b[i] = parseInt(text.substr(i * 2, 2), 16);
    return b;
  }

  // The one record in IndexedDB: { priv: CryptoKey, pub: hex, id: hex }.
  function store(mode, work) {
    return new Promise(function (ok, fail) {
      var open = indexedDB.open('wasp-device', 1);
      open.onupgradeneeded = function () { open.result.createObjectStore('keys'); };
      open.onerror = function () { fail(open.error); };
      open.onsuccess = function () {
        var db = open.result;
        var tx = db.transaction('keys', mode);
        var req = work(tx.objectStore('keys'));
        tx.oncomplete = function () { db.close(); ok(req.result); };
        tx.onerror = function () { db.close(); fail(tx.error); };
      };
    });
  }

  function load() {
    return store('readonly', function (s) { return s.get('this'); });
  }

  function save(record) {
    return store('readwrite', function (s) { return s.put(record, 'this'); });
  }

  // The key, made the first time.
  function key() {
    return load().then(function (k) {
      if (k && k.priv && k.pub) return k;
      return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
        .then(function (pair) {
          return subtle.exportKey('raw', pair.publicKey).then(function (raw) {
            var made = { priv: pair.privateKey, pub: hex(raw), id: '' };
            return save(made).then(function () { return made; });
          });
        });
    });
  }

  // Signs this session's challenge: 'ok' when the session holds, 'none'
  // when it is not bound, 'ended' when the proof failed and the session was
  // ended, 'later' when it could not be done now.
  var busy = null;
  function prove() {
    if (busy) return busy;
    var head = { 'X-Wasp-Device': '1' };
    busy = load().catch(function () { return null; }).then(function (k) {
      return fetch(base + '_device/challenge', { credentials: 'same-origin', cache: 'no-store', headers: head })
        .then(function (r) {
          if (r.status === 204) return 'none';
          if (!r.ok) return 'later';
          return r.text().then(function (challenge) {
            var signed = k && k.priv
              ? subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.priv, unhex(challenge)).then(hex)
              : Promise.resolve('');
            return signed.then(function (signature) {
              return fetch(base + '_device/prove', {
                method: 'POST',
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { 'X-Wasp-Device': '1', 'Content-Type': 'application/x-www-form-urlencoded' },
                body: 'challenge=' + challenge + '&signature=' + signature
              });
            }).then(function (r) {
              if (r.status === 204 && r.headers.get('X-Wasp-Session') === 'renewed') renewed();
              if (r.status === 204) return 'ok';
              if (r.status === 403) return 'ended';
              return 'later';
            });
          });
        });
    }).then(function (how) {
      busy = null;
      if (how === 'ok') {
        try { localStorage.setItem('wasp-device-proved', String(Date.now())); } catch (e) {}
      }
      return how;
    }, function () {
      busy = null;
      return 'later';
    });
    return busy;
  }

  // The proof replaced the session's token. Pages holding a connection
  // made with the old one (chat) move to a new one; other tabs hear it
  // through storage.
  function renewed() {
    try { localStorage.setItem('wasp-session-renewed', String(Date.now())); } catch (e) {}
    window.dispatchEvent(new Event('wasp-session-renewed'));
  }
  window.addEventListener('storage', function (e) {
    if (e.key === 'wasp-session-renewed') window.dispatchEvent(new Event('wasp-session-renewed'));
  });

  function ended() {
    setCookie(PROVE, '', 0);
    location.replace(base + '_device/ended');
  }

  function due() {
    var at = 0;
    try { at = Number(localStorage.getItem('wasp-device-proved')) || 0; } catch (e) {}
    return Date.now() - at > EVERY;
  }

  function keepUp() {
    if (document.visibilityState !== 'visible' || !cookie(BOUND) || !due()) return;
    prove().then(function (how) { if (how === 'ended') ended(); });
  }

  // A page that asks for a password: the key's public half goes with the
  // sign-in, which waits for it.
  if (can && document.querySelector('input[type=password]')) {
    var ready = key().then(function (k) {
      setCookie(KEY, k.pub + (k.id ? '.' + k.id : ''), 900);
    }).catch(function () {});
    document.addEventListener('submit', function (e) {
      var form = e.target;
      if (!form.querySelector || !form.querySelector('input[type=password]')) return;
      if (form.getAttribute('data-device-ready')) return;
      e.preventDefault();
      var by = e.submitter;
      ready.then(function () {
        // After this event is done: a form sent while its submit event is
        // still being handled is ignored.
        setTimeout(function () {
          form.setAttribute('data-device-ready', '1');
          if (form.requestSubmit) form.requestSubmit(by || undefined);
          else form.submit();
        }, 0);
      });
    }, true);
  }

  // The session is bound: keep the device's id with its key.
  var bound = cookie(BOUND);
  if (can && bound) {
    load().then(function (k) {
      if (k && k.pub && k.id !== bound) {
        k.id = bound;
        return save(k);
      }
    }).catch(function () {});
  }

  if (!can) return;

  // Just signed in: prove it, then go on.
  var next = document.getElementById('wasp-device-next');
  if (next) {
    prove().then(function (how) {
      if (how === 'ended') return ended();
      setCookie(PROVE, '', 0);
      location.replace(next.href);
    });
    return;
  }

  // The server asked for a proof: '1' when this page was shown to a guest
  // for want of it (shown again after), '0' when the session was just made.
  var asked = cookie(PROVE);
  if (asked) {
    prove().then(function (how) {
      if (how === 'ended') return ended();
      if (how !== 'ok') return;
      setCookie(PROVE, '', 0);
      if (asked !== '1') return;
      // Never round and round: at most three times a minute.
      var now = Date.now();
      var tries = [];
      try { tries = JSON.parse(sessionStorage.getItem('wasp-device-reloads') || '[]'); } catch (e) {}
      tries = tries.filter(function (t) { return now - t < 60000; });
      if (tries.length >= 3) return;
      tries.push(now);
      try { sessionStorage.setItem('wasp-device-reloads', JSON.stringify(tries)); } catch (e) {}
      location.reload();
    });
  } else {
    keepUp();
  }
  setInterval(keepUp, 60000);
  document.addEventListener('visibilitychange', keepUp);
})();
