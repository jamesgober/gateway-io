// Checks the start shim's WebSocket socket (run-ws/ws.sock) across starts
// and restarts, with real processes overlapping as they do when Passenger
// starts a new app process before the old one has stopped:
//
//   a. a normal start: ws.sock is made 0660, and an upgrade through it
//      reaches wasp, with the client nginx names, and carries data both
//      ways;
//   b. a restart where the old shim stops last: ws.sock answers every check
//      throughout, and is served by the new shim once it is up and after
//      the old one has exited;
//   c. a restart where the old shim stops first, while the new one still
//      waits for its wasp: the old one serves ws.sock until it stops, and
//      the new one serves it once its wasp is up;
//   d. a stale ws.sock that nobody listens on is replaced at start, and the
//      socket names of processes that are gone are cleared;
//   e. a ws.sock that can't be served (a folder in its place, or run-ws
//      not writable) makes every answer carry `x-wasp-ws: down` after
//      WASP_SHIM_WS_TIMEOUT, while pages still work, and the field goes
//      once the cause is fixed;
//   f. a shim from before this change, which removes ws.sock when it
//      stops: the new shim puts its own back.
//
// Usage: node dev/ci/shim-ws.js [app.js]
//
// app.js defaults to deploy/passenger/app.js. Each case copies it into an
// application folder of its own, with a run-ws folder beside it. Unix
// sockets only: on Windows, Node's socket paths are named pipes, so the
// test says so and passes.
//
// The same file is also the stand-in wasp (`wasp` argument), the shim's
// runner (`run` argument), and a stand-in for an older shim's WebSocket
// socket (`old-front` argument).
'use strict';

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');

const mode = process.argv[2];
const CRLF = String.fromCharCode(13, 10);
const HEAD_END = CRLF + CRLF;
const CLIENT = '203.0.113.9';

if (mode === 'wasp') {
  // Listens where the shim says, after WASP_DELAY_MS. Every answer and
  // every upgrade names this wasp (`x-who`, from WHO); an upgrade also
  // says which client it was told, and then echoes what it gets.
  const who = process.env.WHO || '?';
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain', 'x-who': who });
    res.end('ok\n');
  });
  server.on('upgrade', (req, sock) => {
    sock.on('error', () => {});
    sock.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'upgrade: websocket',
        'connection: Upgrade',
        `x-who: ${who}`,
        `x-seen-for: ${req.headers['x-forwarded-for'] || ''}`,
        '',
        '',
      ].join(CRLF),
    );
    sock.on('data', (d) => sock.write(d));
  });
  setTimeout(() => server.listen(process.env.WASP_SOCKET), Number(process.env.WASP_DELAY_MS) || 0);
  process.stdin.on('end', () => process.exit(0));
  process.stdin.resume();
} else if (mode === 'run') {
  const spawn = childProcess.spawn;
  childProcess.spawn = (_bin, _args, options) =>
    spawn(process.execPath, [__filename, 'wasp'], options);
  require(process.env.SHIM_APP);
} else if (mode === 'old-front') {
  // Listens on the path itself, as the shim did before this change. Node
  // removes that path when the socket closes.
  const server = net.createServer((c) => c.destroy());
  server.listen(process.argv[3]);
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
} else {
  // After the whole file has run, so the case list below exists.
  setImmediate(() =>
    main().then(
      (code) => process.exit(code),
      (e) => {
        console.error(`shim-ws: ${e.message}`);
        process.exit(1);
      },
    ),
  );
}

function sleep(ms) {
  return new Promise((done) => setTimeout(done, ms));
}

// A port for a shim, checked the way the shim listens (every address). It
// is picked below 32768, under the range Linux and macOS give outgoing
// connections, so a connection made in the meantime can't take it before
// the shim listens.
async function freePort() {
  for (let i = 0; i < 200; i++) {
    const port = 20000 + Math.floor(Math.random() * 12768);
    const free = await new Promise((resolve) => {
      const s = net.createServer();
      s.once('error', () => resolve(false));
      s.listen(port, () => s.close(() => resolve(true)));
    });
    if (free) return port;
  }
  throw new Error('no free port found in 200 tries');
}

// A GET through the shim's own port: the status, x-wasp-ws, and which wasp
// answered.
function get(port) {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: '/health', agent: false }, (res) => {
      res.resume();
      res.on('end', () =>
        resolve({
          status: res.statusCode,
          ws: res.headers['x-wasp-ws'] || 'none',
          who: res.headers['x-who'],
        }),
      );
    });
    req.on('error', () => resolve({ status: 0, ws: 'none' }));
    req.setTimeout(3000, () => req.destroy());
  });
}

async function ready(port, ms) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if ((await get(port)).status === 200) return true;
    await sleep(100);
  }
  return false;
}

// Whether something accepts a connection on the socket.
function answers(where) {
  return new Promise((resolve) => {
    const s = net.connect({ path: where });
    const done = (yes) => {
      s.destroy();
      resolve(yes);
    };
    s.setTimeout(2000, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

// A WebSocket upgrade through the socket, as nginx sends it: the status,
// which wasp answered, the client it was told, and the echo of "ping".
function upgrade(where) {
  return new Promise((resolve) => {
    const s = net.connect({ path: where });
    let got = '';
    let head = null;
    const done = (extra) => {
      s.destroy();
      resolve({ ...(head || {}), ...extra });
    };
    s.setEncoding('utf8');
    s.setTimeout(3000, () => done({ error: 'no answer within 3s' }));
    s.once('error', (e) => done({ error: e.code || e.message }));
    s.on('data', (d) => {
      got += d;
      if (!head) {
        const end = got.indexOf(HEAD_END);
        if (end < 0) return;
        const lines = got.slice(0, end).split(CRLF);
        const fields = {};
        for (const line of lines.slice(1)) {
          const at = line.indexOf(':');
          if (at > 0) fields[line.slice(0, at).trim().toLowerCase()] = line.slice(at + 1).trim();
        }
        head = {
          status: Number(lines[0].split(' ')[1]),
          who: fields['x-who'],
          seenFor: fields['x-seen-for'],
        };
        got = got.slice(end + HEAD_END.length);
        if (head.status !== 101) return done({});
        s.write('ping');
      }
      if (got.includes('ping')) done({ echo: 'ping' });
    });
    s.once('connect', () => {
      s.write(
        [
          'GET /ws/chat HTTP/1.1',
          'host: chat.example.test',
          'upgrade: websocket',
          'connection: upgrade',
          'sec-websocket-version: 13',
          'sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==',
          `x-wasp-client: ${CLIENT}`,
          '',
          '',
        ].join(CRLF),
      );
    });
  });
}

// Which wasp answers an upgrade through the socket, or the error.
async function servedBy(where) {
  const r = await upgrade(where);
  return r.who || r.error || `status ${r.status}`;
}

// Polls `test` until it gives something truthy or `ms` pass.
async function waitFor(test, ms) {
  const until = Date.now() + ms;
  for (;;) {
    const got = await test();
    if (got || Date.now() >= until) return got;
    await sleep(100);
  }
}

// Connects to the socket every 50 ms until stopped; counts the misses.
function prober(where) {
  let on = true;
  let tries = 0;
  let misses = 0;
  const loop = (async () => {
    while (on) {
      tries += 1;
      if (!(await answers(where))) misses += 1;
      await sleep(50);
    }
  })();
  return async () => {
    on = false;
    await loop;
    return { tries, misses };
  };
}

function exited(proc, ms) {
  if (proc.exitCode !== null || proc.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(false), ms);
    proc.once('exit', () => {
      clearTimeout(t);
      resolve(true);
    });
  });
}

async function stop(proc) {
  if (proc.exitCode !== null || proc.signalCode !== null) return;
  proc.kill('SIGTERM');
  if (!(await exited(proc, 10_000))) {
    proc.kill('SIGKILL');
    await exited(proc, 5000);
  }
}

// One case's application folder: app.js copied in, run-ws beside it.
function appFolder(t, app) {
  t.app = path.join(t.dir, 'app');
  t.runWs = path.join(t.app, 'run-ws');
  t.ws = path.join(t.runWs, 'ws.sock');
  fs.mkdirSync(t.runWs, { recursive: true });
  fs.chmodSync(t.runWs, 0o700);
  fs.copyFileSync(app, path.join(t.app, 'app.js'));
}

async function startShim(t, who, env = {}) {
  const port = await freePort();
  const proc = childProcess.spawn(process.execPath, [__filename, 'run'], {
    env: {
      ...process.env,
      PORT: String(port),
      SHIM_APP: path.join(t.app, 'app.js'),
      WASP_SOCKET: path.join(t.dir, `w-${who}.sock`),
      WASP_START_TIMEOUT: '20',
      WHO: who,
      ...env,
    },
    stdio: ['pipe', 'inherit', 'pipe'],
  });
  // The shim's errors still go to the output. One that says its own port
  // was taken means another program got there first: the case runs again.
  let tail = '';
  const taken = new RegExp(`EADDRINUSE.*:${port}(?![0-9])`);
  proc.stderr.on('data', (d) => {
    process.stderr.write(d);
    tail = (tail + d).slice(-4096);
    if (!t.portTaken && taken.test(tail)) t.portTaken = `${who}'s port ${port}`;
  });
  t.procs.push(proc);
  return { who, port, proc };
}

function startOldFront(t) {
  const proc = childProcess.spawn(process.execPath, [__filename, 'old-front', t.ws], {
    stdio: ['ignore', 'inherit', 'inherit'],
  });
  t.procs.push(proc);
  return proc;
}

const cases = [
  [
    'a',
    'a normal start',
    async (t, check) => {
      const a = await startShim(t, 'A');
      check('the shim answers', await ready(a.port, 20_000), true);
      const u = await waitFor(async () => {
        const r = await upgrade(t.ws);
        return r.who ? r : null;
      }, 5000);
      check('an upgrade through ws.sock is switched', u && u.status, 101);
      check('by the stand-in wasp', u && u.who, 'A');
      check('with the client nginx named', u && u.seenFor, CLIENT);
      check('and the tunnel carries data both ways', u && u.echo, 'ping');
      const mode = fs.existsSync(t.ws) ? (fs.statSync(t.ws).mode & 0o777).toString(8) : 'missing';
      check('ws.sock is 0660', mode, '660');
    },
  ],
  [
    'b',
    'a restart where the old shim stops last',
    async (t, check) => {
      const a = await startShim(t, 'A');
      check('A answers', await ready(a.port, 20_000), true);
      check('A serves ws.sock', await waitFor(async () => (await servedBy(t.ws)) === 'A', 5000), true);
      const probe = prober(t.ws);
      const b = await startShim(t, 'B');
      check('B answers', await ready(b.port, 20_000), true);
      check(
        'B serves ws.sock once it is up, while A still runs',
        await waitFor(async () => (await servedBy(t.ws)) === 'B', 5000),
        true,
      );
      check('A was still running then', a.proc.exitCode, null);
      await stop(a.proc);
      check('B serves ws.sock right after A exited', await servedBy(t.ws), 'B');
      await sleep(1000);
      check('and a second later', await servedBy(t.ws), 'B');
      const p = await probe();
      check(`ws.sock answered every check through the restart (${p.tries} checks)`, p.misses, 0);
    },
  ],
  [
    'c',
    'a restart where the old shim stops first',
    async (t, check) => {
      const a = await startShim(t, 'A');
      check('A answers', await ready(a.port, 20_000), true);
      check('A serves ws.sock', await waitFor(async () => (await servedBy(t.ws)) === 'A', 5000), true);
      const b = await startShim(t, 'B', { WASP_DELAY_MS: '4000' });
      await sleep(1000);
      check('B is still waiting for its wasp', (await get(b.port)).status, 0);
      check('A still serves ws.sock while B starts', await servedBy(t.ws), 'A');
      await stop(a.proc);
      check('B was still waiting when A exited', (await get(b.port)).status, 0);
      check('B answers', await ready(b.port, 20_000), true);
      check(
        'B serves ws.sock once its wasp is up',
        await waitFor(async () => (await servedBy(t.ws)) === 'B', 5000),
        true,
      );
      await sleep(1000);
      check('and a second later', await servedBy(t.ws), 'B');
    },
  ],
  [
    'd',
    'a stale ws.sock at start',
    async (t, check) => {
      // A process that listened on ws.sock and was killed: nothing removed
      // the file.
      const dead = startOldFront(t);
      check('the old socket answered', await waitFor(() => answers(t.ws), 5000), true);
      dead.kill('SIGKILL');
      await exited(dead, 5000);
      check('ws.sock is left, answering nobody', [fs.existsSync(t.ws), await answers(t.ws)], [true, false]);
      const goneName = path.join(t.runWs, `ws.${dead.pid}.sock`);
      const liveName = path.join(t.runWs, `ws.${process.pid}.sock`);
      fs.writeFileSync(goneName, '');
      fs.writeFileSync(liveName, '');
      const a = await startShim(t, 'A');
      check('A answers', await ready(a.port, 20_000), true);
      check(
        'the stale ws.sock is replaced',
        await waitFor(async () => (await servedBy(t.ws)) === 'A', 5000),
        true,
      );
      check('the name of a process that is gone is cleared', fs.existsSync(goneName), false);
      check('the name of a live process stays', fs.existsSync(liveName), true);
    },
  ],
  [
    'e',
    'ws.sock cannot be served',
    async (t, check) => {
      // A folder where ws.sock goes: nothing can be renamed onto it.
      fs.mkdirSync(t.ws);
      const a = await startShim(t, 'A', { WASP_SHIM_WS_TIMEOUT: '2' });
      check('A answers', await ready(a.port, 20_000), true);
      const down = await waitFor(async () => {
        const r = await get(a.port);
        return r.ws === 'down' ? r : null;
      }, 10_000);
      check('with a folder in its place, answers carry x-wasp-ws: down', down && down.ws, 'down');
      check('and pages still work', down && down.status, 200);
      fs.rmdirSync(t.ws);
      check(
        'once the folder is gone, ws.sock is served',
        await waitFor(async () => (await servedBy(t.ws)) === 'A', 5000),
        true,
      );
      check('and the field goes', (await get(a.port)).ws, 'none');
      await stop(a.proc);

      if (typeof process.getuid === 'function' && process.getuid() === 0) {
        console.log('skipped: run-ws not writable (root can write any folder)');
        return;
      }
      fs.chmodSync(t.runWs, 0o500);
      const b = await startShim(t, 'B', { WASP_SHIM_WS_TIMEOUT: '2' });
      check('B answers', await ready(b.port, 20_000), true);
      const down2 = await waitFor(async () => {
        const r = await get(b.port);
        return r.ws === 'down' ? r : null;
      }, 10_000);
      check('with run-ws not writable, answers carry x-wasp-ws: down', down2 && down2.ws, 'down');
      check('and pages still work', down2 && down2.status, 200);
      fs.chmodSync(t.runWs, 0o700);
      check(
        'once run-ws is writable, ws.sock is served',
        await waitFor(async () => (await servedBy(t.ws)) === 'B', 5000),
        true,
      );
      check('and the field goes', (await get(b.port)).ws, 'none');
    },
  ],
  [
    'f',
    'an older shim that removes ws.sock when it stops',
    async (t, check) => {
      const old = startOldFront(t);
      check('the older shim answers on ws.sock', await waitFor(() => answers(t.ws), 5000), true);
      const b = await startShim(t, 'B');
      check('B answers', await ready(b.port, 20_000), true);
      check(
        'B serves ws.sock once it is up',
        await waitFor(async () => (await servedBy(t.ws)) === 'B', 5000),
        true,
      );
      await stop(old);
      check(
        'B serves ws.sock again soon after the older shim stopped',
        await waitFor(async () => (await servedBy(t.ws)) === 'B', 3000),
        true,
      );
      await sleep(1000);
      check('and a second later', await servedBy(t.ws), 'B');
    },
  ],
];

// One run of a case in a folder of its own. Its checks are printed as they
// are made; the answer is whether all passed, and which shim's port another
// program took first, if one did.
async function runCase(root, app, id, run) {
  const t = { dir: fs.mkdtempSync(path.join(root, `${id}-`)), procs: [], portTaken: null };
  let ok = true;
  const check = (what, got, want) => {
    const good = JSON.stringify(got) === JSON.stringify(want);
    console.log(`${good ? 'ok' : 'FAILED'}: ${id}: ${what}: ${JSON.stringify(got)}`);
    if (!good) ok = false;
  };
  try {
    appFolder(t, app);
    await run(t, check);
  } catch (e) {
    check('ran to the end', e.message, null);
  } finally {
    for (const proc of t.procs) await stop(proc);
    try {
      fs.chmodSync(t.runWs, 0o700);
    } catch (_) {
      // Never made.
    }
  }
  return { ok, portTaken: t.portTaken };
}

async function main() {
  if (process.platform === 'win32') {
    console.log('shim-ws: skipped: it needs Unix sockets, and Node on Windows has named pipes instead');
    return 0;
  }
  const app = path.resolve(
    mode || path.join(__dirname, '..', '..', 'deploy', 'passenger', 'app.js'),
  );
  console.log(`shim-ws: testing ${app}`);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sw-'));
  const failed = [];
  for (const [id, name, run] of cases) {
    // A shim whose port was taken never came up, so its case says nothing
    // about the shim: it runs again on new ports, at most three times.
    let r;
    for (let attempt = 1; attempt <= 3; attempt++) {
      console.log(attempt === 1 ? `-- ${id}: ${name}` : `-- ${id}: ${name} (attempt ${attempt})`);
      r = await runCase(root, app, id, run);
      if (!r.portTaken) break;
      console.log(
        `shim-ws: ${id}: ${r.portTaken} was taken by another program before the shim listened (EADDRINUSE)` +
          (attempt < 3 ? '; running the case again on new ports' : '; giving up after 3 attempts'),
      );
    }
    if (!r.ok || r.portTaken) failed.push(id);
  }
  fs.rmSync(root, { recursive: true, force: true });
  console.log(failed.length ? `shim-ws: cases failed: ${failed.join(', ')}` : 'shim-ws: every case passed');
  return failed.length ? 1 : 0;
}
