// Checks the start shim's limit on requests in flight: with
// WASP_SHIM_MAX_REQUESTS=8 and a stand-in wasp that takes a moment to
// answer, 12 requests at once get 8 answers from wasp and 4 immediate 503s
// with Retry-After, and once those finish the next 8 all go through, on
// connections the shim kept. A kept connection that wasp drops is tried
// once more on a new one.
//
// Usage: node dev/ci/shim-busy.js
//
// The same file is also the stand-in wasp (`wasp` argument) and the shim's
// runner (`run` argument), which starts deploy/passenger/app.js with
// child_process.spawn pointed at the stand-in.
'use strict';

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');

const mode = process.argv[2];
const PIPE = '\\\\.\\pipe\\';

if (mode === 'wasp') {
  // Listens where the shim says and answers every request after 500 ms.
  // `/connections` answers at once with how many connections the shim has
  // opened; `/drop` on a connection that has served before is dropped
  // unanswered, as when wasp closes a kept connection just as it is taken.
  let connections = 0;
  const served = new WeakSet();
  const server = http.createServer((req, res) => {
    if (req.url === '/connections') {
      res.end(String(connections));
      return;
    }
    if (req.url === '/drop' && served.has(req.socket)) {
      req.socket.destroy();
      return;
    }
    served.add(req.socket);
    setTimeout(() => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok\n');
    }, 500);
  });
  server.on('connection', () => {
    connections += 1;
  });
  server.listen(process.env.WASP_SOCKET);
  process.stdin.on('end', () => process.exit(0));
  process.stdin.resume();
} else if (mode === 'run') {
  // Windows has no Unix sockets for Node: a named pipe stands in, and the
  // shim's folder for it is skipped.
  if (process.platform === 'win32') {
    const mkdir = fs.mkdirSync;
    const chmod = fs.chmodSync;
    const pipe = (p) => String(p).startsWith(PIPE);
    fs.mkdirSync = (p, ...rest) => (pipe(p) ? undefined : mkdir(p, ...rest));
    fs.chmodSync = (p, ...rest) => (pipe(p) ? undefined : chmod(p, ...rest));
  }
  const spawn = childProcess.spawn;
  childProcess.spawn = (_bin, _args, options) =>
    spawn(process.execPath, [__filename, 'wasp'], options);
  require(path.join(__dirname, '..', '..', 'deploy', 'passenger', 'app.js'));
} else {
  main().catch((e) => {
    console.error(`shim-busy: ${e.message}`);
    process.exit(1);
  });
}

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function get(port, where = '/') {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: where, agent: false }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (d) => {
        body += d;
      });
      res.on('end', () =>
        resolve({ status: res.statusCode, retry: res.headers['retry-after'], body }),
      );
    });
    req.on('error', (e) => resolve({ status: 0, error: e.message }));
  });
}

// A GET carrying a body and a plain GET sent together on one connection:
// the statuses that come back within five seconds.
const CRLF = String.fromCharCode(13, 10);
const OK = 'ok' + String.fromCharCode(10);

function twoOnOne(port) {
  return new Promise((resolve) => {
    const body = 'x=1';
    const s = net.connect(port, '127.0.0.1');
    let got = '';
    const done = () => {
      s.destroy();
      resolve([...got.matchAll(/HTTP\/1\.1 (\d{3})/g)].map((m) => Number(m[1])));
    };
    s.setEncoding('utf8');
    s.on('data', (d) => {
      got += d;
      if ((got.match(/HTTP\/1\.1 /g) || []).length >= 2 && got.endsWith(OK)) done();
    });
    s.on('close', done);
    s.on('error', done);
    setTimeout(done, 5000).unref();
    s.write(
      [`GET / HTTP/1.1`, 'Host: x', `Content-Length: ${body.length}`, '', body].join(CRLF) +
        ['GET / HTTP/1.1', 'Host: x', '', ''].join(CRLF),
    );
  });
}

async function ready(port, deadline) {
  for (;;) {
    const r = await get(port);
    if (r.status === 200) return;
    if (Date.now() > deadline) throw new Error('the shim did not answer');
    await new Promise((done) => setTimeout(done, 200));
  }
}

function tally(results) {
  const counts = {};
  for (const r of results) {
    const key = r.status === 503 ? `503 retry-after ${r.retry}` : String(r.status);
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-'));
  const port = await freePort();
  const shim = childProcess.spawn(process.execPath, [__filename, 'run'], {
    env: {
      ...process.env,
      PORT: String(port),
      WASP_SOCKET:
        process.platform === 'win32'
          ? PIPE + path.basename(dir)
          : path.join(dir, 'w.sock'),
      WASP_SHIM_MAX_REQUESTS: '8',
    },
    stdio: ['pipe', 'inherit', 'inherit'],
  });
  let failed = false;
  const check = (what, got, want) => {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    console.log(`${ok ? 'ok' : 'FAILED'}: ${what}: ${JSON.stringify(got)}`);
    if (!ok) failed = true;
  };
  try {
    await ready(port, Date.now() + 20_000);
    const burst = await Promise.all(Array.from({ length: 12 }, () => get(port)));
    check('12 at once with room for 8', tally(burst), { 200: 8, '503 retry-after 1': 4 });
    const after = await Promise.all(Array.from({ length: 8 }, () => get(port)));
    check('8 more once those finished', tally(after), { 200: 8 });
    // The start's own check, then 8 kept connections: the second 8 opened
    // none.
    const opened = Number((await get(port, '/connections')).body);
    check(`connections to wasp for 21 requests: ${opened}`, opened <= 9, true);
    const dropped = await get(port, '/drop');
    check('a kept connection dropped by wasp, sent again', dropped.status, 200);
    // A GET with a body has a connection to wasp of its own, which wasp
    // closes; the visitor's stays open for the next request on it.
    check('a GET with a body, then a GET, on one connection', await twoOnOne(port), [200, 200]);
  } finally {
    shim.kill('SIGTERM');
    fs.rmSync(dir, { recursive: true, force: true });
  }
  process.exit(failed ? 1 : 0);
}
