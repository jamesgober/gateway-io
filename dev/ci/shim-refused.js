// Checks the start shim when wasp refuses to start: a stand-in wasp that
// writes `database-log-damaged` and a reason to WASP_REFUSED_FILE and exits
// with 78 leaves the shim up, answering every request with 503, the kind in
// x-wasp-refused, Retry-After 3600 and never the reason, and starting wasp
// only once. A stand-in that exits with 78 and writes nothing still takes
// the shim down with it, as before.
//
// Usage: node dev/ci/shim-refused.js
//
// The same file is also the stand-in wasp (`wasp` argument) and the shim's
// runner (`run` argument), as in shim-busy.js.
'use strict';

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');

const mode = process.argv[2];
const PIPE = '\\\\.\\pipe\\';
const REASON = 'the database has a damaged record in its log at byte 4242';

if (mode === 'wasp') {
  fs.appendFileSync(process.env.SPAWNS, 'x');
  if (process.env.WRITE_RECORD === '1') {
    fs.writeFileSync(process.env.WASP_REFUSED_FILE, `database-log-damaged\n${REASON}\n`);
  }
  process.exit(78);
} else if (mode === 'run') {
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
    console.error(`shim-refused: ${e.message}`);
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

function get(port, where = '/health') {
  return new Promise((resolve) => {
    const req = http.get({ host: '127.0.0.1', port, path: where, agent: false }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (d) => {
        body += d;
      });
      res.on('end', () =>
        resolve({
          status: res.statusCode,
          refused: res.headers['x-wasp-refused'],
          retry: res.headers['retry-after'],
          body,
        }),
      );
    });
    req.on('error', (e) => resolve({ status: 0, error: e.message }));
  });
}

function start(dir, port, writeRecord) {
  const spawns = path.join(dir, `spawns-${writeRecord}`);
  fs.writeFileSync(spawns, '');
  const shim = childProcess.spawn(process.execPath, [__filename, 'run'], {
    env: {
      ...process.env,
      PORT: String(port),
      WASP_SOCKET:
        process.platform === 'win32'
          ? PIPE + path.basename(dir) + writeRecord
          : path.join(dir, `w${writeRecord}.sock`),
      WASP_REFUSED_FILE: path.join(dir, `refused-${writeRecord}`),
      WASP_START_TIMEOUT: '20',
      SPAWNS: spawns,
      WRITE_RECORD: writeRecord,
    },
    stdio: ['pipe', 'inherit', 'inherit'],
  });
  return { shim, spawns };
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sr-'));
  let failed = false;
  const check = (what, got, want) => {
    const ok = JSON.stringify(got) === JSON.stringify(want);
    console.log(`${ok ? 'ok' : 'FAILED'}: ${what}: ${JSON.stringify(got)}`);
    if (!ok) failed = true;
  };
  const port = await freePort();
  const { shim, spawns } = start(dir, port, '1');
  let exited = null;
  shim.on('exit', (code) => {
    exited = code;
  });
  try {
    let r = { status: 0 };
    const until = Date.now() + 20_000;
    while (r.status !== 503 && Date.now() < until) {
      await new Promise((done) => setTimeout(done, 200));
      r = await get(port);
    }
    check('a refused start answers 503', r.status, 503);
    check('with the kind', r.refused, 'database-log-damaged');
    check('and Retry-After', r.retry, '3600');
    check('never the reason', r.body.includes('4242'), false);
    const again = await get(port, '/');
    check('every request, the same', [again.status, again.refused], [503, 'database-log-damaged']);
    await new Promise((done) => setTimeout(done, 1000));
    check('the shim stays up', exited, null);
    check('wasp started once', fs.readFileSync(spawns, 'utf8').length, 1);
  } finally {
    shim.kill('SIGTERM');
  }

  // No record: the shim exits with wasp's code, as it always did.
  const port2 = await freePort();
  const plain = start(dir, port2, '0');
  const code = await new Promise((resolve) => {
    plain.shim.on('exit', resolve);
    setTimeout(() => resolve('still running'), 20_000).unref();
  });
  check('a refusal with no record takes the shim down', code, 78);
  fs.rmSync(dir, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}
