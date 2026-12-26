// Start shim for hosts whose application setup runs Node apps only (cPanel's
// "Setup Node.js App", Phusion Passenger). It starts the wasp binary beside
// it on a Unix socket in run/ and passes every request through, WebSockets
// too, adding the client to X-Forwarded-For. No dependencies: Node's own
// modules.
//
// Why a socket: any account on a shared server can open a loopback port, and
// wasp believes the client address its front end names. run/ is this
// account's alone (mode 0700), the socket is too (0600), and wasp closes any
// connection from another user before reading a byte.
//
// Environment: WASP_BIN (default ./wasp), WASP_CONFIG (default ./wasp.conf),
// WASP_ADMIN_PASSWORD (passed on), WASP_SOCKET (default ./run/wasp.sock; a
// socket's path is at most about 100 bytes, so set a shorter one if the
// application folder is deep), WASP_STOP_TIMEOUT (seconds a stop may take
// before wasp is killed, default 20), WASP_START_TIMEOUT (seconds wasp may
// take to open its socket, default 60), WASP_SCHEME (the scheme the visitor
// used, default https: the host's Force HTTPS Redirect sends every plain
// request to https before it gets here). WASP_SHIM_MAX_REQUESTS (requests
// passed to wasp at once, default 512) and WASP_SHIM_MAX_CONNECTIONS
// (visitor connections held open, default 2048). WASP_SHIM_WS_TIMEOUT
// (seconds the WebSocket socket below may fail before the shim says so on
// every answer, default 30). Passenger sets PORT, for this shim only.
//
// Busy: a request over WASP_SHIM_MAX_REQUESTS is answered at once with 503
// and Retry-After, and its connection closed, so the shim's memory stays
// bounded however many visitors arrive at once. A connection over
// WASP_SHIM_MAX_CONNECTIONS is closed without an answer. Node's heap is
// capped small (deploy/CPANEL.md), and a shim that runs out of it dies and
// takes wasp with it until the next request starts both again.
//
// The scheme: wasp believes the X-Forwarded-Proto its front end sends, so
// the shim sets it from WASP_SCHEME and never passes on one a visitor sent.
//
// Starting: the shim listens only once wasp accepts connections, so the
// request that woke the app is answered by wasp, not with a 502.
//
// Refused: when wasp refuses to start (its database needs a person: a
// damaged log record, a failed write, a damaged store; or settings it
// refuses), it exits with 78 and writes the kind of refusal to
// WASP_REFUSED_FILE (default run/wasp.refused beside the socket). The shim
// then stays up and answers every request with 503, the kind in
// `x-wasp-refused` and Retry-After 3600, instead of exiting and being
// started again by the next request. It starts wasp again only when the
// app is restarted. The reason itself is in the file and wasp's log, never
// in the answer.
//
// Stopping: Passenger stops a Node app by closing its standard input and
// emitting 'exit' on PhusionPassenger; signals work too. Each one asks wasp
// for a clean stop (SIGTERM, and its standard input closes), waits for it to
// exit, and then exits with its code. wasp also stops by itself if this
// shim dies first: its standard input is a pipe held by this process.
//
// wasp runs in a process group of its own. When Passenger's core shuts down
// (an Apache restart), its watchdog kills the core's whole process group,
// which holds this shim; in the same group, wasp could be killed while it
// closes its database. Out of it, wasp sees this shim go (its standard
// input closes, its parent changes) and finishes its stop by itself.
'use strict';

const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');

const here = __dirname;
const bin = process.env.WASP_BIN || path.join(here, 'wasp');
const config = process.env.WASP_CONFIG || path.join(here, 'wasp.conf');
const stopTimeout = Number(process.env.WASP_STOP_TIMEOUT) || 20;
const startTimeout = Number(process.env.WASP_START_TIMEOUT) || 60;
const socket = process.env.WASP_SOCKET || path.join(here, 'run', 'wasp.sock');
const scheme = process.env.WASP_SCHEME === 'http' ? 'http' : 'https';
const maxRequests = Number(process.env.WASP_SHIM_MAX_REQUESTS) || 512;
const maxConnections = Number(process.env.WASP_SHIM_MAX_CONNECTIONS) || 2048;
const wsTimeout = Number(process.env.WASP_SHIM_WS_TIMEOUT) || 30;

const underPassenger = typeof PhusionPassenger !== 'undefined';
const refusedFile = process.env.WASP_REFUSED_FILE || path.join(path.dirname(socket), 'wasp.refused');
// The exit code of a wasp that refused to start.
const REFUSED = 78;
// The kind of refusal once wasp refused to start, else null.
let refusal = null;

// The kind a refused wasp wrote, when it is a plain short name.
function refusedKind() {
  try {
    const kind = fs.readFileSync(refusedFile, 'utf8').split('\n', 1)[0].trim();
    return /^[a-z][a-z-]{0,39}$/.test(kind) ? kind : null;
  } catch (_) {
    return null;
  }
}
// Two servers listen (Passenger's, and the WebSocket socket below), so the
// first is named for Passenger rather than installed on its own. A Passenger
// without configure() takes the first server that listens, which is
// Passenger's one here too, so the start goes on without it.
if (underPassenger && typeof PhusionPassenger.configure === 'function') {
  PhusionPassenger.configure({ autoInstall: false });
}
let warnedNoClient = false;

// The request's fields for wasp: the client added to X-Forwarded-For, the
// scheme set, and Passenger's own `!~` fields left out.
//
// The address added is the shim's peer: a proxy on loopback. Passenger
// reaches this shim over a Unix socket, where the peer has no address, so
// there it is `!~Passenger-Client-Address`, which a visitor cannot send
// (Passenger refuses any request that carries a `!~` field). wasp reads
// X-Forwarded-For from the right and skips loopback, so a visitor's own
// entries, to the left, are never believed.
function forwarded(req) {
  const headers = {};
  for (const [name, value] of Object.entries(req.headers)) {
    if (!name.startsWith('!~')) headers[name] = value;
  }
  const named = underPassenger ? String(req.headers['!~passenger-client-address'] || '').trim() : '';
  const hop = req.socket.remoteAddress || (net.isIP(named) ? named : '');
  if (hop) {
    headers['x-forwarded-for'] = headers['x-forwarded-for']
      ? `${headers['x-forwarded-for']}, ${hop}`
      : hop;
  }
  if (!headers['x-forwarded-for'] && !warnedNoClient) {
    warnedNoClient = true;
    console.error('wasp shim: a request came with no client address, and wasp refuses those');
  }
  headers['x-forwarded-proto'] = scheme;
  return headers;
}

// Resolves once something accepts connections on the socket.
function accepting(deadline) {
  return new Promise((resolve, reject) => {
    const attempt = () => {
      if (refusal) return;
      const s = net.connect({ path: socket });
      s.once('connect', () => {
        s.destroy();
        resolve();
      });
      s.once('error', () => {
        s.destroy();
        if (Date.now() >= deadline) {
          reject(new Error(`wasp did not open its socket within ${startTimeout}s`));
        } else {
          setTimeout(attempt, 100);
        }
      });
    };
    attempt();
  });
}

// The socket's folder, this account's alone.
function socketFolder() {
  if (Buffer.byteLength(socket) > 100) {
    throw new Error(`the socket path ${socket} is too long: set WASP_SOCKET to a shorter one`);
  }
  const dir = path.dirname(socket);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);
}

async function main() {
  socketFolder();
  // wasp reads WASP_SOCKET: it listens on that socket, lets only this user
  // connect, and believes the client this shim names. PORT is Passenger's,
  // for this shim, so wasp does not get it.
  const env = {
    ...process.env,
    WASP_SOCKET: socket,
    WASP_CONFIG: config,
    WASP_REFUSED_FILE: refusedFile,
  };
  // A record from an earlier start says nothing about this one.
  try {
    fs.unlinkSync(refusedFile);
  } catch (_) {
    // Not there.
  }
  delete env.PORT;
  // Two malloc pools, unless set already: a glibc build's memory then stays
  // flat (the musl build ignores it).
  if (!env.MALLOC_ARENA_MAX) env.MALLOC_ARENA_MAX = '2';
  const child = spawn(bin, [], {
    cwd: here,
    stdio: ['pipe', 'inherit', 'inherit'],
    env,
    // Its own process group (see the top): a kill aimed at this shim's
    // group never lands on wasp while it closes its database.
    detached: true,
  });
  let server = null;
  let exited = false;
  let stopping = false;
  let onRefused = () => {};
  const refused = new Promise((resolve) => {
    onRefused = resolve;
  });
  child.on('exit', (code, signal) => {
    exited = true;
    const kind = code === REFUSED && !stopping && !(server && server.listening) ? refusedKind() : null;
    if (!kind) {
      process.exit(code === null ? (signal ? 1 : 0) : code);
      return;
    }
    refusal = kind;
    console.error(
      `wasp shim: wasp refused to start (${kind}): answering 503 until the app is restarted`,
    );
    onRefused();
  });
  child.on('error', (e) => {
    console.error(`wasp shim: cannot start ${bin}: ${e.message}`);
    process.exit(1);
  });
  // Never leave wasp behind, however this process ends.
  process.on('exit', () => {
    if (!exited) child.kill('SIGKILL');
  });

  let stopFront = () => {};
  const stop = () => {
    if (stopping) return;
    stopping = true;
    if (refusal) process.exit(0);
    if (server && server.listening) server.close();
    stopFront();
    child.stdin.end();
    child.kill('SIGTERM');
    setTimeout(() => child.kill('SIGKILL'), stopTimeout * 1000).unref();
  };
  for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) {
    process.on(sig, stop);
  }
  // With a listener here, Passenger's loader waits for this process to exit
  // instead of exiting at once (which would leave wasp running).
  if (typeof PhusionPassenger !== 'undefined') {
    PhusionPassenger.on('exit', stop);
  }

  let inFlight = 0;
  // True while the WebSocket socket below has not been served for
  // WASP_SHIM_WS_TIMEOUT seconds: every answer passed on from wasp then
  // carries `x-wasp-ws: down` (see wsTrouble).
  let wsDown = false;
  // Connections to wasp kept open for the next request, for requests with
  // no body only: one of those can be sent again if wasp closed the kept
  // connection just as it was taken. A request with a body has a
  // connection of its own, since its body cannot be sent twice.
  const pool = new http.Agent({ keepAlive: true, maxSockets: maxRequests, maxFreeSockets: 64 });
  server = http.createServer((req, res) => {
    if (inFlight >= maxRequests) {
      res.writeHead(503, {
        'content-type': 'text/plain; charset=utf-8',
        'retry-after': '1',
        connection: 'close',
      });
      res.end('503 Service Unavailable\n');
      return;
    }
    inFlight += 1;
    res.once('close', () => {
      inFlight -= 1;
    });
    const headers = forwarded(req);
    // A request with no body can be sent again: one refused while wasp is
    // restarting its listener is retried for up to two seconds. A GET that
    // carries a body (rare, but allowed) has its body passed on like any
    // other, since its fields already promise it to wasp.
    const bodyless =
      req.headers['transfer-encoding'] === undefined &&
      (req.headers['content-length'] === undefined || req.headers['content-length'] === '0');
    const resend = (req.method === 'GET' || req.method === 'HEAD') && bodyless;
    // How the visitor's connection is kept is between the visitor and
    // this shim, not wasp's business (a hop-by-hop field): left out, so a
    // kept connection to wasp stays open.
    if (resend) {
      delete headers.connection;
      delete headers['keep-alive'];
    }
    const until = Date.now() + 2000;
    let retried = false;
    const send = () => {
      const upstream = http.request(
        {
          socketPath: socket,
          method: req.method,
          path: req.url,
          headers,
          agent: resend && !retried ? pool : false,
        },
        (up) => {
          // wasp's own connection fields are about its connection to this
          // shim (one of its own says close): the visitor's connection is
          // kept or closed by what the visitor asked for.
          const fields = [];
          for (let i = 0; i < up.rawHeaders.length; i += 2) {
            const name = up.rawHeaders[i].toLowerCase();
            if (name !== 'connection' && name !== 'keep-alive') {
              fields.push(up.rawHeaders[i], up.rawHeaders[i + 1]);
            }
          }
          if (wsDown) fields.push('x-wasp-ws', 'down');
          res.writeHead(up.statusCode || 502, fields);
          up.pipe(res);
        },
      );
      upstream.on('error', (e) => {
        // A kept connection wasp had closed: once more, on a new one.
        if (resend && upstream.reusedSocket && !retried && !res.headersSent) {
          retried = true;
          send();
          return;
        }
        const down = e.code === 'ECONNREFUSED' || e.code === 'ENOENT';
        if (resend && down && !stopping && Date.now() < until) {
          setTimeout(send, 100);
          return;
        }
        // wasp is stopped or failing: a plain 502, nothing else.
        if (!res.headersSent) {
          const fields = { 'content-type': 'text/plain; charset=utf-8' };
          if (wsDown) fields['x-wasp-ws'] = 'down';
          res.writeHead(502, fields);
        }
        res.end('502 Bad Gateway\n');
      });
      if (resend) upstream.end();
      else req.pipe(upstream);
    };
    send();
  });
  // A WebSocket (the messenger): the upgrade request goes to wasp as it
  // came, with the same forwarded fields, and then the two connections are
  // joined both ways until either closes.
  server.on('upgrade', (req, client, head) => tunnel(req, client, head, forwarded(req)));
  server.maxConnections = maxConnections;

  // Passenger under Apache cannot carry a WebSocket: what wasp sends after
  // the 101 reaches the browser chunked, and what the browser sends never
  // arrives. So when a folder `run-ws` sits beside this file, the shim also
  // listens on `run-ws/ws.sock` for upgrades only, and the front end (nginx)
  // sends /ws/ there directly. Only this account and the front end's user
  // may open that socket: the folder's access list says who (see
  // deploy/CPANEL.md), and the socket is made 0660. The front end names the
  // client in `x-wasp-client`, which it always sets, so a visitor cannot.
  //
  // A restart: Passenger may start the new process while the old one still
  // runs, and the old one may stop first or last. So no process listens on
  // ws.sock itself. Each listens on a name of its own, `ws.<pid>.sock`,
  // and then puts a second name for that socket in place of ws.sock (a hard
  // link under a temporary name, renamed onto ws.sock: one atomic step).
  // The new process takes over new connections at once, without waiting
  // for the old one to go, and the old one keeps the chats it carries
  // until it stops. When a process closes its socket, Node removes the
  // path it listened on, which is its own name, never ws.sock. The shim
  // never removes ws.sock itself: a dead name left there is replaced by
  // the next start's rename.
  //
  // Every 250 ms the shim checks that ws.sock is still there: if it is gone
  // (a shim from before this change removes ws.sock when it stops), or
  // names a socket nobody answers on, it puts its own back. A ws.sock that
  // another live process answers on is left alone: that is a newer start.
  //
  // If the socket can't be listened on or put in place for
  // WASP_SHIM_WS_TIMEOUT seconds, chat is down while pages still work. Then
  // every answer passed on from wasp carries `x-wasp-ws: down`, so a check
  // of /health sees it the way it sees x-wasp-refused, and the log says
  // why. The shim keeps trying, and the field goes once ws.sock is served.
  // Exiting instead would take the pages down too, and answering 503 would
  // do the same.
  const wsDir = path.join(here, 'run-ws');
  const wsSocket = path.join(wsDir, 'ws.sock');
  const wsOwn = path.join(wsDir, `ws.${process.pid}.sock`);
  const wsNew = path.join(wsDir, `ws.${process.pid}.new`);
  let front = null;
  let wsTimer = null;
  if (fs.existsSync(wsDir)) {
    front = http.createServer((req, res) => {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('404 Not Found\n');
    });
    front.on('upgrade', (req, client, head) => tunnel(req, client, head, fromFront(req)));
    // A failed listen is handled by wsTick; this is for anything later.
    front.on('error', (e) => {
      if (front.listening) console.error(`wasp shim: ${wsOwn}: ${e.message}`);
    });
    stopFront = () => {
      clearInterval(wsTimer);
      if (front.listening) front.close();
    };
    clearStale(wsDir);
  }

  let wsIno = -1; // this process's socket, once it listens
  let wsClaimed = false; // ws.sock was put in place at least once
  let wsBusy = false;
  let wsSince = 0; // when the current trouble began, else 0
  let wsLast = '';
  const wsTrouble = (e) => {
    const now = Date.now();
    if (!wsSince) wsSince = now;
    if (e.message !== wsLast) {
      wsLast = e.message;
      console.error(`wasp shim: ${wsSocket}: ${e.message}; trying again`);
    }
    if (!wsDown && now - wsSince >= wsTimeout * 1000) {
      wsDown = true;
      console.error(
        `wasp shim: ${wsSocket} is not served after ${wsTimeout}s, so chat is down: ` +
          'every answer carries x-wasp-ws: down until it is, and the shim keeps trying',
      );
    }
  };
  // Whether ws.sock is this process's socket, or one another process
  // answers on. Gone, or nobody answering, is false.
  const wsServed = async () => {
    let ino;
    try {
      ino = fs.lstatSync(wsSocket).ino;
    } catch (_) {
      return false;
    }
    return ino === wsIno || answers(wsSocket);
  };
  const wsTick = async () => {
    if (stopping || wsBusy) return;
    wsBusy = true;
    try {
      if (!front.listening) {
        try {
          fs.unlinkSync(wsOwn);
        } catch (_) {
          // Not there.
        }
        await listenOn(front, wsOwn);
        fs.chmodSync(wsOwn, 0o660);
        wsIno = fs.statSync(wsOwn).ino;
      }
      if (stopping) {
        // The stop came while it was listening: stopFront found nothing
        // to close.
        if (front.listening) front.close();
        return;
      }
      if (!wsClaimed || !(await wsServed())) {
        if (stopping) return;
        try {
          fs.unlinkSync(wsNew);
        } catch (_) {
          // Not there.
        }
        fs.linkSync(wsOwn, wsNew);
        fs.renameSync(wsNew, wsSocket);
        wsClaimed = true;
      }
      if (wsDown) console.error(`wasp shim: ${wsSocket} is served again`);
      wsDown = false;
      wsSince = 0;
      wsLast = '';
    } catch (e) {
      wsTrouble(e);
    } finally {
      wsBusy = false;
    }
  };

  await Promise.race([accepting(Date.now() + startTimeout * 1000), refused]);
  if (stopping) return;
  if (refusal) {
    server = refusedServer();
    server.listen(underPassenger ? 'passenger' : process.env.PORT || 3000);
    return;
  }
  server.listen(underPassenger ? 'passenger' : process.env.PORT || 3000);
  if (front) {
    wsTimer = setInterval(wsTick, 250);
    wsTimer.unref();
    wsTick();
  }
}

// Listen on `where`; resolves once listening, rejects with the listen's
// error.
function listenOn(server, where) {
  return new Promise((resolve, reject) => {
    const failed = (e) => {
      server.removeListener('listening', done);
      reject(e);
    };
    const done = () => {
      server.removeListener('error', failed);
      resolve();
    };
    server.once('error', failed);
    server.once('listening', done);
    server.listen(where);
  });
}

// Whether something accepts a connection on the Unix socket `where`. Only
// a refusal or a missing file is false: a full backlog or a slow answer
// still means someone listens.
function answers(where) {
  return new Promise((resolve) => {
    const s = net.connect({ path: where });
    const done = (yes) => {
      s.destroy();
      resolve(yes);
    };
    s.setTimeout(1000, () => done(true));
    s.once('connect', () => done(true));
    s.once('error', (e) => done(e.code === 'EAGAIN' || e.code === 'EMFILE' || e.code === 'ENFILE'));
  });
}

// Remove the WebSocket socket names of processes that are gone
// (`ws.<pid>.sock`, and `ws.<pid>.new` from a rename cut short). Names of
// live processes stay, and so does ws.sock.
function clearStale(dir) {
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch (_) {
    return;
  }
  for (const name of names) {
    const m = /^ws\.(\d+)\.(sock|new)$/.exec(name);
    if (!m) continue;
    const pid = Number(m[1]);
    if (pid !== process.pid && alive(pid)) continue;
    try {
      fs.unlinkSync(path.join(dir, name));
    } catch (_) {
      // Gone already, or not ours to remove.
    }
  }
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

// What answers once wasp refused to start: 503 for everything, with the
// kind of refusal, and a WebSocket refused the same way.
function refusedServer() {
  const answer = http.createServer((req, res) => {
    res.writeHead(503, {
      'content-type': 'text/plain; charset=utf-8',
      'x-wasp-refused': refusal,
      'retry-after': '3600',
      'cache-control': 'no-store',
      connection: 'close',
    });
    res.end(`503 Service Unavailable: wasp refused to start (${refusal})\n`);
  });
  answer.on('upgrade', (req, client) => {
    client.end(
      `HTTP/1.1 503 Service Unavailable\r\nx-wasp-refused: ${refusal}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n`,
    );
  });
  return answer;
}

// The fields for an upgrade that came straight from the front end: its
// `x-wasp-client` is the client, and any X-Forwarded-For a visitor sent is
// dropped, since this socket has no Passenger to vouch for it.
function fromFront(req) {
  const headers = {};
  for (const [name, value] of Object.entries(req.headers)) {
    if (name.startsWith('!~') || name === 'x-forwarded-for' || name === 'x-wasp-client') continue;
    headers[name] = value;
  }
  const client = String(req.headers['x-wasp-client'] || '').trim();
  if (net.isIP(client)) headers['x-forwarded-for'] = client;
  headers['x-forwarded-proto'] = scheme;
  return headers;
}

// Join an upgrade request to wasp: the request goes as it came, with
// `headers`, and then the two connections are joined both ways. One side
// gone, abruptly or not, ends the other: nothing is left half open.
function tunnel(req, client, head, headers) {
  const up = net.connect({ path: socket });
  const refuse = () => {
    if (client.writable) {
      client.end('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
    }
    up.destroy();
  };
  up.once('error', refuse);
  client.on('error', () => up.destroy());
  client.on('close', () => up.destroy());
  up.once('connect', () => {
    up.removeListener('error', refuse);
    up.on('error', () => client.destroy());
    let text = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (const [name, value] of Object.entries(headers)) {
      for (const one of [].concat(value)) text += `${name}: ${one}\r\n`;
    }
    up.write(`${text}\r\n`);
    if (head && head.length) up.write(head);
    up.pipe(client);
    client.pipe(up);
    up.on('close', () => client.destroy());
  });
}

main().catch((e) => {
  console.error(`wasp shim: ${e.message}`);
  process.exit(1);
});
