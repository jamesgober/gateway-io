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
// (visitor connections held open, default 2048). Passenger sets PORT, for
// this shim only.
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

const underPassenger = typeof PhusionPassenger !== 'undefined';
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
  const env = { ...process.env, WASP_SOCKET: socket, WASP_CONFIG: config };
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
  child.on('exit', (code, signal) => {
    exited = true;
    process.exit(code === null ? (signal ? 1 : 0) : code);
  });
  child.on('error', (e) => {
    console.error(`wasp shim: cannot start ${bin}: ${e.message}`);
    process.exit(1);
  });
  // Never leave wasp behind, however this process ends.
  process.on('exit', () => {
    if (!exited) child.kill('SIGKILL');
  });

  let stopping = false;
  let stopFront = () => {};
  const stop = () => {
    if (stopping) return;
    stopping = true;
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
          res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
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
  const wsDir = path.join(here, 'run-ws');
  let front = null;
  if (fs.existsSync(wsDir)) {
    const wsSocket = path.join(wsDir, 'ws.sock');
    front = http.createServer((req, res) => {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('404 Not Found\n');
    });
    front.on('upgrade', (req, client, head) => tunnel(req, client, head, fromFront(req)));
    front.on('error', (e) => console.error(`wasp shim: ${wsSocket}: ${e.message}`));
    stopFront = () => {
      if (front.listening) front.close();
    };
    try {
      fs.unlinkSync(wsSocket);
    } catch (_) {
      // Not there: nothing to clear.
    }
  }
  await accepting(Date.now() + startTimeout * 1000);
  if (stopping) return;
  server.listen(underPassenger ? 'passenger' : process.env.PORT || 3000);
  if (front) {
    const wsSocket = path.join(wsDir, 'ws.sock');
    front.listen(wsSocket, () => fs.chmodSync(wsSocket, 0o660));
  }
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
