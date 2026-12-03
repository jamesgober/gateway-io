// Runs the start shim the way Phusion Passenger runs a Node app, for the
// deploy rehearsal: `PhusionPassenger` is defined, the app's listen() goes to
// a Unix socket (STUB_SOCKET) whatever port it asks for, configure() is
// logged, and the end of standard input emits 'exit' on PhusionPassenger,
// which is how Passenger stops an app.
//
// Usage: STUB_SOCKET=/path/to/passenger.sock node passenger-stub.js /path/to/app.js
'use strict';

const EventEmitter = require('events');
const http = require('http');

global.PhusionPassenger = new EventEmitter();
// Passenger's configure(), said in the log so the rehearsal can check what
// the shim asked for.
global.PhusionPassenger.configure = (options) => {
  console.log(`passenger-stub configure ${JSON.stringify(options)}`);
};
const where = process.env.STUB_SOCKET;
const listen = http.Server.prototype.listen;
http.Server.prototype.listen = function stubListen() {
  return listen.call(this, where);
};
process.stdin.on('end', () => global.PhusionPassenger.emit('exit'));
process.stdin.resume();
require(process.argv[2]);
