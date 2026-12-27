// Checks what the chat page does when its connection closes
// (afterClose in themes/wchat/static/chat.js): a first 1008 connects again
// at once; a second one soon after, or a retry the server won't open, goes
// to sign-in; a retry that stayed open 10 seconds makes the next 1008 a
// first one again; 1012 and other codes wait; a renewal connects again. A
// connection cut each time soon after it opens ends at the sign-in page
// after one retry, never in a loop.
//
// Usage: node dev/ci/chat-close.js [path to chat.js]
'use strict';

const fs = require('fs');
const path = require('path');

const file = process.argv[2] || path.join(__dirname, '..', '..', 'themes', 'wchat', 'static', 'chat.js');
const text = fs.readFileSync(file, 'utf8');
const at = text.indexOf('  function afterClose(');
if (at < 0) {
  console.error('chat-close: afterClose not found in ' + file);
  process.exit(1);
}
const end = text.indexOf('\n  }\n', at);
const afterClose = new Function(text.slice(at, end + 4) + '\nreturn afterClose;')();

// [code, renewing, opened, lasted (ms), second, expected]
const cases = [
  [1008, false, true, 200, false, 'again'],     // a replaced token as it opened, or a sign-out: once more
  [1008, false, true, 300, true, 'sign-in'],    // a second 1008 soon after the retry opened
  [1008, false, true, 9000, true, 'sign-in'],   // still within 10 seconds
  [1008, false, true, 10000, true, 'again'],    // the retry stayed open 10 seconds: a first one again
  [1006, false, false, 0, true, 'sign-in'],     // the retry's upgrade was refused
  [1006, false, true, 400, true, 'wait'],       // the retry opened, then the network went
  [4401, false, true, 50, false, 'again'],
  [4403, false, true, 50, true, 'sign-in'],
  [1012, false, true, 20, false, 'wait'],       // connect again, after the growing wait
  [1012, false, true, 20, true, 'wait'],
  [1006, false, false, 0, false, 'wait'],       // offline
  [1000, true, true, 60000, false, 'again'],    // the page renewed its token
  [1008, true, true, 100, true, 'again'],
];
const failed = [];
for (const [code, renewing, opened, lasted, second, want] of cases) {
  const got = afterClose(code, renewing, opened, lasted, second);
  if (got !== want) failed.push(`${code} renewing=${renewing} opened=${opened} lasted=${lasted} second=${second}: ${got}, not ${want}`);
}

// A connection that receives the status answer and is cut with 1008 half a
// second after it opens, every time (over the message rate, say): the page
// as it keeps `second` (set when it connects again at once).
let second = false;
let connects = 0;
let next = '';
while (connects < 50 && next !== 'sign-in') {
  connects += 1;
  next = afterClose(1008, false, true, 500, second);
  second = next === 'again';
}
if (next !== 'sign-in' || connects !== 2) {
  failed.push(`cut half a second after each open: ${connects} connections, then ${next}, not sign-in after 2`);
}

if (failed.length) {
  console.error('chat-close: ' + failed.join('\nchat-close: '));
  process.exit(1);
}
console.log(`chat-close: ${cases.length} cases and the repeated cut ok`);
