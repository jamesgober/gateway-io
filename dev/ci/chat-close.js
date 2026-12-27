// Checks what the chat page does when its connection closes
// (afterClose in themes/wchat/static/chat.js): a first 1008 connects again
// at once, a second one or a retry the server won't open goes to sign-in,
// 1012 and other codes wait, and a renewal always connects again.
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

// [code, renewing, opened, second, expected]
const cases = [
  [1008, false, true, false, 'again'],   // a replaced token as it opened, or a sign-out: once more
  [1008, false, true, true, 'sign-in'],  // the second 1008 in a row
  [1006, false, false, true, 'sign-in'], // the retry's upgrade was refused
  [1006, false, true, true, 'wait'],     // the retry opened, then the network went
  [4401, false, true, false, 'again'],
  [4403, false, true, true, 'sign-in'],
  [1012, false, true, false, 'wait'],    // connect again, after the shortest wait
  [1006, false, false, false, 'wait'],   // offline
  [1000, true, true, false, 'again'],    // the page renewed its token
  [1008, true, true, true, 'again'],
];
const failed = [];
for (const [code, renewing, opened, second, want] of cases) {
  const got = afterClose(code, renewing, opened, second);
  if (got !== want) failed.push(`${code} renewing=${renewing} opened=${opened} second=${second}: ${got}, not ${want}`);
}
if (failed.length) {
  console.error('chat-close: ' + failed.join('\nchat-close: '));
  process.exit(1);
}
console.log(`chat-close: ${cases.length} cases ok`);
