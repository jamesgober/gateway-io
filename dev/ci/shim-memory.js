// Loaded before the start shim in a soak (`node -r ./shim-memory.js app.js`):
// every minute it writes the shim's own view of its memory to the file in
// SOAK_SHIM_MEMORY, so a soak can tell the JavaScript heap from buffers
// held outside it. The shim itself is unchanged.
'use strict';

const fs = require('fs');

const out = process.env.SOAK_SHIM_MEMORY;
if (out) {
  const t0 = Date.now();
  const kb = (n) => Math.round(n / 1024);
  fs.writeFileSync(out, 'seconds,rss_kb,heap_total_kb,heap_used_kb,external_kb,array_buffers_kb\n');
  setInterval(() => {
    const m = process.memoryUsage();
    const line = [
      Math.round((Date.now() - t0) / 1000),
      kb(m.rss),
      kb(m.heapTotal),
      kb(m.heapUsed),
      kb(m.external),
      kb(m.arrayBuffers),
    ].join(',');
    fs.appendFileSync(out, line + '\n');
  }, 60_000).unref();
}
