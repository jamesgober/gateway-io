// Loaded before the start shim in a soak (`node -r ./shim-memory.js app.js`):
// every minute it writes the shim's own view of its memory to the file in
// SOAK_SHIM_MEMORY, so a soak can tell the JavaScript heap from buffers
// held outside it, and the young generation (new space) from the old. The
// shim itself is unchanged.
'use strict';

const fs = require('fs');
const v8 = require('v8');

const out = process.env.SOAK_SHIM_MEMORY;
if (out) {
  const t0 = Date.now();
  const kb = (n) => Math.round(n / 1024);
  const space = (name) => {
    const s = v8.getHeapSpaceStatistics().find((x) => x.space_name === name);
    return s ? kb(s.space_size) : 0;
  };
  fs.writeFileSync(
    out,
    'seconds,rss_kb,heap_total_kb,heap_used_kb,external_kb,array_buffers_kb,new_space_kb,old_space_kb,heap_limit_kb\n',
  );
  setInterval(() => {
    const m = process.memoryUsage();
    const line = [
      Math.round((Date.now() - t0) / 1000),
      kb(m.rss),
      kb(m.heapTotal),
      kb(m.heapUsed),
      kb(m.external),
      kb(m.arrayBuffers),
      space('new_space'),
      space('old_space'),
      kb(v8.getHeapStatistics().heap_size_limit),
    ].join(',');
    fs.appendFileSync(out, line + '\n');
  }, 60_000).unref();
}
