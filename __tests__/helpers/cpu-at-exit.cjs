'use strict';
// Preloaded into a spawned CLI. When the process ends, it appends the CPU time
// it used, in ms, to the file named by $HMA_TEST_CPU_MARKER.
//
// CPU time leaves out the time a process waits for a core, so a test can hold
// a spawned run to a multiple of another one on a busy machine. A process that
// is killed writes nothing.

const fs = require('node:fs');

const MARKER = process.env.HMA_TEST_CPU_MARKER;

if (MARKER) {
  process.on('exit', () => {
    const { user, system } = process.cpuUsage();
    fs.appendFileSync(MARKER, `${(user + system) / 1000}\n`);
  });
}
