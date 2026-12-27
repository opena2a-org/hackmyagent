'use strict';
// Preloaded into a spawned CLI: appends one line to the file named by
// $HMA_TEST_CONNECT_MARKER for every socket the process tries to connect,
// every datagram it tries to send and every host name it tries to resolve.
// The line is written at the call, before anything is dispatched, so an
// attempt is recorded whether or not the network answers.
const fs = require('node:fs');
const net = require('node:net');
const dgram = require('node:dgram');
const dns = require('node:dns');

const MARKER = process.env.HMA_TEST_CONNECT_MARKER;

if (MARKER) {
  const record = (what) => {
    try {
      fs.appendFileSync(MARKER, String(what) + '\n');
    } catch {
      // Recording never changes what the CLI under test does.
    }
  };
  const wrap = (owner, name, label) => {
    const orig = owner[name];
    if (typeof orig !== 'function') return;
    owner[name] = function (...args) {
      record(label);
      return orig.apply(this, args);
    };
  };
  wrap(net.Socket.prototype, 'connect', 'net.connect');
  wrap(dgram.Socket.prototype, 'send', 'dgram.send');
  wrap(dgram.Socket.prototype, 'connect', 'dgram.connect');
  for (const name of ['lookup', 'resolve', 'resolve4', 'resolve6']) {
    wrap(dns, name, `dns.${name}`);
    wrap(dns.promises, name, `dns.promises.${name}`);
  }
  const origFetch = globalThis.fetch;
  if (typeof origFetch === 'function') {
    globalThis.fetch = function (...args) {
      record('fetch');
      return origFetch.apply(this, args);
    };
  }
}
