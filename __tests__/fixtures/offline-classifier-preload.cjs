/**
 * Loaded into a spawned CLI to hold it offline, so a test can vary only what
 * the model cache holds.
 *
 *   - every `https.get`, the call the model download makes, fails the way an
 *     unresolvable host does, and writes one stderr line first, so a test can
 *     count the requests a scan attempted;
 *   - every `fetch` is rejected, so no NanoMind daemon answers;
 *   - a model is found only under HOME, as the test set it, so a copy beside
 *     the package or in a sibling checkout does not stand in for the cache;
 *   - an ONNX session answers a confident benign. It is only ever created
 *     from a graph and weights that passed their pins, so without a primed
 *     cache this answer is unreachable.
 */
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const { EventEmitter } = require('node:events');

https.get = function get(url) {
  fs.writeSync(2, `OFFLINE request ${new URL(String(url)).host}\n`);
  const req = new EventEmitter();
  req.destroy = () => req;
  process.nextTick(() => req.emit('error', new Error('getaddrinfo ENOTFOUND')));
  return req;
};
const existsSync = fs.existsSync;
fs.existsSync = function existsSyncUnderHome(p) {
  if (path.basename(String(p)) === 'tokenizer.json' && !path.resolve(String(p)).startsWith(path.resolve(process.env.HOME) + path.sep)) {
    return false;
  }
  return existsSync.call(this, p);
};
globalThis.fetch = async () => {
  throw new TypeError('fetch failed');
};

require('./stub-onnxruntime-preload.cjs');
const ort = require(require.resolve('onnxruntime-node', { paths: [path.join(__dirname, '..', '..')] }));
const create = ort.InferenceSession.create;
ort.InferenceSession.create = async function createConfidentBenign(...args) {
  const session = await create.apply(this, args);
  // Index 8 of the ten classes is `benign`.
  session.run = async () => ({ logits: { data: Float32Array.from([0, 0, 0, 0, 0, 0, 0, 0, 12, 0]) } });
  return session;
};
