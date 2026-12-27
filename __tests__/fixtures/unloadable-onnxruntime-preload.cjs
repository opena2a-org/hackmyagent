/**
 * Makes onnxruntime-node unloadable in a spawned scan, the way an install
 * that left the optional package out does: every `require` and every
 * `require.resolve` of it throws the error Node throws for a package that is
 * not in `node_modules`, with the same code and the same first line.
 *
 * Nothing is removed from disk, so the same checkout runs the cases where the
 * runtime is present.
 */
const Module = require('node:module');

const realResolve = Module._resolveFilename;

Module._resolveFilename = function (request, parent, ...rest) {
  if (request === 'onnxruntime-node' || String(request).startsWith('onnxruntime-node/')) {
    const err = new Error(
      `Cannot find module '${request}'\nRequire stack:\n- ${(parent && parent.filename) || '<preload>'}`,
    );
    err.code = 'MODULE_NOT_FOUND';
    err.requireStack = [(parent && parent.filename) || '<preload>'];
    throw err;
  }
  return realResolve.call(this, request, parent, ...rest);
};
