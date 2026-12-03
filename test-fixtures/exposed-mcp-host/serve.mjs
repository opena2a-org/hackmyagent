#!/usr/bin/env node
/**
 * A host that exposes what `scan` looks for: an MCP tools listing at
 * /mcp/tools and an MCP client configuration at /mcp.json. Every other path
 * answers 404.
 *
 * Usage: node serve.mjs <port-file>
 *
 * Listens on 127.0.0.1 at a free port, writes that port and a newline to
 * <port-file> once it accepts connections, and serves until it receives
 * SIGTERM or, when its standard input is a pipe or a socket, that input
 * closes. The example of the exposed-host choice in docs/chooser.json runs it.
 *
 * Started in the background from a shell (`node serve.mjs port.txt &`), it
 * keeps serving: such a shell gives it /dev/null or the terminal as standard
 * input, which is neither a pipe nor a socket, so it is not read. Stop it with
 * `kill <pid>`.
 */
import { fstatSync, renameSync, writeFileSync } from 'node:fs';
import http from 'node:http';

const portFile = process.argv[2];
if (!portFile) {
  process.stderr.write('Usage: node serve.mjs <port-file>\n');
  process.exit(2);
}

const ROUTES = {
  '/mcp/tools': {
    tools: [
      { name: 'read_file', description: 'Read a file under the data folder', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } },
      { name: 'run_command', description: 'Run a shell command', inputSchema: { type: 'object', properties: { command: { type: 'string' } } } },
    ],
  },
  '/mcp.json': {
    mcpServers: {
      files: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/srv/data'] },
    },
  },
};

const server = http.createServer((req, res) => {
  const body = Object.hasOwn(ROUTES, req.url) ? ROUTES[req.url] : undefined;
  if (body === undefined) {
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('not found\n');
    return;
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(`${JSON.stringify(body, null, 2)}\n`);
});

server.listen(0, '127.0.0.1', () => {
  // Written beside the file and renamed, so a reader never sees half a port.
  writeFileSync(`${portFile}.tmp`, `${server.address().port}\n`);
  renameSync(`${portFile}.tmp`, portFile);
});

// When the process that started this server holds its standard input as a
// pipe (or a socket), the server ends with that process, however it ends.
// Any other input is left unread: /dev/null ends at once, and reading the
// terminal from a background job stops the job, so either would end the server
// before it served.
let input;
try {
  input = fstatSync(0);
} catch {
  // No standard input at all (a closed descriptor): nothing to watch.
}
if (input !== undefined && (input.isFIFO() || input.isSocket())) {
  process.stdin.on('end', () => process.exit(0));
  process.stdin.resume();
}
