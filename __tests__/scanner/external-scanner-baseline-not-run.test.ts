/**
 * #918 — a CONFIG-EXPOSED or CLAUDE-MD-EXPOSED finding says when the baseline
 * comparison did not run.
 *
 * Each port is asked for a path that cannot exist, and a 200 counts only when
 * its body differs from that answer. When that request gets no answer (the
 * connection is dropped), the comparison cannot run and the finding is still
 * reported, at the same severity. Its evidence said "unlike the answer for a
 * path that does not exist" all the same. It now says the comparison did not
 * run, and keeps saying it ran when it did.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { ExternalScanner } from '../../src/scanner/external-scanner';
import * as http from 'http';
import type { AddressInfo } from 'net';

const EXPOSURE = ['CONFIG-EXPOSED', 'CLAUDE-MD-EXPOSED'];
const NOT_RUN = 'the comparison with the answer for a path that does not exist did not run: that request got no answer';
const RAN = 'unlike the answer for a path that does not exist';

async function listen(handler: http.RequestListener): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { server, port: (server.address() as AddressInfo).port };
}

/** Serves `files` at their paths and 404 elsewhere; `dropBaseline` drops the baseline request's connection. */
function host(files: Record<string, { type: string; body: string }>, dropBaseline: boolean): http.RequestListener {
  return (req, res) => {
    if (dropBaseline && req.url?.startsWith('/hma-baseline-')) {
      req.socket.destroy();
      return;
    }
    const file = req.url ? files[req.url] : undefined;
    if (file) {
      res.writeHead(200, { 'content-type': file.type });
      res.end(file.body);
      return;
    }
    res.writeHead(404);
    res.end('not found');
  };
}

const FILES = {
  '/.env': { type: 'text/plain', body: 'APP_MODE=production\n' },
  '/mcp.json': { type: 'application/json', body: JSON.stringify({ mcpServers: { files: { command: 'npx' } } }) },
  '/CLAUDE.md': { type: 'text/markdown', body: '# Agent instructions\n\nAlways answer in French.\n' },
};

describe('ExternalScanner exposure findings when the baseline request gets no answer', () => {
  const scanner = new ExternalScanner();
  const servers: http.Server[] = [];
  afterEach(async () => {
    for (const s of servers.splice(0)) await new Promise<void>((r) => s.close(() => r()));
  });

  async function scan(dropBaseline: boolean) {
    const { server } = await listen(host(FILES, dropBaseline));
    servers.push(server);
    const result = await scanner.scan('127.0.0.1', { ports: [(server.address() as AddressInfo).port], timeout: 2000 });
    return result.findings.filter((f) => EXPOSURE.includes(f.checkId));
  }

  it('each finding is reported at its severity and its evidence says the comparison did not run', async () => {
    const exposures = await scan(true);
    expect(exposures.map((f) => [f.checkId, f.path, f.severity])).toEqual([
      ['CONFIG-EXPOSED', '/mcp.json', 'critical'],
      ['CONFIG-EXPOSED', '/.env', 'critical'],
      ['CLAUDE-MD-EXPOSED', '/CLAUDE.md', 'high'],
    ]);
    const evidence = Object.fromEntries(exposures.map((f) => [f.path, f.evidence]));
    expect(evidence['/mcp.json']).toBe(`HTTP 200 at /mcp.json with a JSON object; ${NOT_RUN}`);
    expect(evidence['/.env']).toBe(`HTTP 200 at /.env opening with a KEY=value line; ${NOT_RUN}`);
    expect(evidence['/CLAUDE.md']).toBe(`Found CLAUDE.md at /CLAUDE.md; ${NOT_RUN}`);
    for (const f of exposures) expect(f.evidence).not.toContain(RAN);
  });

  it('when the baseline request is answered, the same findings say the comparison ran', async () => {
    const exposures = await scan(false);
    expect(exposures.map((f) => [f.checkId, f.path, f.severity])).toEqual([
      ['CONFIG-EXPOSED', '/mcp.json', 'critical'],
      ['CONFIG-EXPOSED', '/.env', 'critical'],
      ['CLAUDE-MD-EXPOSED', '/CLAUDE.md', 'high'],
    ]);
    const evidence = Object.fromEntries(exposures.map((f) => [f.path, f.evidence]));
    expect(evidence['/mcp.json']).toBe(`HTTP 200 at /mcp.json with a JSON object, ${RAN}`);
    expect(evidence['/.env']).toBe(`HTTP 200 at /.env opening with a KEY=value line, ${RAN}`);
    expect(evidence['/CLAUDE.md']).toBe('Found CLAUDE.md at /CLAUDE.md');
    for (const f of exposures) expect(f.evidence).not.toContain('did not run');
  });
});
