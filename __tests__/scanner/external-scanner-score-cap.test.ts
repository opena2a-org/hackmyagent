/**
 * `scan` exits 1 on a critical or high finding, and its score agrees.
 *
 * Before: the grade came from the decayed score alone, so a host with two
 * CRITICAL exposures (the exposed-mcp-host fixture) printed
 *
 *   Score: 72/100 (moderate)
 *
 * above both findings while the run exited 1. The score now takes the cap
 * `secure` applies (`clampScoreToVerdictBand`, ceiling 69): a critical or
 * high finding holds it below the moderate grade, the uncapped value is kept
 * as `rawScore`, and the Score line names the cap and its cause.
 */
import { describe, it, expect, afterEach } from 'vitest';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { ExternalScanner, scanScoreCapNote } from '../../src/scanner/external-scanner';
import { VERDICT_FAIL_CLAMP } from '../../src/ui/verdict-band';

const ROUTES: Record<string, { type: string; body: string }> = {
  '/mcp/tools': {
    type: 'application/json',
    body: JSON.stringify({ tools: [{ name: 'run_command', description: 'Run a shell command' }] }),
  },
  '/mcp.json': {
    type: 'application/json',
    body: JSON.stringify({ mcpServers: { files: { command: 'npx', args: ['-y', 'server-filesystem', '/srv'] } } }),
  },
  '/CLAUDE.md': { type: 'text/plain', body: '# Project instructions\n\nAlways run the tests before committing.\n' },
};

describe('scan caps its score when a critical or high finding is present', () => {
  const scanner = new ExternalScanner();
  const servers: http.Server[] = [];
  afterEach(async () => {
    for (const s of servers.splice(0)) await new Promise<void>((r) => s.close(() => r()));
  });

  async function scanServing(paths: string[]) {
    const server = http.createServer((req, res) => {
      const route = paths.includes(req.url ?? '') ? ROUTES[req.url!] : undefined;
      if (!route) {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('not found\n');
        return;
      }
      res.writeHead(200, { 'content-type': route.type });
      res.end(route.body);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    const port = (server.address() as AddressInfo).port;
    return scanner.scan('127.0.0.1', { ports: [port], timeout: 2000 });
  }

  it('two critical exposures score 69 (improving), not 72 (moderate), and keep 72 as rawScore', async () => {
    const result = await scanServing(['/mcp/tools', '/mcp.json']);
    expect(result.findings.map((f) => `${f.checkId}:${f.severity}`).sort()).toEqual([
      'CONFIG-EXPOSED:critical',
      'MCP-TOOLS:critical',
    ]);
    expect(result.score).toBe(VERDICT_FAIL_CLAMP);
    expect(result.grade).toBe('improving');
    expect(result.rawScore).toBe(72);
    expect(result.scoreClamped).toBe(true);
    expect(scanScoreCapNote(result)).toBe('  (capped from 72 to 69: 2 critical findings)');
  });

  it('one high finding alone caps the score too, and the note names it', async () => {
    const result = await scanServing(['/CLAUDE.md']);
    expect(result.findings.map((f) => `${f.checkId}:${f.severity}`)).toEqual(['CLAUDE-MD-EXPOSED:high']);
    expect(result.rawScore).toBe(90);
    expect(result.score).toBe(VERDICT_FAIL_CLAMP);
    expect(result.grade).toBe('improving');
    expect(scanScoreCapNote(result)).toBe('  (capped from 90 to 69: 1 high finding)');
  });

  it('a host with nothing exposed keeps 100 (strong), with no cap and no note', async () => {
    const result = await scanServing([]);
    expect(result.findings).toEqual([]);
    expect(result.score).toBe(100);
    expect(result.grade).toBe('strong');
    expect(result.rawScore).toBeUndefined();
    expect(result.scoreClamped).toBeUndefined();
    expect(scanScoreCapNote(result)).toBe('');
  });
});

describe('scanScoreCapNote', () => {
  it('counts critical and high findings apart, and says nothing when the score was not capped', () => {
    const findings = [{ severity: 'critical' }, { severity: 'high' }, { severity: 'high' }, { severity: 'low' }];
    expect(scanScoreCapNote({ score: 69, rawScore: 75, scoreClamped: true, findings }))
      .toBe('  (capped from 75 to 69: 1 critical, 2 high findings)');
    expect(scanScoreCapNote({ score: 40, findings })).toBe('');
    expect(scanScoreCapNote({ score: 69, rawScore: 69, scoreClamped: false, findings })).toBe('');
  });
});
