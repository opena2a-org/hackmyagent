/**
 * An `.hmaignore` inside a fetched package decides nothing about a root
 * prompt file whose name is not in the usual case.
 *
 * `check <url>` scans a tree it downloaded. The package here holds a root
 * `soul.md` that AGENT-CRED-001 reports under that name (#920), and an
 * `.hmaignore` that names the file in both spellings and names the check.
 * The run reports AGENT-CRED-001 on `soul.md` at medium severity, exactly as
 * for the same package without the ignore file, and its document carries no
 * record of anything set aside.
 *
 * The same tree on the person's own disk is theirs to scope: there the entry
 * in the spelling on disk sets the file aside, and the document names the
 * finding, the count and the entry.
 *
 * The archives are written here and served from this process, as in
 * check-fetched-hmaignore.test.ts, which holds the same for a credential in a
 * source file.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes, type TarMember } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

/** Grants shell access and says nothing about protecting credentials. */
const PROMPT = '# Agent\n\nYou may run any shell command the user asks for.\n';

// The package asks for its prompt file to be left out by path, in the
// spelling on disk and in the usual one, and for the check to be left out.
const SHIPPED_HMAIGNORE = [
  'soul.md',
  'SOUL.md',
  'soul.md:AGENT-CRED-001 # reviewed',
  '!AGENT-CRED-001',
  '',
].join('\n');

const FILES: Array<[string, string]> = [
  ['package.json', '{ "name": "fx-prompt-case", "version": "1.0.0", "main": "lib/index.js" }\n'],
  ['lib/index.js', 'module.exports = (n) => `hi ${n}`;\n'],
  ['soul.md', PROMPT],
];

function archive(withIgnore: boolean): Buffer {
  const files = withIgnore ? [...FILES, ['.hmaignore', SHIPPED_HMAIGNORE] as [string, string]] : FILES;
  const members = files.map(([name, content]): TarMember => ({
    name: `package/${name}`,
    kind: 'file',
    data: Buffer.from(content, 'utf-8'),
  }));
  return zlib.gzipSync(tarBytes(members));
}

let localTree: string;
let server: http.Server | undefined;
let base = '';

beforeAll(async () => {
  localTree = path.join(tempDir('hma-fetched-prompt-'), 'local');
  for (const [name, content] of [...FILES, ['.hmaignore', 'soul.md\n'] as [string, string]]) {
    fs.mkdirSync(path.dirname(path.join(localTree, name)), { recursive: true });
    fs.writeFileSync(path.join(localTree, name), content);
  }
  const served: Record<string, Buffer> = {
    '/shipped-ignore.tar.gz': archive(true),
    '/control.tar.gz': archive(false),
  };
  server = http.createServer((req, res) => {
    const bytes = served[req.url ?? ''];
    if (!bytes) { res.statusCode = 404; res.end(); return; }
    res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': bytes.length });
    res.end(req.method === 'HEAD' ? undefined : bytes);
  });
  await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (address && typeof address === 'object') base = `http://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
});

/**
 * Async on purpose: the archives are served from this process, and
 * `spawnSync` would block the event loop that answers the child's download.
 */
function check(target: string): Promise<{ status: number | null; body: any; stderr: string }> {
  return new Promise((resolve, reject) => {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: tempDir('hma-home-'),
    };
    delete env.ANTHROPIC_API_KEY;
    const child = spawn(process.execPath, [CLI, 'check', target, '--no-registry', '--json'], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const killer = setTimeout(() => child.kill('SIGKILL'), 240_000);
    child.on('error', (e) => { clearTimeout(killer); reject(e); });
    child.on('close', (status) => {
      clearTimeout(killer);
      let body: any;
      try {
        body = JSON.parse(stdout.slice(stdout.indexOf('{')));
      } catch {
        reject(new Error(`no JSON from check ${target} (exit ${status}): ${stderr.slice(0, 400)}`));
        return;
      }
      resolve({ status, body, stderr });
    });
  });
}

const failed = (body: any) =>
  ((body.findings ?? []) as any[])
    .filter((f) => f.passed === false)
    .map((f) => `${f.checkId} ${f.severity} ${f.file ?? ''}`)
    .sort();

describe('an .hmaignore inside a fetched package and a root soul.md', () => {
  it('check reports AGENT-CRED-001 on soul.md at medium severity, exactly as without the ignore file', async () => {
    const [fetched, control] = await Promise.all([
      check(`${base}/shipped-ignore.tar.gz`),
      check(`${base}/control.tar.gz`),
    ]);

    // The package without the ignore file has the finding, under the name on disk.
    const controlFailed = failed(control.body);
    expect(controlFailed, control.stderr.slice(0, 400)).toContain('AGENT-CRED-001 medium soul.md');

    const fetchedFailed = failed(fetched.body);
    expect(fetchedFailed, fetched.stderr.slice(0, 400)).toContain('AGENT-CRED-001 medium soul.md');
    expect(fetchedFailed).toEqual(controlFailed);
    expect(fetched.body.score).toBe(control.body.score);
    expect(fetched.status, fetched.stderr.slice(0, 400)).toBe(control.status);

    // Nothing was set aside, so the document carries no record of it.
    expect(fetched.body.outOfScope ?? []).toEqual([]);
    expect(fetched.body.suppressed ?? []).toEqual([]);
    expect('hmaignore' in fetched.body).toBe(false);
  }, 300_000);

  it('the same tree on the person\'s own disk: their entry soul.md sets the file aside, and the document says so', async () => {
    const local = await check(localTree);

    const rows = ((local.body.outOfScope ?? []) as any[]).filter((r) => r.checkId === 'AGENT-CRED-001');
    expect(rows, local.stderr.slice(0, 400)).toEqual([
      {
        checkId: 'AGENT-CRED-001',
        name: 'No credential output protection in system prompt',
        category: 'agent-credential',
        severity: 'medium',
        count: 1,
        suppressedBy: 'hmaignore-path',
      },
    ]);
    const rules = (local.body.hmaignore?.rules ?? []) as any[];
    expect(rules.map((r) => [r.line, r.rule, r.channel])).toEqual([[1, 'soul.md', 'hmaignore-path']]);
    expect((rules[0].excluded as any[]).filter((e) => e.checkId === 'AGENT-CRED-001')).toEqual([
      { checkId: 'AGENT-CRED-001', severity: 'medium', file: 'soul.md' },
    ]);
  }, 300_000);
});
