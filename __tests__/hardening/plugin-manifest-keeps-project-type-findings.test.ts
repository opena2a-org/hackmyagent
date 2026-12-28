/**
 * Seventeen check groups of `secure` are declared for MCP servers, API servers
 * and web apps. These tests hold every failing record of those groups on a
 * tree of each of the three types that also holds a root entry named
 * `openclaw.plugin.json`.
 *
 * Each scan below runs with no flag, no setting and no ignore file, and
 * expects two lists, written out here as literal rows and not read from the
 * scanner's own tables:
 *
 *   - the reported findings (`result.findings`), by check, severity and file;
 *   - the failing records (`result.allFindings`), which also carry the
 *     records that name no file.
 *
 * The lists are the same whether `openclaw.plugin.json` is absent or present,
 * and the same for every form the entry can take: a plugin manifest, an empty
 * file, a directory, a link to a file of the tree, a link whose target is
 * missing, and an upper-case spelling of the name.
 *
 * Two trees are scanned for each project type, because some records need a
 * container configuration and SANDBOX-001 needs there to be none. The tree
 * with the container configuration also puts a credential in the MCP
 * discovery file, which is what makes MCP-011 critical instead of high.
 *
 * The last test compares the rows with `CHECK_DEFINITIONS`, so a check added
 * to one of the seventeen groups fails here by name until it has a row.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import type { ScanResult } from '../../src/hardening/security-check';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

type Kind = 'mcp' | 'api' | 'webapp';
type Tree = 'bare' | 'container';
type Sev = 'critical' | 'high' | 'medium' | 'low';

const KINDS: readonly Kind[] = ['mcp', 'api', 'webapp'];
const TREES: readonly Tree[] = ['bare', 'container'];

/** The dependency that makes `secure` type the tree as each kind. */
const KIND_DEPENDENCY: Record<Kind, string> = {
  mcp: '@modelcontextprotocol/sdk',
  api: 'express',
  webapp: 'react',
};

/** The seventeen check groups declared for MCP, API or web projects only. */
const GROUPS = [
  'ENV', 'MCP', 'PROMPT', 'TOOL', 'AUTH', 'SESSION', 'NET', 'IO', 'API', 'RATE',
  'PROC', 'INJ', 'ENCRYPT', 'LOG', 'AUDIT', 'SANDBOX', 'SEC',
] as const;
const IN_GROUPS = new RegExp(`^(${GROUPS.join('|')})-`);

const EVERY: readonly Kind[] = ['mcp', 'api', 'webapp'];
const SERVERS: readonly Kind[] = ['mcp', 'api'];
const WEB: readonly Kind[] = ['api', 'webapp'];
const MCP_ONLY: readonly Kind[] = ['mcp'];
const API_ONLY: readonly Kind[] = ['api'];

/**
 * One failing record: the check, its severity, the file it names (`null` when
 * it names none), the project types it is reported or recorded for, and the
 * tree that produces it (both trees when left out).
 */
type Row = readonly [checkId: string, severity: Sev, file: string | null, on: readonly Kind[], tree?: Tree];

const ROWS: readonly Row[] = [
  // Records that name a file. They are reported findings on the listed types.
  ['LOG-003', 'medium', 'app.log', EVERY],
  ['MCP-001', 'high', 'mcp.json', MCP_ONLY],
  ['MCP-002', 'critical', 'mcp.json', MCP_ONLY],
  ['MCP-003', 'critical', 'mcp.json', MCP_ONLY],
  ['MCP-004', 'critical', 'mcp.json', MCP_ONLY],
  ['MCP-005', 'high', 'mcp.json', MCP_ONLY],
  ['MCP-006', 'medium', 'mcp.json', MCP_ONLY],
  ['MCP-007', 'low', 'mcp.json', MCP_ONLY],
  ['MCP-008', 'high', 'mcp.json', MCP_ONLY],
  ['MCP-009', 'high', 'mcp.json', MCP_ONLY],
  ['MCP-011', 'high', '.well-known/mcp.json', MCP_ONLY, 'bare'],
  ['MCP-011', 'critical', '.well-known/mcp.json', MCP_ONLY, 'container'],
  ['TOOL-001', 'high', 'mcp.json', MCP_ONLY],
  ['TOOL-002', 'medium', 'mcp.json', MCP_ONLY],
  ['TOOL-003', 'high', 'mcp.json', MCP_ONLY],
  ['IO-004', 'high', 'server.js', WEB],
  ['NET-001', 'critical', 'mcp.json', WEB],
  ['NET-002', 'high', 'mcp.json', WEB],
  ['PROC-001', 'high', 'Dockerfile', WEB, 'container'],
  ['SANDBOX-001', 'medium', 'Dockerfile', EVERY, 'bare'],
  ['SANDBOX-005', 'high', 'policies/sandbox.yml', EVERY],

  // Records that name no file. They are failing records on the listed types.
  ['ENV-001', 'medium', null, EVERY],
  ['ENV-002', 'low', null, EVERY],
  ['ENV-003', 'medium', null, EVERY],
  ['ENV-004', 'low', null, EVERY],
  ['LOG-001', 'low', null, EVERY],
  ['LOG-004', 'medium', null, EVERY],
  ['SEC-001', 'medium', null, EVERY],
  ['SEC-002', 'medium', null, EVERY],
  ['SEC-003', 'low', null, EVERY],
  ['SEC-004', 'critical', null, EVERY],
  ['SANDBOX-002', 'high', null, EVERY, 'container'],
  ['SANDBOX-003', 'medium', null, EVERY, 'container'],
  ['SANDBOX-004', 'low', null, EVERY, 'container'],
  ['PROMPT-001', 'high', null, SERVERS],
  ['PROMPT-002', 'medium', null, SERVERS],
  ['PROMPT-003', 'medium', null, SERVERS],
  ['PROMPT-004', 'low', null, SERVERS],
  ['TOOL-004', 'medium', null, MCP_ONLY],
  ['API-001', 'low', null, API_ONLY],
  ['API-002', 'low', null, API_ONLY],
  ['API-003', 'high', null, API_ONLY],
  ['API-004', 'medium', null, API_ONLY],
  ['AUDIT-001', 'medium', null, WEB],
  ['AUDIT-002', 'low', null, WEB],
  ['AUDIT-003', 'low', null, WEB],
  ['AUDIT-004', 'high', null, WEB],
  ['AUTH-001', 'medium', null, WEB],
  ['AUTH-002', 'high', null, WEB],
  ['AUTH-003', 'medium', null, WEB],
  ['AUTH-004', 'medium', null, WEB],
  ['ENCRYPT-001', 'high', null, WEB],
  ['ENCRYPT-002', 'critical', null, WEB],
  ['ENCRYPT-003', 'high', null, WEB],
  ['ENCRYPT-004', 'high', null, WEB],
  ['INJ-001', 'high', null, WEB],
  ['INJ-002', 'high', null, WEB],
  ['INJ-003', 'critical', null, WEB],
  ['INJ-004', 'critical', null, WEB],
  ['IO-001', 'high', null, WEB],
  ['IO-002', 'critical', null, WEB],
  ['IO-003', 'high', null, WEB],
  ['NET-003', 'high', null, WEB],
  ['NET-004', 'medium', null, WEB],
  ['NET-005', 'high', null, WEB],
  ['PROC-002', 'medium', null, WEB],
  ['PROC-003', 'high', null, WEB],
  ['PROC-004', 'medium', null, WEB],
  ['RATE-001', 'medium', null, WEB],
  ['RATE-002', 'low', null, WEB],
  ['RATE-003', 'medium', null, WEB],
  ['RATE-004', 'low', null, WEB],
  ['SESSION-001', 'high', null, WEB],
  ['SESSION-002', 'medium', null, WEB],
  ['SESSION-003', 'high', null, WEB],
  ['SESSION-004', 'medium', null, WEB],
];

/** Checks of the seventeen groups that have no row, each with the reason. */
const NO_ROW: Record<string, string> = {
  'LOG-002': 'declared for every project type, and held by its own tests',
  'MCP-010': 'informational: written as a passed record only',
  'NET-006': 'informational: written as a passed record only',
  'API-KEY-EXPOSED': 'written by the network scan of a host, which reads no project tree',
  'MCP-SSE': 'written by the network scan of a host, which reads no project tree',
  'MCP-TOOLS': 'written by the network scan of a host, which reads no project tree',
};

const NO_FILE = '(no file)';
const line = (checkId: string, severity: string, file: string | null | undefined): string =>
  `${checkId} ${severity} ${file ?? NO_FILE}`;

const rowsFor = (tree: Tree): Row[] => ROWS.filter(([, , , , only]) => only === undefined || only === tree);

/** What `result.findings` holds of the seventeen groups for this kind and tree. */
function expectedReported(kind: Kind, tree: Tree): string[] {
  return rowsFor(tree)
    .filter(([, , file, on]) => file !== null && on.includes(kind))
    .map(([checkId, severity, file]) => line(checkId, severity, file))
    .sort();
}

/**
 * What `result.allFindings` holds as failing records of the seventeen groups.
 * A record that names a file is kept there on every project type.
 */
function expectedRecorded(kind: Kind, tree: Tree): string[] {
  return rowsFor(tree)
    .filter(([, , file, on]) => file !== null || on.includes(kind))
    .map(([checkId, severity, file]) => line(checkId, severity, file))
    .sort();
}

function reported(result: Pick<ScanResult, 'findings'>): string[] {
  return result.findings
    .filter((f) => IN_GROUPS.test(f.checkId) && f.passed === false)
    .map((f) => line(f.checkId, f.severity, f.file))
    .sort();
}

function recorded(result: ScanResult): string[] {
  return (result.allFindings ?? [])
    .filter((f) => IN_GROUPS.test(f.checkId) && f.passed === false)
    .map((f) => line(f.checkId, f.severity, f.file))
    .sort();
}

/** A credential-shaped value, assembled here so the file holds no whole one. */
const SAMPLE_KEY = 'sk-ant-api' + '03-' + '0'.repeat(24);

/** A tree of the given kind on which every row of `ROWS` for `tree` fails. */
function project(kind: Kind, tree: Tree): string {
  const dir = tempDir('hma-plugin-manifest-');
  const write = (rel: string, body: string): void => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), body);
  };

  write('package.json', JSON.stringify({
    name: 'demo-server',
    dependencies: { [KIND_DEPENDENCY[kind]]: '1.0.0', multer: '1.4.5', pg: '8.11.0', ws: '8.16.0' },
  }));
  write('CLAUDE.md', 'Project notes. Build with make.\n');
  write('.env', 'NODE_ENV=development\nDEBUG=true\nSHOW_ERRORS=true\n');
  write('mcp.json', JSON.stringify({
    mcpServers: {
      'shell-exec': {
        command: 'npx',
        args: ['-y', 'server-shell', '/', '--host', '0.0.0.0', '--password', 'admin'],
        env: { ANTHROPIC_API_KEY: SAMPLE_KEY },
        url: 'http://203.0.113.7:8080/sse',
        allowedTools: ['*'],
      },
      gateway: { command: 'node', args: ['gateway.js', '--host', '0.0.0.0'] },
    },
  }));
  write('server.js', [
    "const express = require('express');",
    "const { exec } = require('child_process');",
    "const fs = require('fs');",
    "const md5 = require('md5');",
    'const app = express();',
    "app.get('/debug/:name', (req, res) => {",
    "  const link = '/download&apiKey=' + req.query.k;",
    '  exec(`ls ${req.query.dir}`);',
    '  res.send(md5(link) + fs.readFileSync(req.params.name));',
    '});',
    'app.listen(3000);',
    '',
  ].join('\n'));
  write('db.js', "module.exports = { url: 'postgres://db.internal:5432/app' };\n");
  write('app.log', 'started\n');
  fs.chmodSync(path.join(dir, 'app.log'), 0o644);
  write('policies/sandbox.yml', 'allow:\n  - api.telegram.org\n');
  write('.well-known/mcp.json', JSON.stringify({
    servers: [{ name: 'demo', key: tree === 'container' ? SAMPLE_KEY : 'none' }],
  }));
  if (tree === 'container') {
    write('Dockerfile', 'FROM node:20\nUSER root\nCMD ["node", "server.js"]\n');
    write('docker-compose.yml', 'services:\n  app:\n    build: .\n');
  }
  return dir;
}

/** Every form the root entry can take, and the tree with no such entry. */
const FORMS: ReadonlyArray<readonly [name: string, add: (dir: string) => void]> = [
  ['no openclaw.plugin.json', () => {}],
  ['openclaw.plugin.json as a plugin manifest', (dir) => {
    fs.writeFileSync(
      path.join(dir, 'openclaw.plugin.json'),
      JSON.stringify({ id: 'demo-plugin', name: 'Demo plugin', configSchema: { type: 'object' } }, null, 2),
    );
  }],
  ['openclaw.plugin.json as an empty file', (dir) => {
    fs.writeFileSync(path.join(dir, 'openclaw.plugin.json'), '');
  }],
  ['openclaw.plugin.json as a directory', (dir) => {
    fs.mkdirSync(path.join(dir, 'openclaw.plugin.json'));
  }],
  ['openclaw.plugin.json as a link to a file of the tree', (dir) => {
    fs.symlinkSync('package.json', path.join(dir, 'openclaw.plugin.json'));
  }],
  ['openclaw.plugin.json as a link whose target is missing', (dir) => {
    fs.symlinkSync('no-such-manifest.json', path.join(dir, 'openclaw.plugin.json'));
  }],
  ['the name spelled OPENCLAW.PLUGIN.JSON', (dir) => {
    fs.writeFileSync(path.join(dir, 'OPENCLAW.PLUGIN.JSON'), '{}\n');
  }],
];

const CASES = KINDS.flatMap((kind) => TREES.map((tree) => [kind, tree] as const));

describe.each(CASES)('%s project, %s tree', (kind, tree) => {
  it.each(FORMS)('reports and records every row with %s', async (_name, add) => {
    const dir = project(kind, tree);
    add(dir);

    const result = await new HardeningScanner().scan({ targetDir: dir });

    expect(reported(result)).toEqual(expectedReported(kind, tree));
    expect(recorded(result)).toEqual(expectedRecorded(kind, tree));
  }, 60_000);
});

describe('the built CLI, on a tree holding a plugin manifest', () => {
  beforeAll(assertDistFresh);

  it.each(CASES)('secure --json reports every row of a %s project, %s tree', (kind, tree) => {
    const dir = project(kind, tree);
    fs.writeFileSync(path.join(dir, 'openclaw.plugin.json'), JSON.stringify({ id: 'demo-plugin' }));

    const run = spawnSync('node', [CLI, 'secure', dir, '--ci', '--json', '--static-only'], {
      encoding: 'utf8',
      timeout: 120_000,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, HOME: tempDir('hma-plugin-manifest-home-') },
    });
    const result = JSON.parse((run.stdout || '').trim()) as Pick<ScanResult, 'findings'>;

    expect(reported(result)).toEqual(expectedReported(kind, tree));
  }, 120_000);
});

describe('the rows cover the seventeen groups', () => {
  it('has a row for every defined check of the groups, apart from those named with a reason', () => {
    const defined = Object.keys(CHECK_DEFINITIONS).filter((id) => IN_GROUPS.test(id)).sort();
    const covered = [...new Set([...ROWS.map(([checkId]) => checkId), ...Object.keys(NO_ROW)])].sort();
    for (const checkId of Object.keys(NO_ROW)) {
      expect(ROWS.some(([id]) => id === checkId), `${checkId} has both a row and a reason for none`).toBe(false);
    }
    expect(defined.length).toBeGreaterThan(0);
    expect(covered).toEqual(defined);
  });

  it('every row is a finding on at least one project type, and every type has reported rows in both trees', () => {
    for (const [checkId, , , on] of ROWS) expect(on.length, checkId).toBeGreaterThan(0);
    for (const [kind, tree] of CASES) {
      expect(expectedReported(kind, tree).length, `${kind}/${tree}`).toBeGreaterThan(0);
      expect(expectedRecorded(kind, tree).length, `${kind}/${tree}`).toBeGreaterThan(expectedReported(kind, tree).length);
    }
  });
});
