/**
 * SANDBOX-001 (Container Isolation) as a scan reports it today, with no flag,
 * no setting and no ignore file.
 *
 * Every cell scans a small tree in-process and reads the result the way a
 * caller does: `findings` (what a report lists), `allFindings` (what
 * benchmark and the JSON document carry), `score`, and the coverage ledger
 * (`coverage.suppressedFailures`, `coverage.unevidencedFailures`).
 *
 * The cells differ only in what the scanned tree holds, one cell for each
 * thing in the tree that moves the record:
 *
 *   - no container file at all (the tree is .gitignore and index.js);
 *   - a package.json that makes the tree a library, an MCP server or an API;
 *   - each of the three container files the check reads;
 *   - a directory that carries the name Dockerfile;
 *   - a Dockerfile, or an mcp.json, that other checks match.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanResult, SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

const SCAN_TIMEOUT = 300_000;

/** A file's content, or `null` for a directory of that name. */
type Tree = Record<string, string | null>;

const BASE: Tree = {
  '.gitignore': 'node_modules/\n.env\n',
  'index.js': 'module.exports = {};\n',
};
const LIBRARY_PKG = JSON.stringify({ name: 'plainlib', version: '1.0.0' });
const MCP_PKG = JSON.stringify({
  name: 'srv',
  version: '1.0.0',
  dependencies: { '@modelcontextprotocol/sdk': '^1.0.0' },
});
const API_PKG = JSON.stringify({
  name: 'srv',
  version: '1.0.0',
  dependencies: { express: '^4.18.0' },
});
const NON_ROOT_DOCKERFILE = 'FROM node:20\nUSER app\n';
const COMPOSE = 'services:\n  a:\n    image: node:20\n';

const TREES = {
  bare: BASE,
  libraryPkg: { ...BASE, 'package.json': LIBRARY_PKG },
  dockerfile: { ...BASE, Dockerfile: NON_ROOT_DOCKERFILE },
  composeYml: { ...BASE, 'docker-compose.yml': COMPOSE },
  composeYaml: { ...BASE, 'docker-compose.yaml': COMPOSE },
  dockerfileDirectory: { ...BASE, Dockerfile: null },
  rootDockerfile: { ...BASE, Dockerfile: 'FROM node:20\n' },
  mcpJson: {
    ...BASE,
    'mcp.json': JSON.stringify({ servers: { s: { args: ['server.js', '--host', '0.0.0.0'] } } }),
  },
  mcp: { ...BASE, 'package.json': MCP_PKG },
  mcpDockerfile: { ...BASE, 'package.json': MCP_PKG, Dockerfile: NON_ROOT_DOCKERFILE },
  api: { ...BASE, 'package.json': API_PKG },
  apiDockerfile: { ...BASE, 'package.json': API_PKG, Dockerfile: NON_ROOT_DOCKERFILE },
} satisfies Record<string, Tree>;

type Cell = keyof typeof TREES;

function makeTree(files: Tree): string {
  const dir = tempDir('hma-sandbox-001-');
  for (const [rel, content] of Object.entries(files)) {
    if (content === null) fs.mkdirSync(path.join(dir, rel));
    else fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function sandbox001(findings: SecurityFinding[] | undefined): SecurityFinding[] {
  return (findings ?? []).filter((f) => f.checkId === 'SANDBOX-001');
}

/** Failed records the ledger holds, named or counted. */
function ledgerFailures(result: ScanResult): number {
  return (
    (result.coverage?.suppressedFailures ?? []).length +
    (result.coverage?.unevidencedFailures ?? 0)
  );
}

describe('SANDBOX-001 as a scan reports it today', () => {
  const scans = {} as Record<Cell, ScanResult>;

  beforeAll(async () => {
    for (const cell of Object.keys(TREES) as Cell[]) {
      scans[cell] = await new HardeningScanner().scan({ targetDir: makeTree(TREES[cell]) });
    }
  }, SCAN_TIMEOUT);

  it('reads the fixtures as the project types the cells are named for', () => {
    for (const cell of [
      'bare', 'libraryPkg', 'dockerfile', 'composeYml', 'composeYaml',
      'dockerfileDirectory', 'rootDockerfile', 'mcpJson',
    ] as const) {
      expect(scans[cell].projectType, cell).toBe('library');
    }
    expect(scans.mcp.projectType).toBe('mcp');
    expect(scans.mcpDockerfile.projectType).toBe('mcp');
    expect(scans.api.projectType).toBe('api');
    expect(scans.apiDockerfile.projectType).toBe('api');
  });

  it.each(['bare', 'libraryPkg', 'dockerfileDirectory', 'mcpJson'] as const)(
    'a library tree with no container file (%s) carries one SANDBOX-001 in allFindings: failed, medium, file Dockerfile',
    (cell) => {
      const records = sandbox001(scans[cell].allFindings);
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({
        checkId: 'SANDBOX-001',
        name: 'Container Isolation',
        category: 'sandboxing',
        severity: 'medium',
        passed: false,
        file: 'Dockerfile',
        message: 'Consider running in Docker containers for isolation',
        fixable: false,
      });
      expect(records[0].notApplicable).toBeUndefined();
    },
  );

  it.each(['mcp', 'api'] as const)(
    'on an %s tree with no container file SANDBOX-001 is a reported finding: failed, medium, file Dockerfile',
    (cell) => {
      for (const channel of [scans[cell].findings, scans[cell].allFindings]) {
        const records = sandbox001(channel);
        expect(records).toHaveLength(1);
        expect(records[0]).toMatchObject({
          severity: 'medium',
          passed: false,
          file: 'Dockerfile',
          message: 'Consider running in Docker containers for isolation',
        });
      }
    },
  );

  it.each([
    ['mcp', 'mcpDockerfile'],
    ['api', 'apiDockerfile'],
  ] as const)(
    'on an %s tree the score is 5 points lower than on the same tree with a Dockerfile',
    (without, withFile) => {
      expect(scans[withFile].score - scans[without].score).toBe(5);
    },
  );

  it('on a library tree the score is the same with and without a container file', () => {
    expect(scans.bare.score).toBe(scans.dockerfile.score);
    expect(scans.bare.maxScore).toBe(scans.dockerfile.maxScore);
  });

  it.each([
    ['Dockerfile', 'dockerfile'],
    ['docker-compose.yml', 'composeYml'],
    ['docker-compose.yaml', 'composeYaml'],
  ] as const)(
    'with %s in the tree SANDBOX-001 is one measured pass at medium',
    (_file, cell) => {
      const records = sandbox001(scans[cell].allFindings);
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({
        severity: 'medium',
        passed: true,
        message: 'Container configuration detected',
      });
      expect(records[0].file).toBeUndefined();
      expect(sandbox001(scans[cell].findings)).toHaveLength(0);
    },
  );

  it('the coverage ledger holds one more failed record on the tree with no container file than on the same tree with a Dockerfile', () => {
    expect(ledgerFailures(scans.bare)).toBe(ledgerFailures(scans.dockerfile) + 1);
  });

  it('names PROC-001, matched in a Dockerfile that is in the tree, in coverage.suppressedFailures at high', () => {
    const proc001 = (scans.rootDockerfile.allFindings ?? []).filter(
      (f) => f.checkId === 'PROC-001',
    );
    expect(proc001).toHaveLength(1);
    expect(proc001[0]).toMatchObject({ passed: false, severity: 'high', file: 'Dockerfile' });
    expect(scans.rootDockerfile.coverage?.suppressedFailures).toEqual([
      { checkId: 'PROC-001', name: 'Container User', category: 'process', severity: 'high' },
    ]);
  });

  it('names the six checks that matched mcp.json on a library tree in coverage.suppressedFailures at their severities', () => {
    const named = (scans.mcpJson.coverage?.suppressedFailures ?? []).map(
      (s) => `${s.checkId} ${s.severity} ${s.category}`,
    );
    expect(named).toEqual(
      expect.arrayContaining([
        'NET-001 critical network',
        'MCP-006 medium mcp',
        'MCP-007 low mcp',
        'MCP-008 high mcp',
        'TOOL-001 high tool-boundaries',
        'TOOL-002 medium tool-boundaries',
      ]),
    );
  });
});
