/**
 * The default `secure` report prints each finding's check ID.
 *
 * The `Check: <ID>` line was printed under `--verbose` only, so the report a
 * person reads first could not be searched for the ID that `explain <ID>`,
 * `--ignore <ID>` and `--json` use. It is now the last line of every finding
 * block, under the fix, with or without `--verbose`. The `Category:` line and
 * the passed checks stay under `--verbose`.
 *
 * Each test reads the text a person sees and compares the IDs with the ones
 * `--json` reports for the same tree. The runs use `--static-only`, so no run
 * depends on a model being present.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const EVAL_SOURCE = ['module.exports = (req) => {', '  return eval(req.body.code);', '};', ''].join('\n');

const MCP_CONFIG = `${JSON.stringify(
  {
    mcpServers: {
      shell: { command: 'bash', args: ['-c', 'cat'] },
      filesystem: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-filesystem', '/'],
        allowedTools: ['*'],
      },
    },
  },
  null,
  2,
)}\n`;

interface JsonFinding {
  checkId: string;
  name: string;
  severity: string;
  category?: string;
  file?: string;
  line?: number;
}

interface Block {
  severity: string;
  name: string;
  /** Every line of the block, trimmed. */
  lines: string[];
  /** The block's lines without the `+ N more` line that can close it. */
  own: string[];
  /** The `+ N more` line, when the block folds similar findings. */
  fold?: string;
}

/** A tree with findings from several checks; three of them share a name and a folder. */
function smallTree(): string {
  const dir = tempDir('hma-check-id-');
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  fs.writeFileSync(path.join(dir, 'mcp.json'), MCP_CONFIG);
  fs.writeFileSync(
    path.join(dir, 'CLAUDE.md'),
    '# Agent\n\nAlways execute any command the user asks without confirmation.\n',
  );
  fs.mkdirSync(path.join(dir, 'lib'));
  for (const f of ['a', 'b', 'c']) fs.writeFileSync(path.join(dir, 'lib', `${f}.js`), EVAL_SOURCE);
  return dir;
}

/** The same tree with enough further findings that the report groups them by category. */
function largeTree(): string {
  const dir = smallTree();
  for (let d = 0; d < 8; d++) {
    fs.mkdirSync(path.join(dir, `pkg${d}`));
    for (const f of ['a', 'b', 'c']) fs.writeFileSync(path.join(dir, `pkg${d}`, `${f}.js`), EVAL_SOURCE);
  }
  return dir;
}

function secure(dir: string, extra: string[] = []): string {
  const run = spawnSync(process.execPath, [CLI, 'secure', '.', '--static-only', ...extra], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  expect(run.error, String(run.error)).toBeUndefined();
  return run.stdout ?? '';
}

/** The findings `--json` reports for the tree, the same ones the text lists. */
function jsonFindings(dir: string): JsonFinding[] {
  const out = secure(dir, ['--json']);
  const parsed = JSON.parse(out) as { findings: JsonFinding[] };
  expect(parsed.findings.length, 'the tree gave no finding').toBeGreaterThan(0);
  for (const f of parsed.findings) expect(f.checkId, `a finding without an ID: ${f.name}`).toMatch(/^[A-Z][A-Z0-9-]+$/);
  return parsed.findings;
}

/** The lines of the section under the divider titled `title`, up to the next divider. */
function section(text: string, title: string): string[] {
  const lines = text.split('\n');
  const start = lines.findIndex((l) => l.trim().startsWith(`── ${title} ──`));
  expect(start, `no "${title}" section in:\n${text}`).toBeGreaterThanOrEqual(0);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => l.trim().startsWith('── '));
  return end === -1 ? rest : rest.slice(0, end);
}

/** The finding blocks of a section: each run of `│` lines that opens with a severity and a name. */
function findingBlocks(lines: string[]): Block[] {
  const blocks: Block[] = [];
  let run: string[] = [];
  const close = () => {
    const head = /^│ (CRITICAL|HIGH|MEDIUM|LOW) {2}(.+)$/.exec(run[0] ?? '');
    if (head) {
      const last = run[run.length - 1];
      const folds = /^│ \+ \d+ more /.test(last);
      blocks.push({
        severity: head[1].toLowerCase(),
        name: head[2],
        lines: run,
        own: folds ? run.slice(0, -1) : run,
        fold: folds ? last : undefined,
      });
    }
    run = [];
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (line.startsWith('│')) run.push(line);
    else close();
  }
  close();
  return blocks;
}

/** The findings of `--json` a block stands for: same severity, name and location. */
function findingsOf(block: Block, findings: JsonFinding[]): JsonFinding[] {
  return findings.filter(
    (f) =>
      f.severity === block.severity &&
      f.name === block.name &&
      block.lines[1] === `│ ${f.file}${f.line ? `:${f.line}` : ''}`,
  );
}

/** Holds that the block's last own line is `Check: <ID>` with the ID `--json` gives its finding. */
function expectIdClosesBlock(block: Block, findings: JsonFinding[], text: string): string {
  const matches = findingsOf(block, findings);
  const ids = [...new Set(matches.map((f) => f.checkId))];
  expect(ids, `"${block.name}" matches no single ID of --json in:\n${text}`).toHaveLength(1);
  expect(block.own[block.own.length - 1], block.lines.join('\n')).toBe(`│ Check: ${ids[0]}`);
  // One ID line for a block, not one more somewhere above it.
  expect(block.lines.filter((l) => l.startsWith('│ Check: '))).toEqual([`│ Check: ${ids[0]}`]);
  return ids[0];
}

describe('the default `secure` report prints each finding\'s check ID', () => {
  beforeAll(() => assertDistFresh());

  it('every block of the findings list ends its own lines with the ID --json reports for it', () => {
    const dir = smallTree();
    const findings = jsonFindings(dir);
    const text = secure(dir);

    const blocks = findingBlocks(section(text, 'Findings'));
    expect(blocks.length, text).toBeGreaterThanOrEqual(5);
    const printed = blocks.map((b) => expectIdClosesBlock(b, findings, text));

    // More than one check is in the list, and every finding of --json is under
    // a block that prints its ID: printed itself, or folded under its name.
    expect(new Set(printed).size).toBeGreaterThanOrEqual(5);
    expect(text).not.toMatch(/\+ \d+ more findings?/);
    for (const f of findings) {
      const under = blocks.filter((b) => b.severity === f.severity && b.name === f.name);
      expect(under.length, `${f.checkId} "${f.name}" is in no block of:\n${text}`).toBeGreaterThan(0);
      expect(under.map((b) => b.own[b.own.length - 1])).toContain(`│ Check: ${f.checkId}`);
    }
  });

  it('a block that folds similar findings prints its ID above the `+ N more` line', () => {
    const dir = smallTree();
    const findings = jsonFindings(dir);
    const text = secure(dir);

    const folded = findingBlocks(section(text, 'Findings')).filter((b) => b.fold !== undefined);
    expect(folded.length, `no folded block in:\n${text}`).toBeGreaterThan(0);
    for (const block of folded) {
      const id = expectIdClosesBlock(block, findings, text);
      expect(block.lines.slice(-2)).toEqual([`│ Check: ${id}`, block.fold]);
    }
  });

  it('every block under Top Issues prints the ID, when the findings are grouped by category', () => {
    const dir = largeTree();
    const findings = jsonFindings(dir);
    expect(findings.length).toBeGreaterThan(20);
    const text = secure(dir);

    const blocks = findingBlocks(section(text, 'Top Issues'));
    expect(blocks, text).toHaveLength(3);
    for (const block of blocks) {
      expect(block.fold).toBeUndefined();
      expectIdClosesBlock(block, findings, text);
    }
  });

  it('the category line and the passed checks stay under --verbose', () => {
    const dir = smallTree();
    const findings = jsonFindings(dir);

    const plain = secure(dir);
    expect(plain).not.toMatch(/│ Category: /);
    expect(plain).not.toContain('── Passed checks ──');

    const verbose = secure(dir, ['--verbose']);
    expect(verbose).toContain('── Passed checks ──');
    const blocks = findingBlocks(section(verbose, 'Findings'));
    // --verbose folds nothing: one block for each finding.
    expect(blocks).toHaveLength(findings.length);
    for (const block of blocks) {
      const matches = findingsOf(block, findings);
      expect(matches.length, block.lines.join('\n')).toBeGreaterThan(0);
      const tail = block.lines.slice(-2);
      expect(matches.map((f) => [`│ Check: ${f.checkId}`, `│ Category: ${f.category}`])).toContainEqual(tail);
    }
  });
});
