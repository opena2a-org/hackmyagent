/**
 * `secure --harness`: the block after the usual output, the `harness` field
 * of `--json`, and the output without the flag.
 *
 * The files under __tests__/fixtures/harness-view/ are `secure <fixture>`
 * stdout recorded from the build of the default branch before the flag
 * existed, with the scanned path written as <TREE> and the version as
 * <VERSION>. Without the flag, the output must still be those bytes.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { HARNESS_PARTS, NOT_HARNESS_NAME } from '../../src/hardening/harness-view';

beforeAll(assertDistFreshIfPresent);

const ROOT = path.join(__dirname, '..', '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');
const RECORDED = path.join(__dirname, '..', 'fixtures', 'harness-view');
const VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf-8')).version as string;
const FIXTURES = ['clean-project', 'insecure-claude', 'insecure-mcp', 'insecure-openclaw'];
const FORBIDDEN = /\b(safe|secure|compliant|protected|prevents|score|grade|rate|percent(age)?)\b|%|\d+\/100/i;

let root: string;
let home: string;
const trees: Record<string, string> = {};

beforeAll(() => {
  root = tempDir('hma-harness-');
  home = path.join(root, 'home');
  fs.mkdirSync(home);
  for (const name of FIXTURES) {
    trees[name] = path.join(root, name);
    fs.cpSync(path.join(ROOT, 'test-fixtures', name), trees[name], { recursive: true });
  }
});

function run(name: string, extra: string[]) {
  const tree = trees[name];
  const res = spawnSync(process.execPath, [CLI, 'secure', tree, ...extra], {
    encoding: 'utf-8',
    timeout: 240_000,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
  });
  let stdout = (res.stdout ?? '').replace(/\x1b\[[0-9;]*m/g, '');
  for (const p of [fs.realpathSync(tree), tree]) stdout = stdout.split(p).join('<TREE>');
  stdout = stdout.split(`v${VERSION}`).join('v<VERSION>');
  return { status: res.status, stdout, stderr: res.stderr ?? '' };
}

/** The harness block's lines, and the output with them taken out. */
function splitBlock(out: string): { block: string[]; rest: string } {
  const lines = out.split('\n');
  const head = lines.findIndex((l) => /── Harness view ─/.test(l));
  if (head < 1) return { block: [], rest: out };
  const tail = lines.findIndex((l, i) => i > head && l.includes('What each part holds: docs/harness-view.md'));
  expect(tail, 'harness block has no last line').toBeGreaterThan(head);
  expect(lines[head - 1]).toBe('');
  expect(lines[tail + 1]).toBe('');
  const block = lines.slice(head, tail + 1);
  return { block, rest: [...lines.slice(0, head - 1), ...lines.slice(tail + 2)].join('\n') };
}

describe('secure --harness', { timeout: 600_000 }, () => {
  const withFlag: Record<string, { status: number | null; stdout: string }> = {};
  const without: Record<string, { status: number | null; stdout: string }> = {};

  beforeAll(() => {
    for (const name of FIXTURES) {
      without[name] = run(name, []);
      withFlag[name] = run(name, ['--harness']);
    }
  });

  it('without the flag, the output is the recorded output byte for byte', () => {
    for (const name of FIXTURES) {
      const recorded = fs.readFileSync(path.join(RECORDED, `${name}.secure.txt`), 'utf-8');
      expect(without[name].stdout, name).toBe(recorded);
      expect(without[name].stdout).not.toContain('Harness view');
    }
  });

  it('with the flag, the output is the same plus one block, and the exit code does not move', () => {
    for (const name of FIXTURES) {
      const { block, rest } = splitBlock(withFlag[name].stdout);
      expect(block.length, `${name}: no harness block`).toBeGreaterThan(0);
      expect(rest, name).toBe(without[name].stdout);
      expect(withFlag[name].status, name).toBe(without[name].status);
    }
  });

  it("a project with a harness's settings shows its parts with counts and findings", () => {
    const { block } = splitBlock(withFlag['insecure-claude'].stdout);
    for (const p of [...HARNESS_PARTS.map((x) => x.name), NOT_HARNESS_NAME]) {
      expect(block.some((l) => l.trimStart().startsWith(p)), `no line for ${p}`).toBe(true);
    }
    const perms = block.find((l) => l.includes('Permissions and tool boundaries'))!;
    expect(perms).toMatch(/\d+ declared · [1-9]\d* ran · findings: .*1 critical/);
    expect(perms).toMatch(/\bhigh\b/);
  });

  it('a project with no harness settings shows "not examined" with its reason, never a clean line for that part', () => {
    const { block } = splitBlock(withFlag['clean-project'].stdout);
    const unexamined = block.filter((l) => l.includes('not examined'));
    expect(unexamined.length).toBeGreaterThan(0);
    for (const l of unexamined) {
      expect(l).toMatch(/ 0 ran · not examined: \S/);
      expect(l).not.toContain('no findings');
      expect(l).not.toContain('findings:');
    }
    const ext = block.find((l) => l.trimStart().startsWith('Extensions'))!;
    expect(ext).toContain('not examined: these checks read no file of this kind in the target');
  });

  it('the block never prints a score, a grade, a rate or the words it must not use', () => {
    for (const name of FIXTURES) {
      const { block } = splitBlock(withFlag[name].stdout);
      for (const l of block) expect(l, `${name}: ${l}`).not.toMatch(FORBIDDEN);
    }
  });

  it('--json carries the view as the harness field, and only with the flag', () => {
    const plain = JSON.parse(run('insecure-claude', ['--json']).stdout);
    expect(plain).not.toHaveProperty('harness');
    const doc = JSON.parse(run('insecure-claude', ['--json', '--harness']).stdout);
    expect(doc.harness.parts.map((p: { name: string }) => p.name)).toEqual(HARNESS_PARTS.map((p) => p.name));
    const perms = doc.harness.parts.find((p: { id: string }) => p.id === 'permissions');
    expect(perms.examined).toBe(true);
    expect(perms.findings.critical).toBe(1);
    const ext = doc.harness.parts.find((p: { id: string }) => p.id === 'extensions');
    expect(ext.examined).toBe(false);
    expect(ext.ran).toBe(0);
    expect(typeof ext.notExaminedReason).toBe('string');
    expect(doc.harness.notHarness.name).toBe(NOT_HARNESS_NAME);
  });

  it('is refused with -b and with a format other than text and json', () => {
    const b = run('clean-project', ['--harness', '-b', 'oasb-1']);
    expect(b.status).toBe(1);
    expect(b.stderr).toContain('--harness');
    const sarif = run('clean-project', ['--harness', '--format', 'sarif']);
    expect(sarif.status).toBe(1);
    expect(sarif.stderr).toContain('--harness');
  });
});
