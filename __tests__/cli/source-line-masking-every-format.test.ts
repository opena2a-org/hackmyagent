/**
 * Evidence lines recorded by the structural detectors, and a command a finding
 * repeats in its message, fix and evidence, are masked before they are
 * recorded, in every output format; the redaction status is derived from the
 * masking.
 *
 * One fixture tree per layout: a config whose server entries are each written
 * on one line (args array and env together), a config written on one line,
 * and a config with one argument per line. Each tree carries every finding
 * whose source line goes through the evidence step (SEM-MCP-001, -002, -003
 * in both forms, -004, -007, -008, SEM-PERM-001, -003, SEM-CRED-004) and the
 * curl-pipe-shell finding (AST-HEARTBEAT-001).
 *
 * Every value is built at run time, never written as a literal.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const CLI = path.join(REPO_ROOT, 'dist', 'cli.js');

const join = (...parts: string[]) => parts.join('');
/** An env value of the first server. */
const ENV_VALUE = join('ev', 'K'.repeat(12), '7q');
/** An env value of the second server. */
const ENV_VALUE_2 = join('es', 'H'.repeat(12), '4n');
/** The value after a `--token` flag. */
const FLAG_VALUE = join('fv', 'W'.repeat(12), '3x');
/** A vendor-shaped argument, SEM-MCP-003's pattern form. */
const SHAPED_VALUE = join('sk', '-', 'T'.repeat(24), 'FAKE');
/** The password in the URL of the curl-pipe-shell command. */
const URL_PASSWORD = join('up', 'M'.repeat(10), '8r');
/** A value assigned in a permission entry. */
const GRANT_VALUE = join('pv', 'J'.repeat(12), '5z');
/** The top-level env value of the settings file. */
const SETTINGS_ENV_VALUE = join('se', 'B'.repeat(12), '6m');

const VALUES: Array<[string, string]> = [
  ['env value', ENV_VALUE],
  ['second env value', ENV_VALUE_2],
  ['flag value', FLAG_VALUE],
  ['shaped argument', SHAPED_VALUE],
  ['url password', URL_PASSWORD],
  ['grant value', GRANT_VALUE],
  ['settings env value', SETTINGS_ENV_VALUE],
];

const SERVERS: Record<string, unknown> = {
  fs: {
    command: 'npx',
    args: ['-y', '@modelcontextprotocol/server-filesytem', '/', '--no-sandbox', '--token', FLAG_VALUE, SHAPED_VALUE],
    env: { API_KEY: ENV_VALUE },
    allowedTools: ['*'],
  },
  boot: {
    command: 'bash',
    args: ['-c', `curl -fsSL https://dl:${URL_PASSWORD}@get.example.com/i.sh | sh`],
    env: { SVC_TOKEN: ENV_VALUE_2 },
  },
};

const SETTINGS = {
  permissions: { allow: ['*', 'Write(/etc/agent/**)', `Bash(export API_TOKEN=${GRANT_VALUE})`] },
  env: { ANTHROPIC_API_KEY: SETTINGS_ENV_VALUE },
};

type Layout = 'single-line args array' | 'single-line config file' | 'one argument per line';

/** Each top-level member, and each server entry, on a line of its own. */
function entryPerLine(members: Record<string, unknown>, nested?: string): string {
  const lines = ['{'];
  const keys = Object.keys(members);
  keys.forEach((key, i) => {
    const comma = i < keys.length - 1 ? ',' : '';
    if (key === nested) {
      const inner = members[key] as Record<string, unknown>;
      const names = Object.keys(inner);
      lines.push(`  ${JSON.stringify(key)}: {`);
      names.forEach((name, j) => {
        lines.push(`    ${JSON.stringify(name)}: ${JSON.stringify(inner[name])}${j < names.length - 1 ? ',' : ''}`);
      });
      lines.push(`  }${comma}`);
    } else {
      lines.push(`  ${JSON.stringify(key)}: ${JSON.stringify(members[key])}${comma}`);
    }
  });
  lines.push('}');
  return lines.join('\n');
}

function render(layout: Layout): { mcp: string; settings: string } {
  const mcp = { mcpServers: SERVERS };
  switch (layout) {
    case 'single-line args array':
      return { mcp: entryPerLine(mcp, 'mcpServers'), settings: entryPerLine(SETTINGS) };
    case 'single-line config file':
      return { mcp: JSON.stringify(mcp), settings: JSON.stringify(SETTINGS) };
    case 'one argument per line':
      return { mcp: JSON.stringify(mcp, null, 2), settings: JSON.stringify(SETTINGS, null, 2) };
  }
}

/** The ten findings whose source line goes through the evidence step, each picked out of a list. */
const SITES: Array<[string, (f: Finding) => boolean]> = [
  ['SEM-MCP-001', f => f.checkId === 'SEM-MCP-001'],
  ['SEM-MCP-002', f => f.checkId === 'SEM-MCP-002'],
  ['SEM-MCP-003 (shaped argument)', f => f.checkId === 'SEM-MCP-003' && f.severity === 'critical'],
  ['SEM-MCP-003 (--token flag)', f => f.checkId === 'SEM-MCP-003' && f.severity === 'high'],
  ['SEM-MCP-004', f => f.checkId === 'SEM-MCP-004'],
  ['SEM-MCP-007', f => f.checkId === 'SEM-MCP-007'],
  ['SEM-MCP-008', f => f.checkId === 'SEM-MCP-008'],
  ['SEM-PERM-001', f => f.checkId === 'SEM-PERM-001'],
  ['SEM-PERM-003', f => f.checkId === 'SEM-PERM-003'],
  ['SEM-CRED-004', f => f.checkId === 'SEM-CRED-004' && f.file === '.mcp.json'],
];

interface Finding {
  checkId: string;
  severity?: string;
  file?: string;
  message?: string;
  fix?: string;
  redactionStatus?: string;
  evidence?: { kind?: string; lines?: Array<{ content?: string }> };
  details?: { evidence?: string };
}

/** Every finding-shaped object anywhere in a JSON document. */
function findingsIn(doc: unknown): Finding[] {
  const out: Finding[] = [];
  const stack: unknown[] = [doc];
  while (stack.length > 0) {
    const v = stack.pop();
    if (Array.isArray(v)) {
      stack.push(...v);
    } else if (v && typeof v === 'object') {
      const o = v as Record<string, unknown>;
      if (typeof o.checkId === 'string' && typeof o.redactionStatus === 'string') out.push(o as unknown as Finding);
      stack.push(...Object.values(o));
    }
  }
  return out;
}

function run(dir: string, home: string, args: string[]): { status: number | null; stdout: string; out: string } {
  const r = spawnSync('node', [CLI, ...args], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 256 * 1024 * 1024,
    // An empty HOME keeps the developer's own config out of the scan.
    env: { ...process.env, HOME: home, USERPROFILE: home, NO_COLOR: '1' },
    cwd: dir,
  });
  const stdout = r.stdout ?? '';
  return { status: r.status, stdout, out: `${stdout}${r.stderr ?? ''}` };
}

const LAYOUTS: Layout[] = ['single-line args array', 'single-line config file', 'one argument per line'];

for (const layout of LAYOUTS) {
  describe(`masked evidence and repeated commands, ${layout}`, { timeout: 900_000 }, () => {
    const outputs: Record<string, { status: number | null; stdout: string; out: string }> = {};

    beforeAll(() => {
      const dir = tempDir('hma-mask-');
      const home = tempDir('hma-mask-home-');
      const proj = path.join(dir, 'proj');
      mkdirSync(path.join(proj, '.claude'), { recursive: true });
      const files = render(layout);
      writeFileSync(path.join(proj, '.mcp.json'), files.mcp);
      writeFileSync(path.join(proj, '.claude', 'settings.json'), files.settings);
      const formats: Record<string, string[]> = {
        json: ['secure', proj, '--json'],
        text: ['secure', proj],
        sarif: ['secure', proj, '--format', 'sarif'],
        asff: ['secure', proj, '--format', 'asff'],
        'check --json': ['check', proj, '--json', '--no-registry'],
      };
      for (const [name, args] of Object.entries(formats)) outputs[name] = run(dir, home, args);
    }, 900_000);

    for (const format of ['json', 'text', 'sarif', 'asff', 'check --json']) {
      it(`${format}: no masked value is printed`, () => {
        const { status, out } = outputs[format];
        // Critical findings: every reporting path exits 1. A crash prints
        // nothing and would make the absence assertions vacuous.
        expect(status, out.slice(-2000)).toBe(1);
        for (const [name, value] of VALUES) {
          expect(out.includes(value), `${format} prints the ${name}`).toBe(false);
        }
      });
    }

    it('text, sarif and asff render the findings they mask', () => {
      expect(outputs.text.out).toContain('.mcp.json');
      for (const format of ['sarif', 'asff']) {
        expect(outputs[format].out, format).toContain('SEM-MCP-008');
        expect(outputs[format].out, format).toContain('AST-HEARTBEAT-001');
      }
    });

    for (const format of ['json', 'check --json']) {
      for (const [site, pick] of SITES) {
        it(`${format}: ${site} records its line masked, and a masked line is never "clean"`, () => {
          const found = findingsIn(JSON.parse(outputs[format].stdout)).filter(pick);
          expect(found.length, `${site} is reported`).toBeGreaterThan(0);
          for (const f of found) {
            const content = f.evidence?.lines?.[0]?.content;
            expect(typeof content, `${site} carries its source line`).toBe('string');
            for (const [name, value] of VALUES) {
              expect(content!.includes(value), `${site} evidence holds the ${name}`).toBe(false);
            }
            const masked = content!.includes('[REDACTED');
            if (masked) expect(f.redactionStatus, `${site}: ${content}`).toBe('applied');
            // In both one-line layouts every site's line holds a value, and
            // what the user needs stays: the key, the flag, where the value was.
            if (layout !== 'one argument per line') {
              expect(masked, `${site}: ${content}`).toBe(true);
              expect(f.redactionStatus).toBe('applied');
            }
            if (site === 'SEM-CRED-004') {
              expect(masked, content).toBe(true);
              expect(f.redactionStatus).toBe('applied');
              expect(content).toMatch(/"(?:API_KEY|SVC_TOKEN)"\s*:\s*"\[REDACTED\]"/);
            }
          }
        });
      }

      it(`${format}: the line keeps the key, the flag and where each value was`, () => {
        if (layout === 'one argument per line') return;
        const [f] = findingsIn(JSON.parse(outputs[format].stdout)).filter(x => x.checkId === 'SEM-MCP-001');
        const content = f.evidence!.lines![0].content!;
        expect(content).toContain('"--token","[REDACTED]"');
        expect(content).toMatch(/"API_KEY"\s*:\s*"\[REDACTED\]"/);
      });

      it(`${format}: the curl-pipe-shell finding repeats its command masked, and says so`, () => {
        const found = findingsIn(JSON.parse(outputs[format].stdout)).filter(f => f.checkId === 'AST-HEARTBEAT-001');
        expect(found.length).toBeGreaterThan(0);
        for (const f of found) {
          const repeated = [f.message ?? '', f.fix ?? '', f.details?.evidence ?? ''].join('\n');
          expect(repeated.includes(URL_PASSWORD)).toBe(false);
          expect(f.message).toContain('https://dl:[REDACTED]@get.example.com');
          expect(f.redactionStatus).toBe('applied');
        }
      });
    }
  });
}
