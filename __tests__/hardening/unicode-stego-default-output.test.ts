/**
 * #959 — the default `secure` output prints the UNICODE-STEGO-001 message's
 * `Found <types>` clause.
 *
 * The finding's `message` is `Found <types> in <file>` and reached `--json`
 * only: the text output prints the finding's name, its location and its
 * guidance. The guidance opens with the same `Found <types>` clause, and these
 * tests read it from the output a person sees, one scan for each type so no
 * finding is folded into another's `+ N more` line.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');

// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-9;]*m/g;

const CASES = [
  ['vs.js', [0xef, 0xb8, 0x80], 'critical', 'variation selectors (U+FE00-FE0F)'],
  ['e0100.js', [0xf3, 0xa0, 0x84, 0x80], 'critical', 'supplementary variation selectors or unassigned code points (U+E0100-E01FF)'],
  ['e01ff.js', [0xf3, 0xa0, 0x87, 0xbf], 'critical', 'supplementary variation selectors or unassigned code points (U+E0100-E01FF)'],
  ['zwsp.js', [0xe2, 0x80, 0x8b], 'high', 'zero-width characters (U+200B-200D)'],
  ['bom.js', [0xef, 0xbb, 0xbf], 'high', 'mid-file BOM (U+FEFF)'],
  ['rlo.js', [0xe2, 0x80, 0xae], 'critical', 'bidi overrides (U+202A-202E, U+2066-2069)'],
] as const;

function fixture(files: ReadonlyArray<readonly [string, ReadonlyArray<number>]>): string {
  const dir = tempDir('hma-stego-text-');
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  for (const [name, bytes] of files) {
    fs.writeFileSync(
      path.join(dir, name),
      Buffer.concat([Buffer.from('const x = "a'), Buffer.from(bytes), Buffer.from('b";\n')]),
    );
  }
  return dir;
}

/** The text `secure <dir>` prints with no other flag than `--static-only`. */
function secureText(dir: string): string {
  const run = spawnSync(process.execPath, [CLI, 'secure', dir, '--static-only'], {
    encoding: 'utf-8',
    timeout: 120_000,
    env: { ...process.env, HOME: tempDir('hma-home-'), NO_COLOR: '1' },
  });
  return `${run.stdout ?? ''}`.replace(ANSI, '');
}

/** The lines of the block the Findings section prints for `file`. */
function findingBlock(text: string, file: string): string[] {
  const lines = text.split('\n');
  const at = lines.findIndex((l) => l.trim() === `│ ${file}:1`);
  expect(at, `no finding block for ${file} in:\n${text}`).toBeGreaterThan(0);
  const block = [lines[at - 1]];
  for (let i = at; i < lines.length && lines[i].trim().startsWith('│'); i++) block.push(lines[i]);
  return block.map((l) => l.trim());
}

describe('UNICODE-STEGO-001 in the default `secure` output (#959)', () => {
  beforeAll(() => assertDistFresh());

  for (const [name, bytes, severity, label] of CASES) {
    it(`prints "Found ${label}" for ${name}`, async () => {
      const dir = fixture([[name, bytes]]);

      const scan = await new HardeningScanner().scan({ targetDir: dir });
      const hits = scan.findings.filter((f) => f.checkId === 'UNICODE-STEGO-001' && !f.passed);
      expect(hits.map((f) => [f.file, f.severity, f.message])).toEqual([
        [name, severity, `Found ${label} in ${name}`],
      ]);

      const block = findingBlock(secureText(dir), name);
      expect(block[0]).toBe(`│ ${severity.toUpperCase()}  Invisible Unicode Codepoints Detected`);
      // The message's clause, on the line under the location.
      expect(block[2].startsWith(`│ Found ${label}. `), block[2]).toBe(true);
      expect(block[2]).toBe(`│ ${hits[0].guidance}`);
    });
  }

  it('prints every type of a file that holds more than one, joined as the message joins them', async () => {
    const name = 'both.js';
    const dir = fixture([[name, [0xe2, 0x80, 0x8b, 0x62, 0xe2, 0x80, 0xae]]]);

    const scan = await new HardeningScanner().scan({ targetDir: dir });
    const hit = scan.findings.find((f) => f.checkId === 'UNICODE-STEGO-001' && !f.passed);
    const found = 'Found zero-width characters (U+200B-200D) and bidi overrides (U+202A-202E, U+2066-2069)';
    expect(hit?.message).toBe(`${found} in ${name}`);

    const block = findingBlock(secureText(dir), name);
    expect(block[0]).toBe('│ CRITICAL  Invisible Unicode Codepoints Detected');
    expect(block[2].startsWith(`│ ${found}. `), block[2]).toBe(true);
  });

  it('the clause the text output prints is the message without its path, for every case', async () => {
    const dir = fixture(CASES.map(([name, bytes]) => [name, bytes] as const));
    const scan = await new HardeningScanner().scan({ targetDir: dir });
    const hits = scan.findings.filter((f) => f.checkId === 'UNICODE-STEGO-001' && !f.passed);
    expect(hits.map((f) => f.file).sort()).toEqual(CASES.map(([name]) => name).sort());
    for (const f of hits) {
      const clause = f.message.slice(0, f.message.length - ` in ${f.file}`.length);
      expect(f.message, f.file).toBe(`${clause} in ${f.file}`);
      expect(f.guidance?.startsWith(`${clause}. `), f.file).toBe(true);
    }
  });
});
