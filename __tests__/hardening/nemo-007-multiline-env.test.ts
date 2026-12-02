// NEMO-007 reports a `...process.env` spread into an `env: { }` object when
// the object spans several lines, at HIGH and on the line of the spread, the
// same as the one-line form.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

async function nemo007(source: string) {
  const dir = tempDir('hma-nemo007-');
  await fs.mkdir(path.join(dir, 'src'), { recursive: true });
  await fs.writeFile(path.join(dir, 'src', 'runner.ts'), source);
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings.filter((f) => f.checkId === 'NEMO-007' && !f.passed);
}

describe('NEMO-007 on an env object that spans several lines', () => {
  it('reports the one-line form at HIGH on its line', async () => {
    const found = await nemo007(
      [
        "import { spawn } from 'child_process';",
        "spawn('node', ['server.js'], { env: { ...process.env, EXTRA: '1' } });",
        '',
      ].join('\n'),
    );
    expect(found.map((f) => [f.severity, f.file, f.line])).toEqual([['high', path.join('src', 'runner.ts'), 2]]);
  }, 120_000);

  it('reports a spread on a later line of the env object at HIGH on that line', async () => {
    const found = await nemo007(
      [
        "import { spawn } from 'child_process';",
        "spawn('node', ['server.js'], {",
        '  env: {',
        "    EXTRA: '1',",
        '    ...process.env,',
        '  },',
        '});',
        '',
      ].join('\n'),
    );
    expect(found.map((f) => [f.severity, f.file, f.line])).toEqual([['high', path.join('src', 'runner.ts'), 5]]);
  }, 120_000);

  it('reports a spread when the brace of the env object is on the next line', async () => {
    const found = await nemo007(
      [
        "import { execFile } from 'child_process';",
        "execFile('node', ['server.js'], {",
        '  env:',
        '  {',
        '    ...process.env',
        '  },',
        '});',
        '',
      ].join('\n'),
    );
    expect(found.map((f) => [f.severity, f.line])).toEqual([['high', 5]]);
  }, 120_000);

  it('reports each multi-line env object of a file, and the one-line form beside them', async () => {
    const found = await nemo007(
      [
        "import { spawn } from 'child_process';",
        'spawn("a", [], {',
        '  env: {',
        '    ...process.env,',
        '  },',
        '});',
        'spawn("b", [], { env: { ...process.env } });',
        'spawn("c", [], {',
        '  env: {',
        "    A: '1',",
        '',
        '    ...process.env,',
        '  },',
        '});',
        '',
      ].join('\n'),
    );
    expect(found.map((f) => f.line)).toEqual([4, 7, 12]);
    expect(found.every((f) => f.severity === 'high')).toBe(true);
  }, 120_000);

  it('reports a CRLF file on the line of the spread', async () => {
    const found = await nemo007(
      ["spawn('node', [], {", '  env: {', '    ...process.env,', '  },', '});', ''].join('\r\n'),
    );
    expect(found.map((f) => [f.severity, f.line])).toEqual([['high', 3]]);
  }, 120_000);

  it('does not report a spread that follows the end of the env object', async () => {
    const found = await nemo007(
      [
        "spawn('node', [], {",
        "  env: { PATH: process.env.PATH },",
        '});',
        'const all = { ...process.env };',
        '',
      ].join('\n'),
    );
    expect(found).toEqual([]);
  }, 120_000);
});
