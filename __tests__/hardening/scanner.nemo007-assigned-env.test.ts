/**
 * NEMO-007 reports a spread of process.env that is bound to a variable and
 * then handed to a subprocess as its env option, the same as the inline form.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'fs/promises';
import * as path from 'path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

const INLINE = `import { spawn } from 'node:child_process';
spawn('node', ['server.js'], { env: { ...process.env, EXTRA: '1' } });
`;

const ASSIGNED = `import { spawn } from 'node:child_process';
const env = { ...process.env };
spawn('node', ['server.js'], { env });
`;

const NAMED = `import { spawn } from 'node:child_process';
const extra = { EXTRA: '1' };
const childEnv = { ...process.env, ...extra };
spawn('node', ['server.js'], { cwd: '.', env: childEnv });
`;

const MULTILINE = `import { spawn } from 'node:child_process';
export function run(extra) {
  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    ...extra,
  };
  return spawn('node', ['server.js'], {
    stdio: 'inherit',
    env,
  });
}
const env = {
  ...process.env,
};
spawn('node', ['a.js'], {
  env: childEnv,
});
`;

// An allowlisted environment, a spread of something other than process.env,
// and a bound spread that is never handed over as env.
const UNRELATED = `import { spawn } from 'node:child_process';
const env = { PATH: process.env.PATH };
spawn('node', ['server.js'], { env });
const base = { ...defaults };
spawn('node', ['b.js'], { env: base });
const snapshot = { ...process.env };
console.log(Object.keys(snapshot).length);
spawn('node', ['c.js'], { env: snapshotFiltered });
`;

async function nemo007(files: Record<string, string>) {
  const dir = tempDir('hma-nemo007-assigned-');
  await fs.mkdir(path.join(dir, 'src'), { recursive: true });
  for (const [name, body] of Object.entries(files)) {
    await fs.writeFile(path.join(dir, 'src', name), body);
  }
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings
    .filter((f) => f.checkId === 'NEMO-007' && !f.passed)
    .map((f) => `${f.file}:${f.line}`)
    .sort();
}

describe('NEMO-007 process.env spread bound to a variable', () => {
  it('reports the inline spread', async () => {
    expect(await nemo007({ 'inline.mjs': INLINE })).toEqual([path.join('src', 'inline.mjs') + ':2']);
  });

  it('reports a spread bound to env and passed as the shorthand { env }', async () => {
    expect(await nemo007({ 'assigned.mjs': ASSIGNED })).toEqual([path.join('src', 'assigned.mjs') + ':3']);
  });

  it('reports a spread bound to another name and passed as env: name', async () => {
    expect(await nemo007({ 'named.mjs': NAMED })).toEqual([path.join('src', 'named.mjs') + ':4']);
  });

  it('reports bindings that span lines, with a type annotation, and multi-line options', async () => {
    expect(await nemo007({ 'multi.ts': MULTILINE })).toEqual(
      [path.join('src', 'multi.ts') + ':16', path.join('src', 'multi.ts') + ':9'].sort(),
    );
  });

  it('reports each of the three files once, together', async () => {
    expect(await nemo007({ 'inline.mjs': INLINE, 'assigned.mjs': ASSIGNED, 'named.mjs': NAMED })).toEqual(
      [
        path.join('src', 'assigned.mjs') + ':3',
        path.join('src', 'inline.mjs') + ':2',
        path.join('src', 'named.mjs') + ':4',
      ].sort(),
    );
  });

  it('adds no finding for an allowlist, another spread, or a binding never passed as env', async () => {
    expect(await nemo007({ 'unrelated.mjs': UNRELATED })).toEqual([]);
  });
});
