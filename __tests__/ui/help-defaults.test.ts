// #505 — help states a default once.
//
// Measured before the change: `fix-all --help` printed
//   directory  Agent directory to scan (default: current directory) (default: "")
// and eleven more lines across ten commands carried the description's own
// statement of the default followed by Commander's.

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { Argument, Option } from 'commander';
import { statesOwnDefault, withoutRepeatedDefault } from '../../src/ui/help-defaults';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

describe('withoutRepeatedDefault', () => {
  it('recognises a default stated in the description', () => {
    expect(statesOwnDefault('Directory to scan (defaults to current directory)')).toBe(true);
    expect(statesOwnDefault('Agent directory to scan (default: current directory)')).toBe(true);
    expect(statesOwnDefault('CAAT scan depth: quick, standard (default), deep')).toBe(false);
    expect(statesOwnDefault('Output format: text, json')).toBe(false);
    expect(statesOwnDefault(undefined)).toBe(false);
  });

  it('leaves an entry whose description names no default untouched', () => {
    const option = new Option('--iterations <n>', 'How many rounds').default('5');
    expect(withoutRepeatedDefault(option)).toBe(option);
  });

  it('returns a copy without the default value and never changes the original', () => {
    const argument = new Argument('[directory]', 'Directory to scan (defaults to current directory)').default('.');
    const shown = withoutRepeatedDefault(argument);
    expect(shown).not.toBe(argument);
    expect(shown.defaultValue).toBeUndefined();
    expect(shown.description).toBe(argument.description);
    expect(shown.name()).toBe('directory');
    // Parsing reads the original, so its default must survive.
    expect(argument.defaultValue).toBe('.');
  });
});

describe('every command\'s --help (spawn)', () => {
  beforeAll(assertDistFresh);

  // Every `.command('<name>'` in the CLI source, so a command added later is
  // covered without being listed here.
  const names = [...new Set(
    [...readFileSync(join(__dirname, '..', '..', 'src', 'cli.ts'), 'utf8').matchAll(/^\s*\.command\('([a-z0-9-]+)/gm)]
      .map((m) => m[1]),
  )];

  function help(name: string): string {
    const res = spawnSync('node', [CLI, name, '--help'], {
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off' },
    });
    return `${res.stdout}${res.stderr}`.replace(/\s+/g, ' ');
  }

  it('states no default twice on one entry', () => {
    expect(names.length).toBeGreaterThan(20);
    const doubled: string[] = [];
    for (const name of names) {
      for (const m of help(name).matchAll(/\(defaults?[ :][^)]*\)\s*\(default: [^)]*\)/g)) {
        doubled.push(`${name}: ${m[0]}`);
      }
    }
    expect(doubled).toEqual([]);
  }, 240_000);

  it('still prints the default Commander adds where the description names none', () => {
    // Non-vacuity: the override must not remove every `(default: …)`.
    expect(help('red-team')).toContain('(default: "5")');
  }, 60_000);

  it('keeps each default it stopped repeating, in the description\'s words', () => {
    expect(help('fix-all')).toContain('Agent directory to scan (default: current directory)');
    expect(help('rollback')).toContain('Directory to rollback (defaults to current directory)');
    const secure = help('secure');
    expect(secure).toContain('Directory to scan (defaults to current directory)');
    expect(secure).toContain('(default: the REGISTRY_URL environment variable, else https://api.oa2a.org)');
  }, 120_000);

  it('a directory argument left out still resolves to its default', () => {
    // The default value itself is untouched: `rollback` with no argument
    // works on the current directory, as `rollback .` does.
    const cwd = realpathSync(tempDir('hma-505-help-'));
    const res = spawnSync('node', [CLI, 'rollback'], {
      cwd,
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-505-help-home-') },
    });
    expect(res.stdout).toContain(`Rolling back changes in ${cwd}`);
  }, 60_000);
});
