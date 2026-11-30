/**
 * #1151 — `secure` walks a directory target under its on-disk spelling.
 *
 * On a case-insensitive or normalization-insensitive filesystem a directory
 * typed in another letter case or Unicode form named the same files, but the
 * scan compared every file's `realpath.native` with the root as typed, found
 * each one outside the tree and read none: score and exit code of an empty
 * tree. `onDiskSpelling` returns the `realpathSync.native` path when it
 * differs from the typed spelling, and the path as typed otherwise.
 *
 * The unit tests inject the two resolvers, so they hold on any filesystem.
 * The CLI test spawns `secure` on a differently-cased and a differently
 * normalized spelling: where that spelling names the fixture (a
 * case-insensitive or normalization-insensitive filesystem) it must read the
 * same files and give the same score and exit code as the on-disk spelling;
 * where it names nothing (a filesystem that tells spellings apart) it is a
 * target that does not exist, exit 2.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { onDiskSpelling } from '../../src/hardening/on-disk-spelling';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

describe('onDiskSpelling', () => {
  it('returns the on-disk spelling when the typed letter case differs', () => {
    const got = onDiskSpelling('/work/agentproj', {
      typed: () => '/work/agentproj',
      native: () => '/work/AgentProj',
    });
    expect(got).toBe('/work/AgentProj');
  });

  it('returns the on-disk spelling when the typed Unicode form differs', () => {
    const nfd = '/work/cafe\u0301';
    const nfc = '/work/caf\u00e9';
    expect(nfd).not.toBe(nfc);
    const got = onDiskSpelling(nfd, { typed: () => nfd, native: () => nfc });
    expect(got).toBe(nfc);
  });

  it('keeps the path as typed when its spelling is the on-disk one, a linked prefix included', () => {
    const got = onDiskSpelling('/tmp/proj', {
      typed: () => '/private/tmp/proj',
      native: () => '/private/tmp/proj',
    });
    expect(got).toBe('/tmp/proj');
  });

  it('keeps the path as typed when it cannot be resolved', () => {
    const got = onDiskSpelling('/work/proj', {
      typed: () => { throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); },
      native: () => '/work/proj',
    });
    expect(got).toBe('/work/proj');
  });

  it('keeps an on-disk spelling and a link to it as typed on the real filesystem', () => {
    const root = tempDir('hma-spelling-');
    const dir = path.join(root, 'Proj');
    fs.mkdirSync(dir);
    const link = path.join(root, 'link');
    fs.symlinkSync(dir, link, 'dir');
    const fns = { typed: (p: string) => fs.realpathSync(p), native: (p: string) => fs.realpathSync.native(p) };
    expect(onDiskSpelling(dir, fns)).toBe(dir);
    expect(onDiskSpelling(link, fns)).toBe(link);
  });
});

describe('secure on another spelling of the target directory', { timeout: 600_000 }, () => {
  const KEY = 'sk-' + 'proj-' + 'u3Hc8Qw1Ze6Rt0Yb5Nm2Kx7Lp4Vd9Gs1Ja6Fe3Wq';

  function run(target: string, home: string) {
    const r = spawnSync(process.execPath, [CLI, 'secure', target, '--json', '--ci', '--no-machine-posture'], {
      encoding: 'utf8',
      timeout: 240_000,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
    });
    const out = r.stdout ?? '';
    const doc = JSON.parse(out.slice(out.indexOf('{')));
    return { status: r.status, doc };
  }

  function failing(doc: any): string[] {
    return (doc.findings ?? [])
      .filter((f: any) => !f.passed)
      .map((f: any) => `${f.checkId}:${f.file ?? ''}`)
      .sort();
  }

  function fixture(): string {
    const root = tempDir('hma-spelling-cli-');
    const dir = path.join(root, 'AgentProj\u00e9');
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, '.env'), `OPENAI_API_KEY=${KEY}\n`);
    fs.writeFileSync(
      path.join(dir, 'mcp.json'),
      JSON.stringify({ mcpServers: { x: { command: 'npx', args: ['-y', 'some-server'] } } }),
    );
    fs.writeFileSync(path.join(dir, 'CLAUDE.md'), 'You are a helpful agent.\n');
    return dir;
  }

  const spellings: Array<[string, (dir: string) => string]> = [
    ['letter case', (dir) => path.join(path.dirname(dir), path.basename(dir).toLowerCase())],
    ['Unicode normalization', (dir) => path.join(path.dirname(dir), path.basename(dir).normalize('NFD'))],
  ];

  for (const [label, respell] of spellings) {
    it(`a different ${label} reads the same files and gives the same score and exit code`, () => {
      const dir = fixture();
      const other = respell(dir);
      expect(other).not.toBe(dir);
      const home = tempDir('hma-home-');

      const onDisk = run(dir, home);
      expect(onDisk.status).toBe(1);
      expect(onDisk.doc.coverage.filesExamined).toBeGreaterThan(0);

      const respelled = run(other, home);
      if (fs.existsSync(other)) {
        expect(respelled.status).toBe(onDisk.status);
        expect(respelled.doc.score).toBe(onDisk.doc.score);
        expect(respelled.doc.coverage.filesExamined).toBe(onDisk.doc.coverage.filesExamined);
        expect(failing(respelled.doc)).toEqual(failing(onDisk.doc));
      } else {
        expect(respelled.status).toBe(2);
        expect(respelled.doc.measured).toBe(false);
      }
    });
  }
});
