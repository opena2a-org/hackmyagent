/**
 * #984: the release checklist bumps the Homebrew formula after the publish.
 *
 * §8 of docs/testing/release-smoke.md is a shell block an operator pastes. This
 * file runs that block as written, against a throwaway tap, with `npm` and
 * `curl` replaced by stubs on PATH and the tap's clone URL pointed at a local
 * repository, so nothing here reaches the network. The tap's real
 * test/formula_test.sh needs npm; the throwaway tap carries a stand-in that
 * prints a marker and exits with the status the case sets.
 */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

const DOC = readFileSync(path.resolve(__dirname, '..', '..', 'docs', 'testing', 'release-smoke.md'), 'utf8');
const TAP_URL = 'https://github.com/opena2a-org/homebrew-tap.git';
const VERSION = '9.8.7';
const TARBALL_URL = `https://registry.npmjs.org/hackmyagent/-/hackmyagent-${VERSION}.tgz`;
const TARBALL = 'stand-in tarball bytes\n';
const OLD_FORMULA = `class Hackmyagent < Formula
  desc "Security scanner"
  homepage "https://github.com/opena2a-org/hackmyagent"
  url "https://registry.npmjs.org/hackmyagent/-/hackmyagent-9.8.6.tgz"
  sha256 "${'0'.repeat(64)}"
  license "Apache-2.0"
end
`;

function section(): string {
  const start = DOC.search(/^## 8\. After the publish/m);
  expect(start, 'the checklist has a §8 that runs after the publish').toBeGreaterThan(-1);
  const rest = DOC.slice(start);
  const next = rest.slice(1).search(/^## /m);
  return next === -1 ? rest : rest.slice(0, next + 1);
}

function bumpBlock(): string {
  const block = /```bash\n([\s\S]*?)```/.exec(section());
  expect(block, '§8 carries a shell block').not.toBeNull();
  return block![1];
}

function executable(file: string, body: string): void {
  writeFileSync(file, `#!/bin/sh\n${body}`);
  chmodSync(file, 0o755);
}

function runBump(opts: { npmLatest: string; tapTestExit?: number }) {
  const root = tempDir('hma-homebrew-bump-');
  const tap = path.join(root, 'tap');
  const bin = path.join(root, 'bin');
  const checkout = path.join(root, 'checkout');
  const tmp = path.join(root, 'tmp');
  for (const dir of [path.join(tap, 'Formula'), path.join(tap, 'test'), bin, checkout, tmp]) {
    mkdirSync(dir, { recursive: true });
  }

  writeFileSync(path.join(checkout, 'package.json'), JSON.stringify({ name: 'hackmyagent', version: VERSION }));
  writeFileSync(path.join(tap, 'Formula', 'hackmyagent.rb'), OLD_FORMULA);
  writeFileSync(path.join(tap, 'test', 'formula_test.sh'), `echo TAP-TEST-RAN\nexit ${opts.tapTestExit ?? 0}\n`);
  initThrowawayRepo(tap);
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', tap, ...args], { encoding: 'utf8', env: gitFreeEnv() });
    expect(r.status, r.stderr).toBe(0);
  };
  git('add', '.');
  git('commit', '-q', '-m', 'tap');

  writeFileSync(path.join(root, 'tarball'), TARBALL);
  executable(path.join(bin, 'npm'), `[ "$*" = "view hackmyagent version" ] || exit 64\necho ${opts.npmLatest}\n`);
  // curl -fsSL -o <file> <url>
  executable(path.join(bin, 'curl'), `[ "$4" = "${TARBALL_URL}" ] || exit 22\ncp "${root}/tarball" "$3"\n`);

  const run = spawnSync('bash', ['-c', `${bumpBlock()}\nstatus=$?\necho "TAP=$TAP"\nexit $status\n`], {
    cwd: checkout,
    encoding: 'utf8',
    env: {
      ...gitFreeEnv(),
      PATH: `${bin}${path.delimiter}${process.env.PATH}`,
      TMPDIR: tmp,
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: `url.${tap}.insteadOf`,
      GIT_CONFIG_VALUE_0: TAP_URL,
    },
  });
  const clone = /^TAP=(.+)$/m.exec(run.stdout)?.[1] ?? '';
  expect(clone, run.stderr).not.toBe('');
  return { status: run.status, stdout: run.stdout, stderr: run.stderr, clone };
}

describe('release checklist §8: the Homebrew formula follows the publish', () => {
  it('writes the published tarball url and its SHA-256, changes nothing else, and runs the tap test', () => {
    const r = runBump({ npmLatest: VERSION });
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain('TAP-TEST-RAN');

    const sha256 = createHash('sha256').update(TARBALL).digest('hex');
    expect(readFileSync(path.join(r.clone, 'Formula', 'hackmyagent.rb'), 'utf8')).toBe(
      OLD_FORMULA.replace(/url ".*"/, `url "${TARBALL_URL}"`).replace(/sha256 ".*"/, `sha256 "${sha256}"`),
    );
    const status = spawnSync('git', ['-C', r.clone, 'status', '--porcelain'], { encoding: 'utf8', env: gitFreeEnv() });
    expect(status.stdout).toBe(' M Formula/hackmyagent.rb\n');
  });

  it('stops before it clones the tap when npm serves another version', () => {
    const r = runBump({ npmLatest: '9.8.6' });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain(`STOP: npm serves 9.8.6, this checkout is ${VERSION}`);
    expect(r.stdout).not.toContain('TAP-TEST-RAN');
    expect(existsSync(r.clone)).toBe(false);
  });

  it('ends with the status of the tap test when that test fails', () => {
    const r = runBump({ npmLatest: VERSION, tapTestExit: 1 });
    expect(r.stdout).toContain('TAP-TEST-RAN');
    expect(r.status).toBe(1);
  });
});
