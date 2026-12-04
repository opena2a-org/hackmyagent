/**
 * `fix-all` fails a tree whose only credential sits in `src/agent.py`, for
 * every vendor shape `secure` reports there (#504).
 *
 * Before this change the Credential Protection plugin read source files with a
 * ten-vendor catalog, so a GitHub OAuth, server or user token, a GitHub
 * fine-grained token, a Hugging Face, GitLab or npm token, or an OpenAI key
 * with a 32 to 47 character body in `src/agent.py` made `secure --ci` exit 1
 * and `fix-all` exit 0 on the same tree. Each shape below was measured that way
 * on the commit before this one.
 *
 * Keys are synthesized at run time from a mixed-case alphanumeric alphabet, so
 * no credential-shaped literal is committed and no body can carry a placeholder
 * word. The random bytes are drawn from a printed seed.
 *
 * The plugin-level block runs without a build. The CLI block spawns both
 * commands, because "the two agree" is a statement about two exit codes.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { CredVaultPlugin } from '../../src/plugins/credvault';

beforeAll(assertDistFreshIfPresent);

const CLI_PATH = resolve(__dirname, '../../dist/cli.js');
const ARTIFACT = join('src', 'agent.py');

const SEED = randomBytes(8).toString('hex');
// eslint-disable-next-line no-console
console.log(`fix-all-source-credential-shapes seed: ${SEED}`);

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';

/** `n` characters from the alphabet, deterministic in the seed and `tag`. */
function body(tag: string, n: number): string {
  let out = '';
  let block = 0;
  while (out.length < n) {
    const bytes = createHash('sha256').update(`${SEED}:${tag}:${block++}`).digest();
    for (const b of bytes) {
      if (out.length >= n) break;
      out += ALPHABET[b % ALPHABET.length];
    }
  }
  // At least one upper, one lower and one digit, whatever the draw.
  return `Aa2${out.slice(3)}`;
}

/**
 * The shapes `fix-all` did not report in source before this change, while
 * `secure --ci` failed the same tree. Prefixes are joined at run time.
 */
const SHAPES: ReadonlyArray<{ name: string; key: () => string }> = [
  { name: 'GitHub OAuth token', key: () => ['gh', 'o_'].join('') + body('gho', 36) },
  { name: 'GitHub app token', key: () => ['gh', 's_'].join('') + body('ghs', 36) },
  { name: 'GitHub user-to-server token', key: () => ['gh', 'u_'].join('') + body('ghu', 36) },
  {
    name: 'GitHub fine-grained token',
    key: () => ['github', '_pat_'].join('') + body('ghpat', 82),
  },
  { name: 'Hugging Face token', key: () => ['h', 'f_'].join('') + body('hf', 34) },
  { name: 'GitLab personal access token', key: () => ['gl', 'pat-'].join('') + body('glpat', 20) },
  { name: 'npm access token', key: () => ['np', 'm_'].join('') + body('npm', 36) },
  { name: 'OpenAI key, 36 character body', key: () => ['s', 'k-'].join('') + body('sk36', 36) },
];

function treeWithKey(key: string): string {
  const dir = tempDir('hma-504-');
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(
    join(dir, ARTIFACT),
    ['import os', '', `API_KEY = "${key}"`, '', 'def headers():', '    return {"authorization": API_KEY}', ''].join('\n'),
    'utf-8',
  );
  return dir;
}

describe('#504: the Credential Protection plugin reports every registry vendor shape in source', () => {
  for (const shape of SHAPES) {
    it(`#504 reports a ${shape.name} in src/agent.py as CRITICAL, not auto-fixable`, async () => {
      const dir = treeWithKey(shape.key());
      const plugin = new CredVaultPlugin();
      await plugin.init();
      const findings = (await plugin.scan(dir)).filter((f) => f.filePath === ARTIFACT);

      expect(findings.length, `seed ${SEED}: no finding for ${shape.name}`).toBe(1);
      expect(findings[0].id).toBe('CRED-005');
      expect(findings[0].severity).toBe('critical');
      expect(findings[0].line).toBe(3);
      expect(findings[0].autoFixable).toBe(false);
    });
  }

  it('#504 a word that ends in the OpenAI head is not read as a key', async () => {
    // The registry's OpenAI head is two letters and a hyphen; anchored on the
    // left, it does not fire inside an ordinary hyphenated identifier.
    const dir = tempDir('hma-504-clean-');
    mkdirSync(join(dir, 'src'), { recursive: true });
    writeFileSync(
      join(dir, ARTIFACT),
      [
        `QUEUE = "${['ta', 'sk-'].join('')}assignment-pipeline-default-route"`,
        `LEVEL = "${['ri', 'sk-'].join('')}assessment-pipeline-config"`,
        '',
      ].join('\n'),
      'utf-8',
    );
    const plugin = new CredVaultPlugin();
    await plugin.init();
    expect(await plugin.scan(dir)).toEqual([]);
  });
});

function runCli(args: string[]): { status: number | null; out: string } {
  const r = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf-8',
    timeout: 120_000,
    env: { ...process.env, HOME: tempDir('hma-504-home-'), NODE_OPTIONS: '', NO_COLOR: '1' },
  });
  return { status: r.status, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
}

describe('#504: fix-all fails the tree secure --ci fails', () => {
  it('#504 dist/cli.js exists', () => {
    expect(existsSync(CLI_PATH)).toBe(true);
  });

  it('#504 a Hugging Face token in src/agent.py: secure --ci exits 1 and fix-all exits non-zero', () => {
    if (!existsSync(CLI_PATH)) return;
    const shape = SHAPES.find((s) => s.name === 'Hugging Face token')!;
    const dir = treeWithKey(shape.key());
    const before = readFileSync(join(dir, ARTIFACT), 'utf-8');

    const secure = runCli(['secure', dir, '--ci', '--no-machine-posture']);
    expect(secure.status, `seed ${SEED}: secure --ci must fail this tree\n${secure.out.slice(-800)}`).toBe(1);

    const fixAll = runCli(['fix-all', dir]);
    expect(
      fixAll.status,
      `seed ${SEED}: secure --ci exited 1, fix-all exited ${fixAll.status}\n${fixAll.out.slice(-800)}`,
    ).toBe(1);
    expect(fixAll.out).toContain('CRED-005');
    expect(fixAll.out).toContain('src/agent.py');

    // Reported, not rewritten: fix-all leaves source files as they are.
    expect(readFileSync(join(dir, ARTIFACT), 'utf-8')).toBe(before);
  });
});
