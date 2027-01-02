// What `check @malicious/bad-skill` reports today when the download from npm
// fails. `@malicious/bad-skill` is the one name the built-in list of
// src/checker/check-skill.ts holds. Each cell below is one way `npm pack`
// fails, after which the run reports the name as revoked: CRITICAL RISK and
// the revocation line in text, the skill document with `risk: critical` in
// `--json`. These tests hold that output; a change to how a failed download is
// read leaves this file unchanged.
//
// The cells spawn the built CLI with `--offline`, which skips the Registry and
// the DNS lookup, and a PATH-injected `npm` stand-in that answers `pack` with
// the lines of the cell and hands every other subcommand to the real npm, so
// no run touches the network. The stand-in writes each call to a marker file:
// a cell reads from it that the stand-in served the download, and which pack
// destination the CLI gave it.
//
// The pack destination is a folder the CLI makes under TMPDIR, and the message
// of a failed download names it. So each cell names its TMPDIR:
//
//   - `t404`: a folder of that name under a tempDir(), so the destination
//     holds `404`;
//   - `plain`: the relative name `plain`, which the CLI resolves against its
//     working folder (a tempDir()). The destination is then
//     `plain/hma-check-XXXXXX` on every machine, whatever the path of the
//     machine's own temporary folder holds. The CLI draws the six characters;
//     a draw that spells `404` is run again, so a `plain` cell never holds it.

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const REVOKED_NAME = '@malicious/bad-skill';
const REVOKED_REASON = 'Skill has been revoked for security reasons';
const OFFLINE_REASON = 'DNS verification skipped (offline mode)';
const RISK_BAND = /\b(LOW|MEDIUM|HIGH|CRITICAL) RISK\b/g;

/** The relative TMPDIR of a `plain` cell. */
const PLAIN = 'plain';
/** How often a `plain` cell is run again when the CLI's own draw spells `404`. */
const DRAWS = 5;

/** npm's lines for a package it does not have. */
const E404_LINES = [
  'npm error code E404',
  'npm error 404 Not Found - GET https://registry.npmjs.org/@malicious%2fbad-skill - Not found',
  'npm error 404',
  "npm error 404  '@malicious/bad-skill@*' is not in this registry.",
  'npm error 404',
  'npm error 404 Note that you can also install from a',
  'npm error 404 tarball, folder, http url, or git url.',
];

/** The same lines as older releases of npm print them. */
const E404_ERR_LINES = E404_LINES.map((line) => line.replace(/^npm error/, 'npm ERR!'));

/** npm's lines for a refused connection. */
const REFUSED_LINES = [
  'npm error code ECONNREFUSED',
  'npm error syscall connect',
  'npm error errno ECONNREFUSED',
  'npm error FetchError: request to https://registry.npmjs.org/@malicious%2fbad-skill failed, reason: connect ECONNREFUSED 127.0.0.1:443',
  'npm error',
  'npm error If you are behind a proxy, please make sure that the',
  "npm error 'proxy' config is set properly.  See: 'npm help config'",
];

/** One line with the words `Not Found`: no code line and no status number. */
const NOT_FOUND_WORDS_LINES = ['Not Found'];

/** The archive the stand-in names, and does not write, when `pack` exits 0. */
const ABSENT_ARCHIVE = 'malicious-bad-skill-1.0.0.tgz';

/** What the stand-in does for `pack`, by the name HMA_TEST_NPM_SHIM_ANSWER gives. */
const ANSWERS = {
  e404: { stderr: E404_LINES, stdout: [] as string[], exit: 1 },
  'e404-err': { stderr: E404_ERR_LINES, stdout: [] as string[], exit: 1 },
  refused: { stderr: REFUSED_LINES, stdout: [] as string[], exit: 1 },
  'not-found-words': { stderr: NOT_FOUND_WORDS_LINES, stdout: [] as string[], exit: 1 },
  'absent-archive': { stderr: [] as string[], stdout: [ABSENT_ARCHIVE], exit: 0 },
};

type Answer = keyof typeof ANSWERS;
type Tmp = 't404' | 'plain';

interface Cell {
  /** What a test title says first. */
  what: string;
  answer: Answer;
  tmp: Tmp;
}

/** One cell for each way the message of a failed download sends the run to the lookup today. */
const CELLS: Cell[] = [
  { what: "npm's E404 lines", answer: 'e404', tmp: 'plain' },
  { what: "npm's E404 lines in the `npm ERR!` form", answer: 'e404-err', tmp: 'plain' },
  { what: 'a refused connection, TMPDIR under a folder named t404', answer: 'refused', tmp: 't404' },
  { what: 'a line with the words Not Found', answer: 'not-found-words', tmp: 'plain' },
  { what: 'an exit 0 that names an archive that is not there, TMPDIR under a folder named t404', answer: 'absent-archive', tmp: 't404' },
];

/** The `sh` text of one answer: its lines to stderr and stdout, then its exit code. */
function answerScript(name: Answer): string {
  const { stderr, stdout, exit } = ANSWERS[name];
  const heredoc = (lines: string[], redirect: string): string =>
    lines.length === 0 ? '' : `cat ${redirect}<<'HMA_STAND_IN_LINES'\n${lines.join('\n')}\nHMA_STAND_IN_LINES\n`;
  return `${name})\n${heredoc(stderr, '>&2 ')}${heredoc(stdout, '')}exit ${exit}\n;;\n`;
}

describe('check on the revoked name when the download from npm fails', () => {
  let stubDir = '';
  let markerFile = '';
  let home = '';
  let workDir = '';
  let t404Dir = '';

  beforeAll(() => {
    // This suite spawns the built CLI: a missing or stale build fails it.
    assertDistFresh();
    const found = spawnSync('sh', ['-c', 'command -v npm'], { encoding: 'utf8' });
    const realNpm = (found.stdout || '').trim();
    if (realNpm.length === 0) throw new Error('npm is not on PATH: the stand-in hands every call but `pack` to it');

    home = tempDir('hma-home-revoked-npm-failure-');
    // The working folder of every run. `plain` is the TMPDIR of a `plain` cell.
    workDir = tempDir('hma-work-revoked-npm-failure-');
    mkdirSync(join(workDir, PLAIN));
    // The TMPDIR of a `t404` cell.
    t404Dir = join(tempDir('hma-tmp-revoked-npm-failure-'), 't404');
    mkdirSync(t404Dir);

    stubDir = tempDir('hma-npm-shim-revoked-npm-failure-');
    markerFile = join(stubDir, 'invocations.log');
    writeFileSync(
      join(stubDir, 'npm'),
      `#!/bin/sh
printf '%s\\n' "$*" >> "$HMA_TEST_NPM_SHIM_MARKER"
if [ "$1" = "pack" ]; then
case "$HMA_TEST_NPM_SHIM_ANSWER" in
${(Object.keys(ANSWERS) as Answer[]).map(answerScript).join('')}esac
echo "npm stand-in: no answer is named $HMA_TEST_NPM_SHIM_ANSWER" >&2
exit 97
fi
exec ${realNpm} "$@"
`,
      { mode: 0o755 },
    );
  });

  /**
   * `check @malicious/bad-skill --offline <flag>` with the stand-in's `answer`
   * and the TMPDIR of `tmp`. Returns the run and the pack destination the CLI
   * gave the stand-in.
   */
  function runCheck(answer: Answer, tmp: Tmp, flag: '--ci' | '--json') {
    for (let draw = 0; draw < DRAWS; draw++) {
      writeFileSync(markerFile, '');
      const res = spawnSync('node', [BUILT_CLI, 'check', REVOKED_NAME, '--offline', flag], {
        cwd: workDir,
        encoding: 'utf8',
        timeout: 30_000,
        env: {
          ...process.env,
          HOME: home,
          TMPDIR: tmp === 't404' ? t404Dir : PLAIN,
          PATH: `${stubDir}${delimiter}${process.env.PATH ?? ''}`,
          HMA_TEST_NPM_SHIM_MARKER: markerFile,
          HMA_TEST_NPM_SHIM_ANSWER: answer,
        },
      });
      // Non-vacuity: the stand-in, not the real npm, answered the download,
      // once, and the CLI made the pack destination under the cell's TMPDIR.
      const calls = readFileSync(markerFile, 'utf8').split('\n').filter((line) => line.length > 0);
      const packs = calls.filter((line) => line.startsWith('pack '));
      expect(packs).toHaveLength(1);
      const asked = `pack ${REVOKED_NAME} --pack-destination `;
      expect(packs[0].startsWith(asked), packs[0]).toBe(true);
      const destination = packs[0].slice(asked.length);

      if (tmp === 't404') {
        expect(destination.startsWith(join(t404Dir, 'hma-check-')), destination).toBe(true);
        expect(destination).toContain('404');
        return { res, destination };
      }
      expect(destination).toMatch(/^plain\/hma-check-[A-Za-z0-9]{6}$/);
      if (!destination.includes('404')) return { res, destination };
    }
    throw new Error(`the CLI drew a pack destination that holds 404 in each of ${DRAWS} runs`);
  }

  it('the lines of each cell hold what the cell says of them', () => {
    const text = (name: Answer): string => [...ANSWERS[name].stderr, ...ANSWERS[name].stdout].join('\n');

    for (const name of ['e404', 'e404-err'] as const) {
      expect(text(name)).toMatch(/^npm (error|ERR!) code E404$/m);
      expect(text(name)).toContain('404 Not Found');
    }
    expect(text('e404')).not.toContain('npm ERR!');
    expect(text('e404-err')).not.toContain('npm error');

    expect(text('refused')).toMatch(/^npm error code ECONNREFUSED$/m);
    expect(text('refused')).not.toContain('E404');
    expect(text('refused')).not.toContain('404');
    expect(text('refused')).not.toContain('Not Found');

    expect(text('not-found-words')).toContain('Not Found');
    expect(text('not-found-words')).not.toContain('404');
    expect(text('not-found-words')).not.toContain('code');

    expect(ANSWERS['absent-archive'].exit).toBe(0);
    expect(text('absent-archive')).toBe(ABSENT_ARCHIVE);
    expect(text('absent-archive')).not.toContain('404');
    expect(text('absent-archive')).not.toContain('Not Found');

    expect(REVOKED_NAME).not.toContain('404');
    expect(PLAIN).not.toContain('404');
  });

  it.each(CELLS)('$what, --ci: CRITICAL RISK and the revocation, exit 1', ({ what, answer, tmp }) => {
    const { res } = runCheck(answer, tmp, '--ci');

    expect(res.status, what).toBe(1);
    const stdout = res.stdout || '';
    expect(stdout, what).toContain('CRITICAL RISK');
    expect(stdout.match(RISK_BAND), what).toEqual(['CRITICAL RISK']);
    expect(stdout, what).toContain(`Revoked: ${REVOKED_REASON}`);
    expect(stdout, what).toContain(`Revocation:\n└─ [!!] Revoked: ${REVOKED_REASON}\n`);
    expect(stdout, what).toContain('Publisher: @malicious\n├─ [-] Not verified\n└─ (DNS verification skipped - offline mode)\n');
    // The run reports the name; it does not print the block of a name npm
    // does not have, nor the error of the download.
    const all = `${stdout}${res.stderr || ''}`;
    expect(all, what).not.toContain('Package not found');
    expect(all, what).not.toContain('Verify the URL');
    expect(all, what).not.toContain('Command failed');
  });

  it.each(CELLS)('$what, --json: one document, risk critical, revoked with the reason', ({ what, answer, tmp }) => {
    const { res } = runCheck(answer, tmp, '--json');

    // stdout is one document.
    const stdout = res.stdout || '';
    const parsed = JSON.parse(stdout);
    expect(parsed.skillId, what).toBe(REVOKED_NAME);
    expect(parsed.risk, what).toBe('critical');
    expect(parsed.revocation.revoked, what).toBe(true);
    expect(parsed.revocation.reason, what).toBe(REVOKED_REASON);
    expect(parsed.publisher, what).toEqual({
      name: 'malicious',
      verified: false,
      verificationMethod: 'none',
      failureReason: OFFLINE_REASON,
    });
    // The document is the skill result, not the one of a name npm does not have.
    expect('found' in parsed, what).toBe(false);
    expect(parsed.coverage, what).toBeUndefined();
    expect(parsed.error, what).toBeUndefined();
    expect(res.stderr || '', what).not.toContain('Command failed');
    // The exit code is the one the text run has.
    expect(res.status, what).toBe(1);
  });

  // CONTROL. The refused connection of the cell above, with a TMPDIR that
  // holds no `404`: the message of the failed download holds neither `404` nor
  // `Not Found`. The two tests below hold what this run gives today: the error
  // of the download and exit 2. This is the one cell of this file a later
  // change may move, and only toward the CRITICAL report the cells above hold.
  describe('control: a refused connection, TMPDIR without 404', () => {
    const downloadError = (destination: string): string =>
      `Error: Command failed: npm pack ${REVOKED_NAME} --pack-destination ${destination}\\n${REFUSED_LINES.join('\\n')}\\n\n`;

    it('--ci: the error of the download, exit 2', () => {
      const { res, destination } = runCheck('refused', 'plain', '--ci');

      expect(destination).not.toContain('404');
      expect(res.status).toBe(2);
      expect(res.stdout || '').toBe('');
      expect(res.stderr || '').toContain(downloadError(destination));
      expect(res.stderr || '').not.toMatch(RISK_BAND);
      expect(res.stderr || '').not.toContain(REVOKED_REASON);
    });

    it('--json: the error of the download, no document, exit 2', () => {
      const { res, destination } = runCheck('refused', 'plain', '--json');

      expect(destination).not.toContain('404');
      expect(res.status).toBe(2);
      expect(res.stdout || '').toBe('');
      expect(res.stderr || '').toContain(downloadError(destination));
      expect(res.stderr || '').not.toMatch(RISK_BAND);
      expect(res.stderr || '').not.toContain(REVOKED_REASON);
    });
  });
});
