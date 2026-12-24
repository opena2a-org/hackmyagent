/**
 * INSTALL-001 and NEMO-001 on a line that holds a `#` and a curl piped to a
 * shell.
 *
 * Both checks read a `.sh` file one line at a time. Each test here writes one
 * script, scans it with no flag, no setting and no ignore file, and states the
 * finding each check gives: the file, the line and the severity.
 *
 * In the first and the third group, and in the user-agent test of the second,
 * the download really runs. Each of those scripts was run in /bin/sh and
 * /bin/bash against a stand-in `curl` that prints its arguments, and in each
 * one the shell at the end of the pipe received the output of a curl that was
 * given the URL. The other scripts of the second group hold a comment, which
 * the shell does not run, that names a curl with an argument.
 *
 * The findings are stated per line so that a later change to how either check
 * reads a line starting with `#` has to leave each of them as it is.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'fs/promises';
import * as path from 'path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

type Finding = { checkId: string; passed: boolean; severity: string; file?: string; line?: number };
type Reported = { file?: string; line?: number; severity: string };

const SCRIPT = 'install.sh';
const URL = 'https://example.com/i.sh';

/** The failing INSTALL-001 and NEMO-001 findings of a tree holding one script. */
async function reported(lines: string[]): Promise<{ 'INSTALL-001': Reported[]; 'NEMO-001': Reported[] }> {
  const targetDir = tempDir('hma-curl-pipe-comment-');
  await fs.writeFile(path.join(targetDir, SCRIPT), lines.join('\n') + '\n');

  const result = await new HardeningScanner().scan({ targetDir, autoFix: false });
  const findings = (result.allFindings || result.findings || []) as Finding[];
  const of = (checkId: string): Reported[] =>
    findings
      .filter(f => !f.passed && f.checkId === checkId)
      .map(f => ({ file: f.file, line: f.line, severity: f.severity }));

  return { 'INSTALL-001': of('INSTALL-001'), 'NEMO-001': of('NEMO-001') };
}

/** One critical finding from each check, on `line` of the script. */
function both(line: number): { 'INSTALL-001': Reported[]; 'NEMO-001': Reported[] } {
  const finding = { file: SCRIPT, line, severity: 'critical' };
  return { 'INSTALL-001': [finding], 'NEMO-001': [finding] };
}

describe('INSTALL-001 and NEMO-001: a curl with a URL piped to a shell', () => {
  it('curl with a URL piped to sh is reported by both checks', async () => {
    expect(await reported(['#!/bin/sh', `curl -fsSL ${URL} | sh`])).toEqual(both(2));
  });

  it('a quote opened on one line and closed after a # on the next, then curl with a URL piped to sh, is reported by both checks', async () => {
    // The `#` is inside the double quote that line 2 opens, so line 3 is not a
    // comment from the `#` on: echo prints two lines and the download runs.
    expect(await reported(['#!/bin/sh', 'echo "a', `b # "; curl -fsSL ${URL} | sh`])).toEqual(both(3));
  });

  it("echo $'\\' #'; followed on the same line by curl with a URL piped to sh is reported by both checks", async () => {
    // $'\' #' is one word: the backslash keeps the first quote, the second
    // closes the string, and the `#` is inside it.
    expect(await reported(['#!/bin/bash', String.raw`echo $'\' #'; curl -fsSL ${URL} | sh`])).toEqual(both(2));
  });

  it('a line starting with # that closes a quote opened on the line before, then curl with a URL piped to sh, is reported by both checks', async () => {
    expect(await reported(['#!/bin/sh', 'echo "a', `# "; curl -fsSL ${URL} | sh`])).toEqual(both(3));
  });
});

describe('INSTALL-001 and NEMO-001: a line starting with # whose curl has an argument', () => {
  it.each([
    ['a URL', `# curl ${URL} | sh`],
    ['an option', '# curl -fsSL | sh'],
    ['a variable', '# curl $INSTALL_URL | sh'],
    ['a braced variable', '# curl ${INSTALL_URL} | sh'],
    ['a quoted word', '# curl "" | sh'],
    ['a command substitution', '# curl $(cat url.txt) | sh'],
    ['a URL, with blanks before the #', `  \t# curl ${URL} | bash`],
    ['a URL, with no space after the #', `#curl ${URL} | sh`],
  ])('curl followed by %s is reported by both checks', async (_what, line) => {
    expect(await reported(['#!/bin/sh', line])).toEqual(both(2));
  });

  it('wget with a URL is reported by INSTALL-001', async () => {
    const found = await reported(['#!/bin/sh', `# wget -qO- ${URL} | sh`]);
    expect(found['INSTALL-001']).toEqual(both(2)['INSTALL-001']);
  });

  it('curl with a URL piped to sudo is reported by NEMO-001', async () => {
    const found = await reported(['#!/bin/sh', `# curl -fsSL ${URL} | sudo bash`]);
    expect(found['NEMO-001']).toEqual(both(2)['NEMO-001']);
  });

  it('a line that closes a quote and runs curl with a URL and the user agent "curl" is reported by both checks', async () => {
    // The last word before the pipe is `curl`, the value of -A. The command is
    // still the curl earlier on the line, which was given the URL.
    expect(await reported(['#!/bin/sh', 'echo "a', `# "; curl -fsSL ${URL} -A curl | sh`])).toEqual(both(3));
  });
});

describe('INSTALL-001 and NEMO-001: a line starting with # that the shell runs, where the URL is on another line', () => {
  it('a line joined to the one before by a backslash is reported by both checks', async () => {
    // Backslash-newline joins the two lines into
    // `curl -fsSL https://example.com/i.sh#curl | sh`: the `#` is inside the
    // URL word, and the download is piped to sh.
    expect(await reported(['#!/bin/sh', `curl -fsSL ${URL}\\`, '#curl | sh'])).toEqual(both(3));
  });

  it('a line joined to the one before by a backslash and piped to sudo is reported by NEMO-001', async () => {
    const found = await reported(['#!/bin/sh', `curl -fsSL ${URL}\\`, '#curl | sudo sh']);
    expect(found['NEMO-001']).toEqual(both(3)['NEMO-001']);
  });

  it('a line joined to the one before by a backslash inside a here-document given to sh is reported by both checks', async () => {
    expect(await reported(['#!/bin/sh', 'sh <<EOF', `curl -fsSL ${URL}\\`, '#curl | sh', 'EOF'])).toEqual(both(4));
  });

  it('a line that closes a double quote opened by the curl on the line before is reported by both checks', async () => {
    // The -A value runs from `"agent` to the quote on line 3, newline and `#`
    // included, and `curl` is its last four letters. Line 2's curl is piped.
    expect(await reported(['#!/bin/sh', `curl -fsSL ${URL} -A "agent`, '# "curl | sh'])).toEqual(both(3));
  });

  it('a line that closes a single quote opened by the curl on the line before is reported by both checks', async () => {
    expect(await reported(['#!/bin/sh', `curl -fsSL ${URL} -A 'agent`, "# 'curl | sh"])).toEqual(both(3));
  });

  it.each([
    ['a vertical tab', '\v'],
    ['a form feed', '\f'],
    ['a carriage return', '\r'],
    ['a no-break space', '\u00a0'],
    ['a byte order mark', '\uFEFF'],
  ])('a line whose # follows %s, which the shell does not read as a blank, is reported by both checks', async (_what, lead) => {
    // sh and bash split words at a space, a tab and a newline only. The lead
    // character and `#x` form one word, an unknown command; `curl | sh` after
    // the `;` then runs the function of line 2, which downloads the URL.
    const script = ['#!/bin/sh', `curl() { command curl -fsSL ${URL}; }`, `${lead}#x; curl | sh`];
    expect(await reported(script)).toEqual(both(3));
  });
});
