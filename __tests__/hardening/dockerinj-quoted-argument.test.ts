/**
 * DOCKERINJ-001 — the `docker exec` lines the check reports today, one line
 * shape a test.
 *
 * `checkDockerInjection` (`src/hardening/scanner.ts`) reports a shell script at
 * HIGH on its first line that holds `docker exec` and a `$NAME` or `${NAME}`.
 * Every test here scans one script through `HardeningScanner.scan()`, as a
 * person runs it with no flag, no setting and no ignore file, and asserts the
 * whole finding: the check, the severity, the file and the line.
 *
 * Each line differs from `docker exec "$CONTAINER" ls` in one way where the
 * shape allows it: where the variable sits, what shares its quotes, what else
 * the line carries, or what the lines around it make of it. A test that fails
 * then names the one shape whose finding moved.
 */
import { describe, it, expect } from 'vitest';
import { HardeningScanner } from '../../src/hardening/scanner';
import * as fs from 'fs/promises';
import * as path from 'path';
import { tempDir } from '../helpers/temp-dir';

type Finding = { checkId: string; passed: boolean; severity?: string; file?: string; line?: number };
type Reported = { checkId: string; severity?: string; file?: string; line?: number };

const SCRIPT = 'deploy.sh';

/** The DOCKERINJ-001 findings of a directory whose only file is `content`. */
async function scanScript(content: string): Promise<Reported[]> {
  const targetDir = tempDir('dockerinj-quoted-');
  await fs.writeFile(path.join(targetDir, SCRIPT), content);
  const result = await new HardeningScanner().scan({ targetDir, autoFix: false });
  const findings = (result.allFindings || result.findings || []) as Finding[];
  return findings
    .filter(f => !f.passed && f.checkId === 'DOCKERINJ-001')
    .map(f => ({ checkId: f.checkId, severity: f.severity, file: f.file, line: f.line }));
}

/** One HIGH finding, on `line` of the script. */
function highOnLine(line: number): Reported[] {
  return [{ checkId: 'DOCKERINJ-001', severity: 'high', file: SCRIPT, line }];
}

/** `line` is line 2 of the script, after the shebang, and is the line reported. */
async function expectReported(line: string): Promise<void> {
  expect(await scanScript(`#!/bin/sh\n${line}\n`)).toEqual(highOnLine(2));
}

describe('DOCKERINJ-001 reports a docker exec line that carries a variable', () => {
  describe('a variable outside double quotes', () => {
    it('an unquoted variable is reported', async () => {
      await expectReported('docker exec $CONTAINER ls');
    });

    it('an unquoted variable in braces is reported', async () => {
      await expectReported('docker exec ${CONTAINER} ls');
    });

    it('an unquoted variable after a quoted container name is reported', async () => {
      await expectReported('docker exec "$CONTAINER" cat $FILE');
    });

    it('an unquoted variable before a quoted container name is reported', async () => {
      await expectReported('docker exec --user $WHO "$CONTAINER" ls');
    });

    it('an unquoted variable ahead of the docker exec is reported', async () => {
      await expectReported('$RUNNER docker exec "$CONTAINER" ls');
    });

    it('a variable between two empty quoted strings is reported', async () => {
      await expectReported('docker exec web ls ""$DIR""');
    });

    it('a variable between two quoted strings that touch it is reported', async () => {
      await expectReported('docker exec web ls "a"$DIR"b"');
    });

    it('a variable between two quoted strings, with blanks inside their quotes, is reported', async () => {
      await expectReported('docker exec web echo "a "$DIR" b"');
    });

    it('a variable between two escaped double quotes is reported', async () => {
      await expectReported('docker exec web echo \\"$DIR\\"');
    });

    it('a variable after a quoted string that ends in an escaped double quote is reported', async () => {
      await expectReported('docker exec web echo "a\\"$DIR"');
    });
  });

  describe('a quoted variable that is not the whole argument', () => {
    it('a quoted variable with other text inside the quotes is reported', async () => {
      await expectReported('docker exec "$CONTAINER-web" ls');
    });

    it('a quoted variable with text ahead of it inside the quotes is reported', async () => {
      await expectReported('docker exec "web-$CONTAINER" ls');
    });

    it('a quoted variable in braces with other text inside the quotes is reported', async () => {
      await expectReported('docker exec "${CONTAINER}_web" ls');
    });

    it('a quoted variable with a blank inside the quotes is reported', async () => {
      await expectReported('docker exec web echo " $MESSAGE"');
    });

    it('two variables inside one pair of quotes are reported', async () => {
      await expectReported('docker exec web echo "$FIRST$SECOND"');
    });

    it('two variables and a blank inside one pair of quotes are reported', async () => {
      await expectReported('docker exec web echo "$FIRST $SECOND"');
    });

    it('a quoted variable with text after the closing quote is reported', async () => {
      await expectReported('docker exec "$CONTAINER"-web ls');
    });

    it('a quoted variable with text before the opening quote is reported', async () => {
      await expectReported('docker exec --user="$WHO" web ls');
    });

    it('two quoted variables with no blank between them are reported', async () => {
      await expectReported('docker exec web echo "$FIRST""$SECOND"');
    });
  });

  describe('a quoted expansion that is more than a name', () => {
    it('a quoted expansion with a default value is reported', async () => {
      await expectReported('docker exec "$CONTAINER" "${COMMAND:-ls}"');
    });

    it('a quoted array expansion is reported', async () => {
      await expectReported('docker exec "$CONTAINER" "${ARGS[@]}"');
    });

    it('a quoted indirect expansion is reported', async () => {
      await expectReported('docker exec "$CONTAINER" "${!COMMAND}"');
    });

    it('a quoted "$@" beside a quoted container name is reported', async () => {
      await expectReported('docker exec "$CONTAINER" "$@"');
    });

    it('a quoted "$*" beside a quoted container name is reported', async () => {
      await expectReported('docker exec "$CONTAINER" "$*"');
    });
  });

  describe('a shell with -c, or eval', () => {
    it('a variable inside a sh -c string is reported', async () => {
      await expectReported('docker exec web sh -c "echo $MESSAGE"');
    });

    it('a variable inside bash -c is reported', async () => {
      await expectReported('docker exec web bash -c "echo $MESSAGE"');
    });

    it.each(['sh', 'bash', 'zsh', 'dash', 'ksh'])(
      'a quoted variable that is the whole %s -c string is reported',
      async shell => {
        await expectReported(`docker exec "$CONTAINER" ${shell} -c "$COMMAND"`);
      },
    );

    it.each(['sh', 'bash', 'zsh', 'dash', 'ksh'])(
      'a quoted container name on a line with %s -c and a fixed string is reported',
      async shell => {
        await expectReported(`docker exec "$CONTAINER" ${shell} -c "ls /srv"`);
      },
    );

    it('a quoted variable after a shell named by its path with -c is reported', async () => {
      await expectReported('docker exec "$CONTAINER" /bin/sh -c "$COMMAND"');
    });

    it('a quoted variable after a shell and -c with several blanks between them is reported', async () => {
      await expectReported('docker exec "$CONTAINER" sh  \t-c "$COMMAND"');
    });

    it('a quoted variable after a shell with -c joined to another option is reported', async () => {
      await expectReported('docker exec "$CONTAINER" bash -lc "$COMMAND"');
    });

    it('a quoted variable after a shell with another option ahead of -c is reported', async () => {
      await expectReported('docker exec "$CONTAINER" bash -l -c "$COMMAND"');
    });

    it('a quoted variable after a shell with -c that runs the docker exec is reported', async () => {
      await expectReported('sh -c "$WRAPPER" docker exec "$CONTAINER" ls');
    });

    it('a quoted variable on a line that starts with eval is reported', async () => {
      await expectReported('eval docker exec "$CONTAINER" ls');
    });

    it('a quoted variable on a line with eval after the docker exec is reported', async () => {
      await expectReported('docker exec "$CONTAINER" ls && eval "$AFTER"');
    });
  });

  describe('a command substitution or a single quote', () => {
    it('a line with $( ) is reported', async () => {
      await expectReported('docker exec "$CONTAINER" echo $(hostname)');
    });

    it('a line with $( ) inside double quotes is reported', async () => {
      await expectReported('docker exec "$(cat container.id)" echo "$MESSAGE"');
    });

    it('a line with a backtick is reported', async () => {
      await expectReported('docker exec "$CONTAINER" echo `hostname`');
    });

    it('a line with a backtick inside double quotes is reported', async () => {
      await expectReported('docker exec "`cat container.id`" echo "$MESSAGE"');
    });

    it('a quoted container name on a line with a single-quoted argument is reported', async () => {
      await expectReported("docker exec \"$CONTAINER\" grep 'ready' /srv/status");
    });

    it('a double-quoted variable inside single quotes is reported', async () => {
      await expectReported("docker exec web echo 'say \"$MESSAGE\" now'");
    });

    it('a quoted container name on a line with one single quote is reported', async () => {
      await expectReported("docker exec \"$CONTAINER\" echo it\\'s");
    });
  });

  describe('a line ending in a backslash', () => {
    it('a quoted name on a line ending in a backslash is reported', async () => {
      expect(await scanScript('#!/bin/sh\ndocker exec "$CONTAINER" \\\n  ls /srv\n')).toEqual(highOnLine(2));
    });

    it('a quoted name on a line ending in a backslash, with a variable on the next line, is reported', async () => {
      expect(await scanScript('#!/bin/sh\ndocker exec "$CONTAINER" \\\n  cat $FILE\n')).toEqual(highOnLine(2));
    });

    it('a quoted name on the last line of a script, ending in a backslash, is reported', async () => {
      expect(await scanScript('#!/bin/sh\ndocker exec "$CONTAINER" ls \\')).toEqual(highOnLine(2));
    });
  });

  // In these the docker exec line itself reads `docker exec "$CONTAINER" ls`;
  // another shell reads its words a second time, so the quotes written on the
  // line are not the last ones to apply to the variable's value.
  describe('a docker exec line that another shell reads again', () => {
    it('a quoted name on a line that continues an eval from the line before is reported', async () => {
      expect(await scanScript('#!/bin/sh\neval \\\n  docker exec "$CONTAINER" ls\n')).toEqual(highOnLine(3));
    });

    it('a quoted name in a here-document given to a shell is reported', async () => {
      expect(await scanScript('#!/bin/sh\nsh <<EOF\ndocker exec "$CONTAINER" ls\nEOF\n')).toEqual(highOnLine(3));
    });

    it('a quoted name on a docker exec sent to another host with ssh is reported', async () => {
      await expectReported('ssh deploy@build.example.com docker exec "$CONTAINER" ls');
    });
  });

  describe('more than one docker exec in a script', () => {
    // The check reports a script once, on its first matching line. The line is
    // left out of these two assertions: each script holds two docker exec
    // lines, and the test is that the script is reported at HIGH.
    async function expectScriptReported(content: string): Promise<void> {
      const findings = await scanScript(content);
      expect(findings.map(f => ({ checkId: f.checkId, severity: f.severity, file: f.file }))).toEqual([
        { checkId: 'DOCKERINJ-001', severity: 'high', file: SCRIPT },
      ]);
    }

    it('a script with an unquoted variable on the line after a quoted container name is reported', async () => {
      await expectScriptReported('#!/bin/sh\ndocker exec "$CONTAINER" ls\ndocker exec $CONTAINER ls\n');
    });

    it('a script with a sh -c string on the line after a quoted container name is reported', async () => {
      await expectScriptReported('#!/bin/sh\ndocker exec "$CONTAINER" ls\ndocker exec "$CONTAINER" sh -c "$COMMAND"\n');
    });
  });
});
