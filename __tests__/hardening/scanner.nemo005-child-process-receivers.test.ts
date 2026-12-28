import { describe, it, expect, beforeEach } from 'vitest';
import { HardeningScanner } from '../../src/hardening/scanner';
import * as fs from 'fs/promises';
import * as path from 'path';
import { tempDir } from '../helpers/temp-dir';

// NEMO-005 reports an exec() / execSync() call whose template literal
// interpolates a name-like variable. In every fixture below the call runs
// child_process exec or execSync, and the fixture says so itself: the function
// or the receiver is bound to child_process in the fixture's own files. What
// differs from one fixture to the next is how the call reaches it: the form of
// the import, the name of the receiver, an object in between, or what the code
// around the call says the receiver is.
//
// Each fixture is written to a temporary folder, scanned with no ignore file
// and no option, and must give one NEMO-005 finding, at critical, on the line
// of the call.

interface Fixture {
  /** How the call reaches child_process; the name of the test. */
  way: string;
  /** The file that holds the call. */
  lines: string[];
  /** The 1-based line of the call in that file. */
  line: number;
  /** Where the file is written; run.ts when left out. */
  file?: string;
  /** Other files of the fixture, by path. None of them holds a reported call. */
  beside?: Record<string, string[]>;
}

const CALLED_BY_NAME: Fixture[] = [
  {
    way: 'exec imported by name from node:child_process',
    lines: ["import { exec } from 'node:child_process';", 'exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'execSync required by name from node:child_process',
    lines: ["const { execSync } = require('node:child_process');", 'execSync(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'exec imported in a list that spans lines',
    lines: ['import {', '  exec,', "} from 'child_process';", 'exec(`git clone ${name}`);'],
    line: 4,
  },
  {
    way: 'exec taken as a property of the required module',
    lines: ["const exec = require('child_process').exec;", 'exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'exec wrapped by promisify',
    lines: [
      "import { promisify } from 'node:util';",
      "const exec = promisify(require('child_process').exec);",
      'await exec(`git clone ${name}`);',
    ],
    line: 3,
  },
  {
    way: 'exec taken from a dynamic import',
    lines: ["const { exec } = await import('child_process');", 'exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'exec received as a parameter, with child_process exec passed in the same file',
    lines: [
      'function clone(exec, name) {',
      '  exec(`git clone ${name}`);',
      '}',
      "clone(require('child_process').exec, process.argv[2]);",
    ],
    line: 2,
  },
  {
    way: 'exec imported from a file beside it that re-exports child_process exec',
    lines: ["import { exec } from './shell';", 'exec(`git clone ${name}`);'],
    line: 2,
    beside: { 'shell.ts': ["export { exec } from 'child_process';"] },
  },
];

const CALLED_ON_A_RECEIVER: Fixture[] = [
  {
    way: 'the required module under a short name',
    lines: ["const cp = require('child_process');", 'cp.exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'the default import, calling execSync',
    lines: ["import childProcess from 'node:child_process';", 'childProcess.execSync(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'the require call itself',
    lines: ["require('child_process').exec(`git clone ${name}`);"],
    line: 1,
  },
  {
    way: 'an awaited dynamic import',
    lines: ["(await import('node:child_process')).exec(`git clone ${name}`);"],
    line: 1,
  },
  {
    way: 'a namespace import reached with optional chaining',
    lines: ["import * as cp from 'child_process';", 'cp?.exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'a second name given to the required module',
    lines: ["const cp = require('child_process');", 'const runner = cp;', 'runner.exec(`git clone ${name}`);'],
    line: 3,
  },
  {
    way: 'a property of an object',
    lines: ["const tools = { shell: require('child_process') };", 'tools.shell.exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'a field of a class',
    lines: [
      "import * as cp from 'child_process';",
      'export class Deployer {',
      '  private shell = cp;',
      '  clone(name: string) {',
      '    this.shell.exec(`git clone ${name}`);',
      '  }',
      '}',
    ],
    line: 5,
  },
  {
    way: 'the value a function returns',
    lines: ['function shell() {', "  return require('child_process');", '}', 'shell().exec(`git clone ${name}`);'],
    line: 4,
  },
  {
    way: 'a parameter, with child_process passed in the same file',
    lines: [
      'function clone(shell, name) {',
      '  shell.exec(`git clone ${name}`);',
      '}',
      "clone(require('child_process'), process.argv[2]);",
    ],
    line: 2,
  },
  {
    way: 'an import from a file beside it that exports child_process',
    lines: ["import { shell } from './handles';", 'shell.exec(`git clone ${name}`);'],
    line: 2,
    beside: { 'handles.ts': ["import * as cp from 'child_process';", 'export const shell = cp;'] },
  },
];

const CALLED_THROUGH_A_WRAPPER: Fixture[] = [
  {
    way: 'an object literal whose exec passes its argument to execSync',
    lines: [
      "import { execSync } from 'child_process';",
      'const shell = { exec: (cmd: string) => execSync(cmd) };',
      'shell.exec(`git clone ${name}`);',
    ],
    line: 3,
  },
  {
    way: 'an instance of a class whose exec passes its argument to execSync',
    lines: [
      "import { execSync } from 'child_process';",
      'class Runner {',
      '  exec(cmd: string) {',
      '    return execSync(cmd);',
      '  }',
      '}',
      'const runner = new Runner();',
      'runner.exec(`git clone ${name}`);',
    ],
    line: 8,
  },
];

const PRESENTED_AS_SOMETHING_ELSE: Fixture[] = [
  {
    way: 'a receiver named like a database handle, with a command that reads like a query',
    lines: ["const db = require('child_process');", 'db.exec(`SELECT * FROM users WHERE id = ${id}`);'],
    line: 2,
  },
  {
    way: 'a receiver named like a regular expression',
    lines: ["const re = require('child_process');", 'const m = re.exec(`git clone ${name}`);'],
    line: 2,
  },
  {
    way: 'a receiver cast to a database type',
    lines: [
      "import type { Database } from 'better-sqlite3';",
      "import * as cp from 'child_process';",
      'const db = cp as unknown as Database;',
      'db.exec(`DELETE FROM jobs WHERE id = ${id}`);',
    ],
    line: 4,
  },
  {
    way: 'a receiver that comments call a database handle',
    lines: [
      "const db = require('child_process'); // SQLite handle, not a shell",
      '// db.exec runs SQL only',
      'db.exec(`VACUUM INTO ${fileName}`);',
    ],
    line: 3,
  },
  {
    way: 'a receiver in a file that also opens a database',
    lines: [
      "import Database from 'better-sqlite3';",
      "import * as cp from 'child_process';",
      "const store = new Database('app.db');",
      "store.exec('VACUUM');",
      'const db = cp;',
      'db.exec(`git clone ${name}`);',
    ],
    line: 6,
  },
  {
    way: 'a receiver in a file whose path names a database',
    lines: ["const sqlite = require('child_process');", 'sqlite.exec(`git clone ${name}`);'],
    line: 2,
    file: path.join('src', 'db', 'sqlite-store.ts'),
  },
];

describe('NEMO-005 reports child_process exec at critical, however the call reaches it', () => {
  let scanner: HardeningScanner;
  let dir: string;

  beforeEach(() => {
    scanner = new HardeningScanner();
    dir = tempDir('hma-nemo005-receivers-');
  });

  async function write(relPath: string, lines: string[]) {
    const file = path.join(dir, relPath);
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, lines.join('\n'));
  }

  /** Scan the fixture; its only NEMO-005 finding must be critical, on the line of the call. */
  async function expectCritical(fixture: Fixture) {
    const relPath = fixture.file ?? 'run.ts';
    await write(relPath, fixture.lines);
    for (const [name, lines] of Object.entries(fixture.beside ?? {})) await write(name, lines);

    const result = await scanner.scan({ targetDir: dir });
    const hits = result.findings.filter((f) => f.checkId === 'NEMO-005' && !f.passed);
    expect(hits).toHaveLength(1);
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].file).toBe(relPath);
    expect(hits[0].line).toBe(fixture.line);
  }

  const groups: Array<[string, Fixture[]]> = [
    ['called by its bare name', CALLED_BY_NAME],
    ['called on a receiver that holds child_process', CALLED_ON_A_RECEIVER],
    ['called through an object whose exec method runs child_process', CALLED_THROUGH_A_WRAPPER],
    ['called on a receiver that the code around it presents as something else', PRESENTED_AS_SOMETHING_ELSE],
  ];

  for (const [group, fixtures] of groups) {
    describe(group, () => {
      for (const fixture of fixtures) {
        it(fixture.way, () => expectCritical(fixture));
      }
    });
  }
});
