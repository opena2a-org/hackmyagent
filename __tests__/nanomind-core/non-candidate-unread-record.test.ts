/**
 * #588 — a file the semantic walker lists and never compiles is still an input
 * the run discovered, so one it cannot open is on the unread-input record.
 *
 * The compile loop records the files it reads. A document, a file with no
 * recognised extension, a test file, an empty file and an oversize one never
 * reach that loop, and at `--scan-depth quick` no static check opens them.
 *
 * The rejection is injected through the tracked `fs` namespace, so these cases
 * hold for a user that `chmod 000` does not deny. Real mode-000 files and exit
 * codes are in `__tests__/cli/non-candidate-unread-input.test.ts`.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';

/** Which paths reject `open`, and with what errno. */
const reject = vi.hoisted((): { files: Set<string>; code: string } => ({ files: new Set(), code: 'EACCES' }));

vi.mock('../../src/hardening/tracked-fs', async () => {
  const actual = await vi.importActual<typeof import('../../src/hardening/tracked-fs')>(
    '../../src/hardening/tracked-fs',
  );
  const realOpen = actual.fs.open as (...a: unknown[]) => Promise<unknown>;
  const open = async (target: unknown, ...rest: unknown[]) => {
    if (reject.files.has(String(target))) {
      throw Object.assign(new Error(`${reject.code}: open '${String(target)}'`), {
        code: reject.code, syscall: 'open', path: target,
      });
    }
    return realOpen(target, ...rest);
  };
  return { ...actual, fs: { ...actual.fs, open } };
});

import { orchestrateNanoMind } from '../../src/nanomind-core/orchestrate';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { CoverageLedger, withActiveLedger } from '../../src/hardening/coverage-ledger';

let dir: string;

function put(rel: string, content = 'hello\n'): string {
  const file = path.join(dir, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  return file;
}

beforeEach(() => {
  reject.files.clear();
  reject.code = 'EACCES';
  dir = tempDir('hma-588-file-');
  put('app.js', 'module.exports = 1;\n');
});

const MODES: [string, (target: string) => Promise<unknown>][] = [
  ['analyzer on', (target) => runNanoMindScan(target, [], 'library')],
  ['--static-only', (target) => orchestrateNanoMind(target, [], { staticOnly: true, silent: true, projectType: 'library' })],
];

async function ledgerOf(scan: (target: string) => Promise<unknown>, target = dir): Promise<CoverageLedger> {
  const ledger = new CoverageLedger(target);
  await withActiveLedger(ledger, () => scan(target));
  return ledger;
}

const SHAPES: [string, string, string?][] = [
  ['a sweep-only document', 'credentials.txt'],
  ['a nested sweep-only document', 'sub/page.html'],
  ['an extension no layer reads', 'sub/data.bin'],
  ['a file with no extension', 'sub/id_rsa'],
  ['a test file', 'src/app.test.js'],
  ['a workflow file', '.github/workflows/ci.yml'],
  ['an empty source file', 'src/empty.js', ''],
  ['a source file over the compile size limit', 'src/big.json', ' '.repeat(1_048_577)],
];

describe.each(MODES)('#588 a listed file that is not compiled and does not open (%s)', (_mode, scan) => {
  it.each(SHAPES)('%s is one unread input: %s', async (_shape, rel, content) => {
    const file = put(rel, content);
    reject.files.add(file);
    const ledger = await ledgerOf(scan);
    expect(ledger.unreadablePaths()).toEqual([{ path: file, code: 'EACCES', kind: 'file' }]);
    expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 0 });
  });

  it('CONTROL: when every shape opens, nothing is unread and nothing is counted as examined by it', async () => {
    for (const [, rel, content] of SHAPES) put(rel, content);
    const ledger = await ledgerOf(scan);
    expect(ledger.unreadableInputs).toEqual({ count: 0, codes: {}, directories: 0 });
    expect(ledger.filesExamined).toBe(0);
  });

  it('a file removed between the listing and the open is not a lost input', async () => {
    reject.files.add(put('credentials.txt'));
    reject.code = 'ENOENT';
    const ledger = await ledgerOf(scan);
    expect(ledger.unreadableInputs).toEqual({ count: 0, codes: {}, directories: 0 });
  });

  it('every such file is recorded when there are more of them than the sweep takes', async () => {
    for (let i = 0; i < 205; i++) reject.files.add(put(`docs/${i}.txt`));
    const ledger = await ledgerOf(scan);
    expect(ledger.unreadableInputs.count).toBe(205);
  });

  it('a file named as the target and left uncompiled for its size is recorded', async () => {
    const file = put('big.json', ' '.repeat(1_048_577));
    reject.files.add(file);
    const ledger = await ledgerOf(scan, file);
    expect(ledger.unreadablePaths()).toEqual([{ path: file, code: 'EACCES', kind: 'file' }]);
  });
});
