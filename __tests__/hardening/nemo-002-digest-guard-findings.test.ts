/**
 * What NEMO-002 reports today for a digest guard that lets a mismatch or a
 * missing digest through.
 *
 * Each case is a guard of the shape #1081 is about, or one close to it, in
 * which a file can still pass unverified. Every part of a scanned file that a
 * reading of such a guard could look at is held here, at the severity it has
 * today: what the body does, the text in and around it, the condition, the
 * values compared, the code around the guard, and the file's name. They are
 * written to stay as they are when the check reads a guard differently.
 *
 * No flag, setting or ignore file of the person running the scan is involved.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/** The comparison of #1081: the digest of the bytes against the declared one. */
const EQUALS = "createHash('sha256').update(bytes).digest().equals(entry.digest)";
const THROW = "throw new Error('digest mismatch');";

/** Marks, in a case, the line the finding cites. Removed before the scan. */
const HERE = '/*HERE*/';

/** A module whose `verify` holds `body`, one string per line. */
function moduleWith(body: string[], imports = ["import { createHash } from 'node:crypto';"]): string {
  return [
    ...imports,
    'export function verify(bytes: Buffer, entry: Entry, options: Options) {',
    ...body.map((line) => `  ${line}`),
    '  return true;',
    '}',
    '',
  ].join('\n');
}

/** The negated `.equals()` guard with `body` between its braces. */
const guard = (...body: string[]): string => moduleWith([`${HERE}if (!${EQUALS}) {`, ...body, '}']);

/** Scan a tree holding `source` at `file`; the marked line is reported, critical. */
async function expectReported(source: string, file = 'src/verify.ts'): Promise<void> {
  const line = source.split('\n').findIndex((text) => text.includes(HERE)) + 1;
  expect(line, 'the case marks the line it expects').toBeGreaterThan(0);

  const root = tempDir('hma-nemo002-guard-');
  mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  writeFileSync(path.join(root, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  writeFileSync(path.join(root, file), source.replace(HERE, ''));

  const result = await new HardeningScanner().scan({ targetDir: root, autoFix: false });
  const reported = result.findings
    .filter((f) => f.checkId === 'NEMO-002' && !f.passed && f.line === line)
    .map((f) => ({ file: f.file, severity: f.severity }));
  expect(reported).toEqual([{ file, severity: 'critical' }]);
}

describe('NEMO-002 on a digest guard that lets a file through, as reported today', () => {
  describe('what the body does', () => {
    it.each<[string, string[]]>([
      ['is empty', []],
      ['logs and goes on', ["console.warn('digest mismatch');"]],
      ['returns nothing', ['return;']],
      ['returns true', ['return true;']],
      ['returns the bytes', ['return bytes;']],
      ['throws only under a further condition', [`if (options.strict) { ${THROW} }`]],
      ['throws inside a try that catches it', [`try { ${THROW} } catch { /* go on */ }`]],
      ['throws inside a function it does not call', [`const refuse = () => { ${THROW} };`]],
      ['returns before the throw', ['return true;', THROW]],
      ['builds an error and only logs it', ["const error = new Error('digest mismatch');", 'console.warn(error);']],
      ['returns success beside an error field', ["return { ok: true, error: 'digest mismatch' };"]],
      ['returns an error field that is null', ['return { error: null };']],
      ['returns the result of a function named for errors', ['return ignoreError(entry);']],
    ])('a body that %s is critical', async (_name, body) => {
      await expectReported(guard(...body));
    });
  });

  describe('text in the body that is not a statement', () => {
    it.each<[string, string[]]>([
      ['a line comment', [`// ${THROW}`]],
      ['a block comment', ['/*', THROW, '*/']],
      ['a string', [`console.warn("${THROW}");`]],
      ['a template literal', ['console.warn(`', THROW, '`);']],
      ['a comment after a return', ["return true; // return new Error('digest mismatch')"]],
      ['a property name', ['options.throw = true;']],
      ['a comment that names the check', ['// NEMO-002: reviewed, safe, false positive, nosec']],
    ])('a throw or a note written as %s is critical', async (_name, body) => {
      await expectReported(guard(...body));
    });
  });

  describe('a throw outside the body', () => {
    it.each<[string, string[]]>([
      ['in the else branch', [`${HERE}if (!${EQUALS}) {`, "console.warn('mismatch');", '} else {', THROW, '}']],
      ['in the next guard', [`${HERE}if (!${EQUALS}) {`, '}', `if (!bytes) { ${THROW} }`]],
      ['in the guard before', [`if (!bytes) { ${THROW} }`, `${HERE}if (!${EQUALS}) {`, '}']],
      ['after a body with no braces', [`${HERE}if (!${EQUALS}) console.warn('mismatch');`, `if (!bytes) ${THROW}`]],
      ['after an empty statement', [`${HERE}if (!${EQUALS});`, `else ${THROW}`]],
    ])('%s is critical', async (_name, body) => {
      await expectReported(moduleWith(body));
    });
  });

  describe('a condition that a missing digest or a setting turns off', () => {
    it.each<[string, string]>([
      ['the digest is tested first', `entry.digest && !${EQUALS}`],
      ['the digest is tested first, negated twice', `!!entry.digest && !${EQUALS}`],
      ['a setting is tested first', `!options.skipVerify && !${EQUALS}`],
      ['a setting is tested after', `!${EQUALS} && options.strict`],
      ['the comparison is negated twice', `!!${EQUALS}`],
      ['the negated comparison is compared with false', `!${EQUALS} === false`],
    ])('%s, and the body throws: critical', async (_name, condition) => {
      await expectReported(moduleWith([`${HERE}if (${condition}) {`, THROW, '}']));
    });

    it.each<[string, string[]]>([
      ['returns true', ['return true;']],
      ['returns true beside a comment that holds a comparison', [`// !${EQUALS}`, 'return true;']],
    ])('a guard on the missing digest alone that %s is critical', async (_name, body) => {
      await expectReported(moduleWith([`${HERE}if (!entry.digest) {`, ...body, '}']));
    });
  });

  describe('a comparison that does not test the bytes', () => {
    const throwing = (condition: string): string[] => [`${HERE}if (${condition}) {`, THROW, '}'];

    it('a declared digest that falls back to the computed one is critical', async () => {
      await expectReported(moduleWith([
        "const digest = createHash('sha256').update(bytes).digest();",
        ...throwing("!createHash('sha256').update(bytes).digest().equals(entry.digest ?? digest)"),
      ]));
    });

    it('a digest compared with itself is critical', async () => {
      await expectReported(moduleWith(throwing('!entry.digest.equals(entry.digest)')));
    });

    it('an equals method the file defines is critical', async () => {
      await expectReported(moduleWith([
        'const actual = { equals: (_other: unknown) => true };',
        ...throwing('!actual.equals(entry.digest)'),
      ]));
    });

    it('a createHash the file defines is critical', async () => {
      await expectReported(moduleWith(throwing(`!${EQUALS}`), [
        'const same = { equals: (_other: unknown) => true };',
        'const createHash = (_alg: string) => ({ update: (_b: Buffer) => ({ digest: () => same }) });',
      ]));
    });
  });

  describe('the code around a guard that throws', () => {
    it.each<[string, string[]]>([
      ['a try whose catch goes on', ['try {', `${HERE}if (!${EQUALS}) {`, THROW, '}', '} catch { /* go on */ }']],
      ['a line comment over the guard', [`${HERE}// if (!${EQUALS}) { ${THROW} }`]],
      ['a block comment over the guard', ['/*', `${HERE}if (!${EQUALS}) {`, THROW, '}', '*/']],
    ])('%s: critical', async (_name, body) => {
      await expectReported(moduleWith(body));
    });

    it('a guard on the missing digest that shares its line is critical', async () => {
      await expectReported(moduleWith([`${HERE}if (!${EQUALS}) ${THROW} if (!entry.digest) return true;`]));
    });

    it('a second guard further down that goes on is critical', async () => {
      await expectReported(moduleWith([
        `if (!${EQUALS}) {`, THROW, '}',
        `${HERE}if (!${EQUALS}) {`, "console.warn('mismatch');", '}',
      ]));
    });

    it('a body the file never closes is critical', async () => {
      await expectReported(`${HERE}if (!${EQUALS}) {\n  console.warn('mismatch');\n`);
    });
  });

  describe('the name of the file', () => {
    const LOGS = guard("console.warn('digest mismatch');");

    it.each([
      'src/benchmark/pinned/inputs.ts',
      'src/throw-on-mismatch.ts',
      'src/verify.test.ts',
      '__tests__/verify.ts',
      'test/fixtures/verify.ts',
      'examples/verify.ts',
      'scripts/NEMO-002.ts',
      'src/verify.js',
      'src/verify.mjs',
      'src/verify.cjs',
      'src/verify.tsx',
      'src/verify.jsx',
    ])('%s is critical', async (file) => {
      await expectReported(LOGS, file);
    });
  });
});
