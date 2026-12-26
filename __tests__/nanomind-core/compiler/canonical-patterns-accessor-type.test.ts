/**
 * The declared return type of `canonicalCredentialPatternsForTest()`.
 *
 * The accessor hands tests the live canonical pattern list, and an entry of
 * that list carries an optional `accept` check beside `label` and `regex`. The
 * accessor's return type has to say so, or a test that wants to assert on
 * `accept` cannot be written without a cast.
 *
 * vitest strips types and never checks them, so a test that only read
 * `entry.accept` at run time would pass whatever the declared type is. This
 * file therefore runs the TypeScript compiler itself, under the repository's
 * own `tsconfig.json`, over a small consumer of the accessor, and asserts the
 * compiler reports nothing. The consumer exists only in memory: nothing is
 * written to the source tree.
 */
import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import ts from 'typescript';
import { canonicalCredentialPatternsForTest } from '../../../src/nanomind-core/compiler/semantic-compiler';

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const TSCONFIG = path.join(REPO_ROOT, 'tsconfig.json');

/** Beside the module it imports, so `./semantic-compiler` resolves as it would for real source. */
const CONSUMER = path.join(REPO_ROOT, 'src', 'nanomind-core', 'compiler', '__canonical-accessor-consumer__.ts');

function repoCompilerOptions(): ts.CompilerOptions {
  const read = ts.readConfigFile(TSCONFIG, ts.sys.readFile);
  if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'));
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, REPO_ROOT);
  // Checking only: no output is written, so the emit settings are dropped.
  return { ...parsed.options, noEmit: true, declaration: false, declarationMap: false, sourceMap: false };
}

/** Type-checks `source` as if it were the file at `CONSUMER`; returns one line per diagnostic. */
function diagnosticsFor(source: string): string[] {
  const options = repoCompilerOptions();
  const host = ts.createCompilerHost(options, true);
  const same = (file: string): boolean => path.resolve(file) === CONSUMER;
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  const getSourceFile = host.getSourceFile.bind(host);
  host.fileExists = file => same(file) || fileExists(file);
  host.readFile = file => (same(file) ? source : readFile(file));
  host.getSourceFile = (file, languageVersion, ...rest) =>
    same(file)
      ? ts.createSourceFile(file, source, languageVersion, true)
      : getSourceFile(file, languageVersion, ...rest);

  const program = ts.createProgram({ rootNames: [CONSUMER], options, host });
  const consumer = program.getSourceFile(CONSUMER);
  if (consumer === undefined) throw new Error('the in-memory consumer was not loaded');
  return [...program.getSyntacticDiagnostics(consumer), ...program.getSemanticDiagnostics(consumer)].map(
    d => `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`,
  );
}

const IMPORT = "import { canonicalCredentialPatternsForTest } from './semantic-compiler';\n";

describe('canonicalCredentialPatternsForTest() — declared return type', () => {
  it('the checker reports a property the entries do not have', () => {
    // The control. Without it an empty diagnostic list below could mean the
    // consumer was never checked against the real module at all.
    const found = diagnosticsFor(
      IMPORT + 'export const missing = canonicalCredentialPatternsForTest()[0].noSuchProperty;\n',
    );
    expect(found).toHaveLength(1);
    expect(found[0]).toMatch(/^TS2339: Property 'noSuchProperty' does not exist/);
  }, 120_000);

  it('a consumer reads label, regex and accept from an entry with no diagnostic', () => {
    const found = diagnosticsFor(
      IMPORT +
        [
          'const entry = canonicalCredentialPatternsForTest()[0];',
          'export const label: string = entry.label;',
          'export const regex: RegExp = entry.regex;',
          'export const accept: ((matched: string, content: string, end: number) => boolean) | undefined =',
          '  entry.accept;',
          "export const verdict: boolean | undefined = entry.accept?.('matched', 'content', 7);",
          '',
        ].join('\n'),
    );
    expect(found).toEqual([]);
  }, 120_000);

  it('accept stays optional in the declared type', () => {
    // Most entries carry no `accept`; a type that promised one would let a
    // caller invoke `undefined`.
    const found = diagnosticsFor(
      IMPORT + "export const verdict = canonicalCredentialPatternsForTest()[0].accept('matched', 'content', 7);\n",
    );
    expect(found).toContain("TS2722: Cannot invoke an object which is possibly 'undefined'.");
    expect(found.filter(line => line.startsWith('TS2339'))).toEqual([]);
  }, 120_000);

  it('the list the accessor returns holds entries with accept and entries without', () => {
    // What the type describes, read from the live list: `accept` is a function
    // where present and absent elsewhere, so the optional field is the true shape.
    const patterns = canonicalCredentialPatternsForTest();
    const withAccept = patterns.filter(p => p.accept !== undefined);
    expect(withAccept.length).toBeGreaterThan(0);
    expect(withAccept.length).toBeLessThan(patterns.length);
    for (const p of withAccept) expect(typeof p.accept, p.label).toBe('function');
  });
});
