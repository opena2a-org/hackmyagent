/**
 * The declared return type of `canonicalCredentialPatternsForTest()`.
 *
 * Each entry of the canonical pattern list may carry an `accept` check beside
 * its `label` and `regex`. The accessor returns the list itself, so its
 * declared type has to name all three: a test that reads `accept` through the
 * accessor must compile.
 *
 * Vitest strips types and never checks them, so a test that only read `accept`
 * at run time would pass whatever the declaration said. This one runs the
 * TypeScript compiler, under the repository's own `tsconfig.json`, over a small
 * consumer held in memory, and reads the diagnostics.
 */
import { describe, it, expect } from 'vitest';
import { dirname, join, resolve } from 'node:path';
import ts from 'typescript';
import { canonicalCredentialPatternsForTest } from '../../../src/nanomind-core/compiler/semantic-compiler';

const REPO_ROOT = resolve(__dirname, '..', '..', '..');

/** A file that exists only for the compiler, beside this test. */
const CONSUMER_PATH = join(__dirname, '__canonical-patterns-accessor-consumer.ts');

const IMPORT_LINE =
  "import { canonicalCredentialPatternsForTest } from '../../../src/nanomind-core/compiler/semantic-compiler';";

function repoCompilerOptions(): ts.CompilerOptions {
  const configPath = join(REPO_ROOT, 'tsconfig.json');
  const read = ts.readConfigFile(configPath, ts.sys.readFile);
  expect(read.error, 'tsconfig.json did not parse').toBeUndefined();
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, dirname(configPath));
  return {
    ...parsed.options,
    // The consumer sits outside `rootDir`, and nothing is written.
    rootDir: undefined,
    outDir: undefined,
    noEmit: true,
    declaration: false,
    declarationMap: false,
    sourceMap: false,
  };
}

/** The compiler's diagnostics for `consumer`, one `TSnnnn: text` line each. */
function diagnosticsOf(consumer: string): string[] {
  const options = repoCompilerOptions();
  const host = ts.createCompilerHost(options);
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  const getSourceFile = host.getSourceFile.bind(host);
  const isConsumer = (name: string): boolean => resolve(name) === CONSUMER_PATH;
  host.fileExists = name => isConsumer(name) || fileExists(name);
  host.readFile = name => (isConsumer(name) ? consumer : readFile(name));
  host.getSourceFile = (name, languageVersion, onError, shouldCreate) =>
    isConsumer(name)
      ? ts.createSourceFile(name, consumer, languageVersion, true)
      : getSourceFile(name, languageVersion, onError, shouldCreate);

  const program = ts.createProgram({ rootNames: [CONSUMER_PATH], options, host });
  const sourceFile = program.getSourceFile(CONSUMER_PATH);
  expect(sourceFile, 'the compiler did not load the consumer').toBeDefined();
  return [
    ...program.getOptionsDiagnostics(),
    ...program.getSyntacticDiagnostics(sourceFile),
    ...program.getSemanticDiagnostics(sourceFile),
  ].map(d => `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`);
}

describe('canonicalCredentialPatternsForTest — declared return type', () => {
  it('a consumer that reads accept from an entry compiles under tsconfig.json', () => {
    const consumer = [
      IMPORT_LINE,
      'const entries = canonicalCredentialPatternsForTest();',
      'export const labels: string[] = entries.map(e => e.label);',
      'export const regexes: RegExp[] = entries.map(e => e.regex);',
      'export const accepts: Array<',
      '  ((matched: string, content: string, end: number) => boolean) | undefined',
      '> = entries.map(e => e.accept);',
      'export const verdicts: boolean[] = entries.map(e =>',
      "  e.accept === undefined ? true : e.accept('matched', 'content', 7),",
      ');',
      '',
    ].join('\n');
    expect(diagnosticsOf(consumer)).toEqual([]);
  });

  it('the same compile reports a property the entries do not have', () => {
    // Shows the compile above is a real one: the import resolves, the entry
    // type is known, and a wrong read comes back as a diagnostic.
    const consumer = [
      IMPORT_LINE,
      'export const wrong = canonicalCredentialPatternsForTest().map(e => e.notAProperty);',
      '',
    ].join('\n');
    const diagnostics = diagnosticsOf(consumer);
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]).toMatch(/^TS2339: Property 'notAProperty' does not exist/);
  });

  it('the list holds entries with an accept check and entries without one', () => {
    // What the declared type describes: `accept` is optional, and the live
    // list uses both forms.
    const entries = canonicalCredentialPatternsForTest();
    const withAccept = entries.filter(e => typeof e.accept === 'function');
    const without = entries.filter(e => e.accept === undefined);
    expect(withAccept.length).toBeGreaterThan(0);
    expect(without.length).toBeGreaterThan(0);
    expect(withAccept.length + without.length).toBe(entries.length);
  });
});
