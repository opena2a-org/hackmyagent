/**
 * `canonicalCredentialPatternsForTest()` declares the whole entry of the
 * canonical pattern list: `label`, `regex` and the optional `accept` predicate.
 *
 * The accessor returns the live list, so `accept` was always there when a test
 * ran. Its declared return type was `Array<{ label: string; regex: RegExp }>`,
 * though, so a test that read `entry.accept` did not type-check and had to cast
 * its way to the predicate.
 *
 * WHY THE COMPILER IS IN THE TEST. vitest strips types and never checks them,
 * and `tsc` reads `src/` only, so a declared type is seen by neither. The
 * cases below hand a small consumer of the accessor to the TypeScript compiler,
 * under the repository's own `tsconfig.json`, and read the diagnostics. The
 * consumer is held in memory at a path beside this file, so its import of the
 * compiler module resolves as this file's own import does, and nothing is
 * written to disk.
 *
 * The two refusal cases keep the first one honest: a consumer that compiled
 * because the import resolved to `any` would also accept a property the entry
 * does not have, and a call of `accept` with no check that it is there.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import ts from 'typescript';
import { dirname, join, resolve } from 'node:path';
import { canonicalCredentialPatternsForTest } from '../../src/nanomind-core/compiler/semantic-compiler';

const ROOT = resolve(__dirname, '..', '..');
const CONSUMER = join(__dirname, 'canonical-credential-patterns-accessor-type.consumer.ts');
const IMPORT = `import { canonicalCredentialPatternsForTest } from '../../src/nanomind-core/compiler/semantic-compiler';\n`;

/** The repository's compiler options, so the consumer is checked as `src/` is. */
function repoCompilerOptions(): ts.CompilerOptions {
  const configPath = join(ROOT, 'tsconfig.json');
  const read = ts.readConfigFile(configPath, ts.sys.readFile);
  if (read.error) throw new Error(ts.flattenDiagnosticMessageText(read.error.messageText, '\n'));
  const parsed = ts.convertCompilerOptionsFromJson(read.config.compilerOptions, dirname(configPath));
  if (parsed.errors.length > 0) {
    throw new Error(parsed.errors.map((e) => ts.flattenDiagnosticMessageText(e.messageText, '\n')).join('\n'));
  }
  // The consumer sits outside `rootDir`, and nothing is emitted.
  return { ...parsed.options, rootDir: undefined, outDir: undefined, noEmit: true, declaration: false, declarationMap: false, sourceMap: false };
}

/** The diagnostics the compiler gives a consumer of the accessor, as `TS<code>: <text>`. */
function diagnose(body: string): string[] {
  const options = repoCompilerOptions();
  const host = ts.createCompilerHost(options);
  const source = IMPORT + body;
  const onDisk = { fileExists: host.fileExists.bind(host), readFile: host.readFile.bind(host), getSourceFile: host.getSourceFile.bind(host) };
  host.fileExists = (file) => resolve(file) === CONSUMER || onDisk.fileExists(file);
  host.readFile = (file) => (resolve(file) === CONSUMER ? source : onDisk.readFile(file));
  host.getSourceFile = (file, languageVersion, ...rest) =>
    resolve(file) === CONSUMER
      ? ts.createSourceFile(file, source, languageVersion, true)
      : onDisk.getSourceFile(file, languageVersion, ...rest);

  const program = ts.createProgram({ rootNames: [CONSUMER], options, host });
  const consumer = program.getSourceFile(CONSUMER);
  if (consumer === undefined) throw new Error('the compiler did not load the consumer');
  return [...program.getSyntacticDiagnostics(consumer), ...program.getSemanticDiagnostics(consumer)].map(
    (d) => `TS${d.code}: ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`,
  );
}

describe('canonicalCredentialPatternsForTest: the declared return type', () => {
  const reads = {
    /** Reads all three members, each at the type the list gives it. */
    wholeEntry: [
      'for (const entry of canonicalCredentialPatternsForTest()) {',
      '  const label: string = entry.label;',
      '  const regex: RegExp = entry.regex;',
      '  const accept: ((matched: string, content: string, end: number) => boolean) | undefined = entry.accept;',
      '  const kept: boolean = accept === undefined || accept(label, regex.source, 0);',
      '  void kept;',
      '}',
    ].join('\n'),
    /** Calls `accept` as if every entry had one. */
    acceptUnchecked: [
      'for (const entry of canonicalCredentialPatternsForTest()) {',
      "  void entry.accept('', '', 0);",
      '}',
    ].join('\n'),
    /** Reads a member no entry has. */
    absentMember: [
      'for (const entry of canonicalCredentialPatternsForTest()) {',
      '  void entry.notAMemberOfTheEntry;',
      '}',
    ].join('\n'),
  };
  const found: Record<keyof typeof reads, string[]> = { wholeEntry: [], acceptUnchecked: [], absentMember: [] };

  beforeAll(() => {
    for (const name of Object.keys(reads) as Array<keyof typeof reads>) found[name] = diagnose(reads[name]);
  });

  it('a consumer that reads label, regex and accept type-checks', () => {
    expect(found.wholeEntry).toEqual([]);
  });

  it('accept is declared optional: calling it unchecked is refused', () => {
    // TS2722: cannot invoke an object which is possibly 'undefined'.
    expect(found.acceptUnchecked).toHaveLength(1);
    expect(found.acceptUnchecked[0]).toMatch(/^TS2722: /);
  });

  it('the entry is not typed loosely: a member it does not have is refused', () => {
    // TS2339: property does not exist on the type.
    expect(found.absentMember).toHaveLength(1);
    expect(found.absentMember[0]).toMatch(/^TS2339: .*notAMemberOfTheEntry/);
  });
});

describe('canonicalCredentialPatternsForTest: the declared type is what the list holds', () => {
  const entries = canonicalCredentialPatternsForTest();

  it('every entry has a label and a regex, and accept is a function or absent', () => {
    expect(entries.length).toBeGreaterThan(0);
    for (const entry of entries) {
      expect(typeof entry.label, entry.label).toBe('string');
      expect(entry.regex, entry.label).toBeInstanceOf(RegExp);
      expect(['function', 'undefined'], entry.label).toContain(typeof entry.accept);
    }
  });

  it('some entries carry accept and some do not, so optional is the right declaration', () => {
    const withAccept = entries.filter((e) => e.accept !== undefined).map((e) => e.label);
    expect(withAccept.length).toBeGreaterThan(0);
    expect(withAccept.length).toBeLessThan(entries.length);
  });

  it('accept, read through the accessor with no cast, answers with a boolean', () => {
    for (const entry of entries) {
      if (entry.accept === undefined) continue;
      expect(typeof entry.accept('', '', 0), entry.label).toBe('boolean');
    }
  });
});
