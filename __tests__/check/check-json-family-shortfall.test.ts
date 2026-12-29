/**
 * #589 — `check <dir> --json` listed `credentials` in
 * `coverage.semanticFamilyCoverage.partial[].familiesExamined` with nothing
 * beside it, where the text report prints the analyzer-family shortfall on
 * the Surfaces line. Each partial class now carries a `shortfall` sentence in
 * the same words, and a class that lists `credentials` says that it is the
 * semantic credential family only.
 *
 * Spawn-based, on the issue's own tree: the sentence has to reach the payload,
 * not only the roll-up that words it.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

interface PartialClass {
  route: string;
  familiesExamined: string[];
  singleChecksExamined?: string[];
  artifacts: number;
  examplePaths: string[];
  shortfall?: string;
}

const CREDENTIAL_NOTE =
  ' The credential family listed here is the semantic credential analysis only, ' +
  "not the scan's credential coverage, which the static credential checks report separately.";

function partialOf(command: 'check' | 'secure', files: Record<string, string>): PartialClass[] {
  const dir = tempDir('hma-family-shortfall-');
  for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content);
  const args = command === 'check' ? ['check', dir, '--no-registry', '--json'] : ['secure', dir, '--json'];
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 180_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, HOME: tempDir('hma-family-shortfall-home-'), OPENA2A_TELEMETRY: 'off', NO_COLOR: '1' },
  });
  if (r.error) throw r.error;
  return JSON.parse(r.stdout).coverage.semanticFamilyCoverage.partial;
}

// The tree of the issue: package metadata and one source file holding a
// token-shaped literal (a fixture value, forty repeats of one letter).
const ISSUE_TREE = {
  'package.json': '{"name":"t","version":"1.0.0"}',
  'config.js': `const K = "sk-ant-FAKE-${'a'.repeat(40)}";\n`,
};

describe('#589 --json gives each partial analyzer-family class its shortfall', { timeout: 300_000 }, () => {
  beforeAll(assertDistFresh);

  it('check: every class that lists credentials says which families did not run and what the credential family is', () => {
    const partial = partialOf('check', ISSUE_TREE);
    const withCredentials = partial.filter((g) => g.familiesExamined.includes('credentials'));
    expect(withCredentials.flatMap((g) => g.examplePaths).sort()).toEqual(['config.js', 'package.json']);

    const source = partial.find((g) => g.examplePaths.includes('config.js'))!;
    expect(source.familiesExamined).toEqual(['credentials', 'code']);
    expect(source.shortfall).toBe(
      '2 of 7 analyzer families examined this artifact — capability, governance, scope, ' +
        'prompt and steganography analysis did not run.' + CREDENTIAL_NOTE,
    );

    const metadata = partial.find((g) => g.examplePaths.includes('package.json'))!;
    expect(metadata.familiesExamined).toEqual(['credentials', 'stego']);
    expect(metadata.singleChecksExamined).toEqual(['AST-INJECT-001']);
    expect(metadata.shortfall).toBe(
      '2 of 7 analyzer families examined this artifact — capability, governance, scope, ' +
        'prompt and code analysis did not run, apart from the check AST-INJECT-001.' + CREDENTIAL_NOTE,
    );
  });

  it('secure: the same classes carry the same sentences', () => {
    const partial = partialOf('secure', ISSUE_TREE);
    expect(partial.length).toBeGreaterThan(0);
    for (const group of partial) {
      expect(typeof group.shortfall, `no shortfall on ${group.examplePaths.join(', ')}`).toBe('string');
      expect(group.shortfall).toContain('analyzer famil');
      expect(group.shortfall!.endsWith(CREDENTIAL_NOTE)).toBe(group.familiesExamined.includes('credentials'));
    }
  });

  it('no partial class stands without a shortfall, whatever it lists', () => {
    const partial = partialOf('check', { ...ISSUE_TREE, 'package-lock.json': '{ "lockfileVersion": 3 }\n' });
    const lock = partial.find((g) => g.examplePaths.includes('package-lock.json'))!;
    expect(lock.familiesExamined).toEqual([]);
    expect(lock.shortfall).toBe('no analyzer family examined this artifact.');
    for (const group of partial) expect(group.shortfall, group.examplePaths.join(', ')).toBeTruthy();
  });
});
