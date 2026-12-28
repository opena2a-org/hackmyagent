/**
 * DEP-001 reports one finding per package.json that has no lock file, located
 * at that package.json (#1148).
 *
 * On 0.33.2 a Go repository whose only package.json files were test fixtures
 * got one `MEDIUM Dependency Lock File` located at `package-lock.json`, a path
 * that existed nowhere in the tree, and no word of which manifest it meant.
 * The check read the root package.json only.
 *
 * The contract held here:
 *
 *   - every package.json of the tree is read, the root one and each below it;
 *   - a manifest with no package-lock.json, yarn.lock or pnpm-lock.yaml in its
 *     own directory is one MEDIUM finding whose `file` is that manifest;
 *   - the lock file names are in the message, not the location;
 *   - the Verify line tests for the lock file beside the manifest named.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding, ScanResult } from '../../src/hardening/security-check';
import { generateVerifyCommand } from '../../src/ui/verify-command';
import { initThrowawayRepo } from '../helpers/throwaway-repo';
import { tempDir } from '../helpers/temp-dir';

const SCAN_TIMEOUT = 120_000;

const MANIFEST = JSON.stringify({ name: 'fx', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } }, null, 2) + '\n';
const LOCK = JSON.stringify({ name: 'fx', version: '1.0.0', lockfileVersion: 3, packages: {} }, null, 2) + '\n';
const MESSAGE =
  'No lock file beside this package.json (expected package-lock.json, yarn.lock or pnpm-lock.yaml) - dependency versions may vary between installs';

function makeTree(files: Record<string, string>): string {
  const dir = tempDir('hma-dep001-manifests-');
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  initThrowawayRepo(dir);
  return dir;
}

function dep001(findings: SecurityFinding[] | undefined): SecurityFinding[] {
  return (findings ?? []).filter((f) => f.checkId === 'DEP-001');
}

function failingFiles(result: ScanResult): (string | undefined)[] {
  return dep001(result.allFindings)
    .filter((f) => f.passed === false)
    .map((f) => f.file);
}

describe('DEP-001 on a Go tree whose only manifests are two fixtures', () => {
  let result: ScanResult;

  beforeAll(async () => {
    result = await new HardeningScanner().scan({
      targetDir: makeTree({
        'go.mod': 'module example.com/fx\n\ngo 1.22\n',
        'main.go': 'package main\n\nfunc main() {}\n',
        'fixtures/a/package.json': MANIFEST,
        'fixtures/b/package.json': MANIFEST,
      }),
    });
  }, SCAN_TIMEOUT);

  it('reports one MEDIUM finding per manifest, located at that manifest', () => {
    const records = dep001(result.allFindings);
    expect(records).toHaveLength(2);
    expect(records.map((f) => f.file)).toEqual([
      path.join('fixtures', 'a', 'package.json'),
      path.join('fixtures', 'b', 'package.json'),
    ]);
    for (const f of records) {
      expect(f.passed).toBe(false);
      expect(f.severity).toBe('medium');
      expect(f.name).toBe('Dependency Lock File');
      expect(f.notApplicable).toBeUndefined();
      expect(f.line).toBeUndefined();
    }
  });

  it('names the expected lock files in the message, not as the location', () => {
    for (const f of dep001(result.allFindings)) {
      expect(f.message).toBe(MESSAGE);
      expect(f.file).not.toMatch(/package-lock\.json$/);
    }
  });

  it('renders both findings', () => {
    expect(dep001(result.findings).filter((f) => f.passed === false)).toHaveLength(2);
  });
});

describe('DEP-001 on a tree where some manifests have a lock file and some do not', () => {
  let result: ScanResult;

  beforeAll(async () => {
    result = await new HardeningScanner().scan({
      targetDir: makeTree({
        'package.json': MANIFEST,
        'package-lock.json': LOCK,
        'apps/web/package.json': MANIFEST,
        'apps/web/yarn.lock': '# yarn lockfile v1\n',
        'apps/api/package.json': MANIFEST,
        'apps/api/pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
        'tools/gen/package.json': MANIFEST,
        '.config/hooks/package.json': MANIFEST,
        'deep/a/b/c/d/e/f/g/h/i/j/k/l/package.json': MANIFEST,
      }),
    });
  }, SCAN_TIMEOUT);

  it('reports exactly the manifests with no lock file in their own directory', () => {
    expect(failingFiles(result)).toEqual(
      [
        path.join('.config', 'hooks', 'package.json'),
        path.join('deep', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'package.json'),
        path.join('tools', 'gen', 'package.json'),
      ].sort(),
    );
  });

  it('carries no passing record beside the failing ones', () => {
    expect(dep001(result.allFindings).filter((f) => f.passed !== false)).toHaveLength(0);
  });
});

describe('DEP-001 on a root manifest with no lock file and a nested one with its own', () => {
  let result: ScanResult;

  beforeAll(async () => {
    result = await new HardeningScanner().scan({
      targetDir: makeTree({
        'package.json': MANIFEST,
        'sub/package.json': MANIFEST,
        'sub/package-lock.json': LOCK,
      }),
    });
  }, SCAN_TIMEOUT);

  it('reports the root manifest, located at package.json', () => {
    const records = dep001(result.allFindings);
    expect(records).toHaveLength(1);
    expect(records[0].file).toBe('package.json');
    expect(records[0].passed).toBe(false);
    expect(records[0].severity).toBe('medium');
    expect(records[0].message).toBe(MESSAGE);
  });
});

describe('DEP-001 when every manifest of the tree has a lock file', () => {
  let result: ScanResult;

  beforeAll(async () => {
    result = await new HardeningScanner().scan({
      targetDir: makeTree({
        'go.mod': 'module example.com/fx\n\ngo 1.22\n',
        'fixtures/a/package.json': MANIFEST,
        'fixtures/a/package-lock.json': LOCK,
      }),
    });
  }, SCAN_TIMEOUT);

  it('emits one measured pass and no failing record', () => {
    const records = dep001(result.allFindings);
    expect(records).toHaveLength(1);
    expect(records[0].passed).toBe(true);
    expect(records[0].notApplicable).toBeUndefined();
    expect(records[0].message).toBe('Dependency lock file present');
  });
});

describe('DEP-001 Verify line for a finding located at a package.json', () => {
  it('tests for the lock file beside the manifest the finding names', () => {
    expect(generateVerifyCommand({ checkId: 'DEP-001', file: 'package.json' }, '/srv/scan/proj')).toBe(
      'test -e /srv/scan/proj/package-lock.json || echo "package-lock.json absent"',
    );
    expect(generateVerifyCommand({ checkId: 'DEP-001', file: 'fixtures/a/package.json' }, '/srv/scan/proj')).toBe(
      'test -e /srv/scan/proj/fixtures/a/package-lock.json || echo "package-lock.json absent"',
    );
    expect(generateVerifyCommand({ checkId: 'DEP-001', file: 'fixtures/a/package.json' })).toBe(
      `test -e 'fixtures/a/package-lock.json' || echo "package-lock.json absent"`,
    );
    expect(generateVerifyCommand({ checkId: 'DEP-001', file: 'my fixtures/package.json' }, '/srv/scan/proj')).toBe(
      `test -e '/srv/scan/proj/my fixtures/package-lock.json' || echo "package-lock.json absent"`,
    );
  });

  it('gives no command when the directory of the manifest cannot be quoted', () => {
    expect(generateVerifyCommand({ checkId: 'DEP-001', file: 'a\nb/package.json' }, '/srv/scan/proj')).toBeUndefined();
    expect(generateVerifyCommand({ checkId: 'DEP-001', file: 'a\u200db/package.json' }, '/srv/scan/proj')).toBeUndefined();
  });

  it('leaves SANDBOX-001 on the path its record names', () => {
    expect(generateVerifyCommand({ checkId: 'SANDBOX-001', file: 'package.json' }, '/srv/scan/proj')).toBe(
      'test -e /srv/scan/proj/package.json || echo "Dockerfile absent"',
    );
  });
});
