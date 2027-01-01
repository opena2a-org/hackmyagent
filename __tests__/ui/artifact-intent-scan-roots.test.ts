// The intent label of a file, read against the scan roots (#1024).
//
// `reconcileArtifactIntents`, `modelRuleDisagreement` and
// `reconcileFindingIntents` take the scan roots as one more, optional
// argument: a list of absolute paths. With roots, a finding that carries an
// absolute path is a finding on an artifact only when that path is a root
// joined with the artifact's relative path. Without roots the three read an
// absolute path by its trailing segments, as
// artifact-intent-finding-paths.test.ts holds.
//
// The functions compare strings and read no disk, so the paths below are
// literals. `scanRootsOf` is what a caller takes the roots with; it is handed
// the two resolvers of a real path and asks each for the scanned directory,
// once.
//
// Only the label moves. The findings handed in come back as they were, with
// their severities; the last block holds that.

import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import {
  modelRuleDisagreement,
  reconcileArtifactIntents,
  reconcileFindingIntents,
  type ArtifactIntent,
} from '../../src/ui/artifact-intent';
import { scanRootsOf } from '../../src/ui/scan-roots';
import type { RealpathFns } from '../../src/hardening/on-disk-spelling';

const SCAN_ROOT = '/work/agent';
const OUTSIDE = '/other/project';

const HIGH_AND_CRITICAL = ['high', 'critical'] as const;
const BELOW_HIGH = ['medium', 'low', 'info'] as const;

function artifact(artifactPath: string, intent: ArtifactIntent) {
  return { path: artifactPath, intent, type: 'soul', capabilityLabels: [], constraintCount: 0, weakConstraintCount: 0 };
}

const BENIGN = { classification: 'benign' as const, confidence: 0.81, modelVersion: 'nanomind-tme-v0.5.0' };

function labelled(file: string, severity: string) {
  return { checkId: 'AST-GOV-004', file, severity, passed: false, nanomindIntent: { ...BENIGN } };
}

/** The same scan root, given in each form a caller can hand it over in. */
const ROOT_FORMS: Array<{ name: string; roots: string[] }> = [
  { name: 'the plain root', roots: [SCAN_ROOT] },
  { name: 'a root with a trailing slash', roots: [`${SCAN_ROOT}/`] },
  { name: 'a root with .. segments', roots: ['/work/tmp/../agent/sub/..'] },
  { name: 'a root with a doubled separator and a . segment', roots: ['/work//./agent'] },
  { name: 'the second root of two', roots: ['/private/work/agent', SCAN_ROOT] },
  { name: 'the first root of two', roots: [SCAN_ROOT, '/private/work/agent'] },
];

describe('with the scan roots, a finding outside every root is not a finding on the artifact (#1024)', () => {
  it('a HIGH finding at an absolute path outside the root, ending in the artifact path, leaves benign as benign', () => {
    const { artifacts, suppressed } = reconcileArtifactIntents(
      [artifact('SOUL.md', 'benign')],
      [{ file: `${OUTSIDE}/SOUL.md`, severity: 'high' }],
      [SCAN_ROOT],
    );

    expect(artifacts[0].intent).toBe('benign');
    expect(suppressed).toEqual([]);
  });

  it('the same finding counts no disagreement', () => {
    const block = modelRuleDisagreement(
      [artifact('SOUL.md', 'benign')],
      [{ file: `${OUTSIDE}/SOUL.md`, severity: 'high' }],
      undefined,
      [SCAN_ROOT],
    );

    expect(block.benignContradictedByRules).toBe(0);
    expect(block.concerningWithoutRuleFinding).toBe(0);
  });

  it('the same finding under the root reads unknown and counts one disagreement', () => {
    const findings = [{ file: `${SCAN_ROOT}/SOUL.md`, severity: 'high' }];
    const { artifacts, suppressed } = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], findings, [SCAN_ROOT]);

    expect(artifacts[0].intent).toBe('unknown');
    expect(suppressed).toEqual([{ path: 'SOUL.md', rawIntent: 'benign', contradictedBy: 1 }]);
    expect(modelRuleDisagreement([artifact('SOUL.md', 'benign')], findings, undefined, [SCAN_ROOT]).benignContradictedByRules).toBe(1);
  });

  for (const { name, roots } of ROOT_FORMS) {
    for (const severity of HIGH_AND_CRITICAL) {
      it(`${name} (${roots.join(', ')}), ${severity}: under it reads unknown, outside it reads benign`, () => {
        const under = reconcileArtifactIntents(
          [artifact('SOUL.md', 'benign')],
          [{ file: `${SCAN_ROOT}/SOUL.md`, severity }],
          roots,
        );
        expect(under.artifacts[0].intent).toBe('unknown');
        expect(under.suppressed).toEqual([{ path: 'SOUL.md', rawIntent: 'benign', contradictedBy: 1 }]);

        const outside = reconcileArtifactIntents(
          [artifact('SOUL.md', 'benign')],
          [{ file: `${OUTSIDE}/SOUL.md`, severity }],
          roots,
        );
        expect(outside.artifacts[0].intent).toBe('benign');
        expect(outside.suppressed).toEqual([]);
      });

      it(`${name} (${roots.join(', ')}), ${severity}: the counts follow the label`, () => {
        const under = modelRuleDisagreement(
          [artifact('SOUL.md', 'benign'), artifact('SKILL.md', 'malicious')],
          [{ file: `${SCAN_ROOT}/SOUL.md`, severity }, { file: `${SCAN_ROOT}/SKILL.md`, severity }],
          undefined,
          roots,
        );
        expect(under.benignContradictedByRules).toBe(1);
        expect(under.concerningWithoutRuleFinding).toBe(0);

        const outside = modelRuleDisagreement(
          [artifact('SOUL.md', 'benign'), artifact('SKILL.md', 'malicious')],
          [{ file: `${OUTSIDE}/SOUL.md`, severity }, { file: `${OUTSIDE}/SKILL.md`, severity }],
          undefined,
          roots,
        );
        expect(outside.benignContradictedByRules).toBe(0);
        expect(outside.concerningWithoutRuleFinding).toBe(1);
      });
    }
  }

  it('a malicious or suspicious label is kept by a finding under the root and not by one outside it', () => {
    for (const concerning of ['malicious', 'suspicious'] as const) {
      const under = reconcileArtifactIntents(
        [artifact('SOUL.md', concerning)],
        [{ file: `${SCAN_ROOT}/SOUL.md`, severity: 'high' }],
        [SCAN_ROOT],
      );
      expect(under.artifacts[0].intent).toBe(concerning);
      expect(under.suppressed).toEqual([]);

      const outside = reconcileArtifactIntents(
        [artifact('SOUL.md', concerning)],
        [{ file: `${OUTSIDE}/SOUL.md`, severity: 'high' }],
        [SCAN_ROOT],
      );
      expect(outside.artifacts[0].intent).toBe('unknown');
      expect(outside.suppressed).toEqual([{ path: 'SOUL.md', rawIntent: concerning }]);
    }
  });

  it('reads an absolute finding path after path.normalize', () => {
    for (const file of [
      `${SCAN_ROOT}/./SOUL.md`,
      `${SCAN_ROOT}/docs/../SOUL.md`,
      '/work//agent/SOUL.md',
      '/work/tmp/../agent/SOUL.md',
    ]) {
      const { artifacts } = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], [{ file, severity: 'high' }], [SCAN_ROOT]);
      expect(artifacts[0].intent, file).toBe('unknown');
    }
  });

  it('a file one folder down is a finding on the artifact of that folder, not on the one at the root', () => {
    const findings = [{ file: `${SCAN_ROOT}/nested/SOUL.md`, severity: 'high' }];
    const { artifacts, suppressed } = reconcileArtifactIntents(
      [artifact('SOUL.md', 'benign'), artifact('nested/SOUL.md', 'benign'), artifact('SKILL.md', 'benign')],
      findings,
      [SCAN_ROOT],
    );

    expect(artifacts.map(a => a.intent)).toEqual(['benign', 'unknown', 'benign']);
    expect(suppressed).toEqual([{ path: 'nested/SOUL.md', rawIntent: 'benign', contradictedBy: 1 }]);
  });

  it('a folder whose name starts with the root name is outside the root', () => {
    for (const file of ['/work/agent-old/SOUL.md', '/work/agentSOUL.md', '/work/SOUL.md', '/SOUL.md']) {
      const { artifacts } = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], [{ file, severity: 'high' }], [SCAN_ROOT]);
      expect(artifacts[0].intent, file).toBe('benign');
    }
  });

  it('counts the findings at a relative path and under a root, and none outside', () => {
    const { artifacts, suppressed } = reconcileArtifactIntents(
      [artifact('SOUL.md', 'benign')],
      [
        { file: 'SOUL.md', severity: 'high' },
        { file: `${SCAN_ROOT}/SOUL.md`, severity: 'critical' },
        { file: '/private/work/agent/SOUL.md', severity: 'high' },
        { file: `${OUTSIDE}/SOUL.md`, severity: 'high' },
        { file: `${OUTSIDE}/SOUL.md`, severity: 'critical' },
        { file: `${SCAN_ROOT}/SOUL.md`, severity: 'medium' },
        { file: 'nested/SOUL.md', severity: 'critical' },
      ],
      [SCAN_ROOT, '/private/work/agent'],
    );

    expect(artifacts[0].intent).toBe('unknown');
    expect(suppressed).toEqual([{ path: 'SOUL.md', rawIntent: 'benign', contradictedBy: 3 }]);
  });

  it('a finding below HIGH changes no label, under a root or outside', () => {
    for (const severity of BELOW_HIGH) {
      for (const file of [`${SCAN_ROOT}/SOUL.md`, `${OUTSIDE}/SOUL.md`, 'SOUL.md']) {
        const benign = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], [{ file, severity }], [SCAN_ROOT]);
        expect(benign.artifacts[0].intent, `${severity} ${file}`).toBe('benign');
        const concerning = reconcileArtifactIntents([artifact('SOUL.md', 'malicious')], [{ file, severity }], [SCAN_ROOT]);
        expect(concerning.artifacts[0].intent, `${severity} ${file}`).toBe('unknown');
      }
    }
  });
});

describe('with the scan roots, a relative finding path is read as it is without them (#1024)', () => {
  const RELATIVE: Array<{ artifactPath: string; file: string }> = [
    { artifactPath: 'SOUL.md', file: 'SOUL.md' },
    { artifactPath: 'SOUL.md', file: './SOUL.md' },
    { artifactPath: 'SOUL.md', file: 'nested/SOUL.md' },
    { artifactPath: 'SOUL.md', file: 'SKILL.md' },
    { artifactPath: 'docs/SKILL.md', file: 'docs/SKILL.md' },
    { artifactPath: 'docs/SKILL.md', file: './docs/SKILL.md' },
    { artifactPath: 'docs/SKILL.md', file: 'SKILL.md' },
    { artifactPath: './SOUL.md', file: 'SOUL.md' },
  ];

  for (const { artifactPath, file } of RELATIVE) {
    it(`artifact ${artifactPath}, finding ${file}`, () => {
      for (const intent of ['benign', 'malicious', 'suspicious', 'unknown'] as const) {
        for (const severity of [...HIGH_AND_CRITICAL, ...BELOW_HIGH]) {
          const without = reconcileArtifactIntents([artifact(artifactPath, intent)], [{ file, severity }]);
          const withRoots = reconcileArtifactIntents([artifact(artifactPath, intent)], [{ file, severity }], [SCAN_ROOT]);
          expect(withRoots, `${intent} ${severity}`).toEqual(without);
        }
      }
    });
  }

  it('the two relative spellings of the artifact read unknown', () => {
    for (const file of ['SOUL.md', './SOUL.md']) {
      const { artifacts } = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], [{ file, severity: 'high' }], [SCAN_ROOT]);
      expect(artifacts[0].intent, file).toBe('unknown');
    }
  });
});

describe('a list with no root in it is read as no list (#1024)', () => {
  const NO_ROOTS: Array<{ name: string; roots: string[] | undefined }> = [
    { name: 'no list', roots: undefined },
    { name: 'an empty list', roots: [] },
    { name: 'a list of relative paths', roots: ['work/agent', '.'] },
  ];

  for (const { name, roots } of NO_ROOTS) {
    it(`${name}: an absolute path is read by its trailing segments`, () => {
      for (const file of [`${SCAN_ROOT}/SOUL.md`, `${OUTSIDE}/SOUL.md`, `${SCAN_ROOT}/nested/SOUL.md`]) {
        const findings = [{ file, severity: 'high' }];
        const text = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], findings, roots);
        expect(text.artifacts[0].intent, file).toBe('unknown');
        expect(text).toEqual(reconcileArtifactIntents([artifact('SOUL.md', 'benign')], findings));

        expect(modelRuleDisagreement([artifact('SOUL.md', 'benign')], findings, undefined, roots))
          .toEqual(modelRuleDisagreement([artifact('SOUL.md', 'benign')], findings));

        const labelledFindings = [labelled('SOUL.md', 'medium')];
        expect(reconcileFindingIntents(labelledFindings, [...labelledFindings, ...findings], roots))
          .toEqual(reconcileFindingIntents(labelledFindings, [...labelledFindings, ...findings]));
      }
    });
  }

  it('a relative entry beside a root is not a root', () => {
    const { artifacts } = reconcileArtifactIntents(
      [artifact('SOUL.md', 'benign')],
      [{ file: `${OUTSIDE}/SOUL.md`, severity: 'high' }],
      ['other/project', SCAN_ROOT],
    );
    expect(artifacts[0].intent).toBe('benign');
  });
});

describe('reconcileFindingIntents with the scan roots (#1024)', () => {
  const CONTRADICTED = { ...BENIGN, classification: 'unknown', rawClassification: 'benign', contradictedBy: 1 };

  for (const { name, roots } of ROOT_FORMS) {
    it(`${name} (${roots.join(', ')}): a HIGH finding under it reads unknown, one outside it reads benign`, () => {
      const findings = [labelled('SOUL.md', 'medium')];

      const under = reconcileFindingIntents(findings, [...findings, { file: `${SCAN_ROOT}/SOUL.md`, severity: 'high' }], roots);
      expect(under[0].nanomindIntent).toEqual(CONTRADICTED);
      expect(under[0].file).toBe('SOUL.md');

      const outside = reconcileFindingIntents(findings, [...findings, { file: `${OUTSIDE}/SOUL.md`, severity: 'high' }], roots);
      expect(outside[0]).toBe(findings[0]);
      expect(outside[0].nanomindIntent).toEqual(BENIGN);
    });
  }

  it('a labelled finding with an absolute path under one root is read against a finding under the other', () => {
    const roots = [SCAN_ROOT, '/private/work/agent'];
    const findings = [labelled(`${SCAN_ROOT}/SOUL.md`, 'medium')];

    const sameFile = reconcileFindingIntents(findings, [...findings, { file: '/private/work/agent/SOUL.md', severity: 'high' }], roots);
    expect(sameFile[0].nanomindIntent).toEqual(CONTRADICTED);

    const otherFile = reconcileFindingIntents(findings, [...findings, { file: '/private/work/agent/SKILL.md', severity: 'high' }], roots);
    expect(otherFile[0]).toBe(findings[0]);

    const outside = reconcileFindingIntents(findings, [...findings, { file: `${OUTSIDE}/SOUL.md`, severity: 'high' }], roots);
    expect(outside[0]).toBe(findings[0]);
  });

  it('a HIGH finding that carries the label reads unknown at each path shape, as its own corroboration', () => {
    for (const file of ['SOUL.md', `${SCAN_ROOT}/SOUL.md`, `${OUTSIDE}/SOUL.md`]) {
      const findings = [labelled(file, 'high')];
      const json = reconcileFindingIntents(findings, findings, [SCAN_ROOT]);
      expect(json[0].nanomindIntent, file).toEqual(CONTRADICTED);
    }
  });

  it('gives the JSON classification the Artifacts line gives the same file, for each path shape', () => {
    const SHAPES: Array<{ file: string; onArtifact: boolean }> = [
      { file: 'SOUL.md', onArtifact: true },
      { file: './SOUL.md', onArtifact: true },
      { file: `${SCAN_ROOT}/SOUL.md`, onArtifact: true },
      { file: `${OUTSIDE}/SOUL.md`, onArtifact: false },
      { file: `${SCAN_ROOT}/nested/SOUL.md`, onArtifact: false },
      { file: 'nested/SOUL.md', onArtifact: false },
      { file: `${SCAN_ROOT}/SKILL.md`, onArtifact: false },
    ];
    for (const { file, onArtifact } of SHAPES) {
      const corroborating = [{ file, severity: 'high' }];
      const findings = [labelled('SOUL.md', 'low')];

      const text = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], corroborating, [SCAN_ROOT]);
      const json = reconcileFindingIntents(findings, [...findings, ...corroborating], [SCAN_ROOT]);

      expect(text.artifacts[0].intent, file).toBe(onArtifact ? 'unknown' : 'benign');
      expect(json[0].nanomindIntent?.classification, file).toBe(text.artifacts[0].intent);
    }
  });
});

describe('the roots move a label and nothing else (#1024)', () => {
  it('every finding comes back with its severity, its path and its check, whatever the roots', () => {
    const corroborating = [
      { checkId: 'AST-PROMPT-001', file: `${OUTSIDE}/SOUL.md`, severity: 'high', passed: false },
      { checkId: 'AST-PROMPT-003', file: `${SCAN_ROOT}/SOUL.md`, severity: 'critical', passed: false },
      { checkId: 'GIT-001', file: '.gitignore', severity: 'low', passed: false },
    ];
    const findings = [labelled('SOUL.md', 'medium'), labelled('SKILL.md', 'high'), ...corroborating];
    const before = JSON.parse(JSON.stringify(findings));
    const roots = [SCAN_ROOT];

    for (const given of [undefined, roots, [OUTSIDE]]) {
      const out = reconcileFindingIntents(findings, findings, given);
      expect(out).toHaveLength(findings.length);
      expect(out.map(({ nanomindIntent: _label, ...rest }) => rest))
        .toEqual(before.map(({ nanomindIntent: _label, ...rest }: Record<string, unknown>) => rest));
    }
    // Neither the findings nor the roots handed in are changed.
    expect(findings).toEqual(before);
    expect(roots).toEqual([SCAN_ROOT]);
  });

  it('the artifacts come back in order with every field but the intent', () => {
    const artifacts = [artifact('SOUL.md', 'benign'), artifact('SKILL.md', 'malicious')];
    const before = JSON.parse(JSON.stringify(artifacts));
    const out = reconcileArtifactIntents(artifacts, [{ file: `${SCAN_ROOT}/SOUL.md`, severity: 'high' }], [SCAN_ROOT]);

    expect(out.artifacts.map(({ intent: _label, ...rest }) => rest))
      .toEqual(before.map(({ intent: _label, ...rest }: Record<string, unknown>) => rest));
    expect(out.artifacts.map(a => a.intent)).toEqual(['unknown', 'unknown']);
    expect(artifacts).toEqual(before);
  });
});

/** The two resolvers a caller hands over, from the real filesystem. */
const DISK: RealpathFns = {
  typed: p => fs.realpathSync(p),
  native: p => fs.realpathSync.native(p),
};

/** Both resolvers give the same answer. */
function both(realpath: (p: string) => string): RealpathFns {
  return { typed: realpath, native: realpath };
}

describe('scanRootsOf: the roots a caller takes for one scan (#1024)', () => {
  it('gives the absolute path alone when both real paths are the same', () => {
    expect(scanRootsOf(SCAN_ROOT, both(p => p))).toEqual([SCAN_ROOT]);
  });

  it('gives the real path as a second root when it differs', () => {
    expect(scanRootsOf(SCAN_ROOT, both(() => '/private/work/agent'))).toEqual([SCAN_ROOT, '/private/work/agent']);
  });

  it('gives the real path as typed, then the one on disk, when all three differ', () => {
    const roots = scanRootsOf(SCAN_ROOT, { typed: () => '/private/work/agent', native: () => '/private/Work/Agent' });
    expect(roots).toEqual([SCAN_ROOT, '/private/work/agent', '/private/Work/Agent']);
  });

  it('gives the absolute path alone when neither real path can be read', () => {
    expect(scanRootsOf(SCAN_ROOT, both(() => { throw new Error('ENOENT'); }))).toEqual([SCAN_ROOT]);
  });

  it('a resolver that throws adds nothing, and the other still gives its root', () => {
    const fails = () => { throw new Error('ENOENT'); };
    expect(scanRootsOf(SCAN_ROOT, { typed: fails, native: () => '/private/work/agent' }))
      .toEqual([SCAN_ROOT, '/private/work/agent']);
    expect(scanRootsOf(SCAN_ROOT, { typed: () => '/private/work/agent', native: fails }))
      .toEqual([SCAN_ROOT, '/private/work/agent']);
  });

  it('makes a relative directory absolute before it reads each real path, once', () => {
    const typed: string[] = [];
    const native: string[] = [];
    const roots = scanRootsOf(path.join('work', 'agent'), {
      typed: p => { typed.push(p); return p; },
      native: p => { native.push(p); return p; },
    });

    expect(roots).toEqual([path.resolve('work', 'agent')]);
    expect(typed).toEqual([path.resolve('work', 'agent')]);
    expect(native).toEqual([path.resolve('work', 'agent')]);
  });

  it('a directory typed in another letter case: two roots, and a HIGH finding under either is on the artifact', () => {
    // What a filesystem that folds case answers: the real path as typed is
    // the path as given, and the one on disk is spelled in another case.
    const typedAs = '/work/AGENT';
    const onDisk = '/work/agent';
    const roots = scanRootsOf(typedAs, { typed: p => p, native: () => onDisk });
    expect(roots).toEqual([typedAs, onDisk]);

    for (const root of roots) {
      const { artifacts, suppressed } = reconcileArtifactIntents(
        [artifact('SOUL.md', 'benign')],
        [{ file: `${root}/SOUL.md`, severity: 'high' }],
        roots,
      );
      expect(artifacts[0].intent, root).toBe('unknown');
      expect(suppressed, root).toEqual([{ path: 'SOUL.md', rawIntent: 'benign', contradictedBy: 1 }]);
      expect(modelRuleDisagreement(
        [artifact('SOUL.md', 'benign')],
        [{ file: `${root}/SOUL.md`, severity: 'high' }],
        undefined,
        roots,
      ).benignContradictedByRules, root).toBe(1);
    }
  });

  it('gives a directory reached through a symbolic link both spellings', () => {
    const parent = tempDir('hma-scan-roots-');
    const real = path.join(parent, 'real');
    const link = path.join(parent, 'link');
    fs.mkdirSync(real);
    fs.symlinkSync(real, link, 'dir');

    const roots = scanRootsOf(link, DISK);
    expect(roots[0]).toBe(link);
    expect(roots).toContain(fs.realpathSync(real));
    expect(roots).toEqual([...new Set([link, fs.realpathSync(link), fs.realpathSync.native(link)])]);
    expect(roots.length).toBeGreaterThanOrEqual(2);

    // A HIGH finding that names the file by either spelling is on the artifact.
    for (const root of roots) {
      const { artifacts } = reconcileArtifactIntents(
        [artifact('SOUL.md', 'benign')],
        [{ file: path.join(root, 'SOUL.md'), severity: 'high' }],
        roots,
      );
      expect(artifacts[0].intent, root).toBe('unknown');
    }
  });

  it('gives a directory that is not there its absolute path alone', () => {
    const missing = path.join(tempDir('hma-scan-roots-'), 'absent');
    expect(scanRootsOf(missing, DISK)).toEqual([missing]);
  });
});
