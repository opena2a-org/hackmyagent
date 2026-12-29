// What the two intent reconcilers return for each shape of finding path
// (#1024): a path relative to the scan root, an absolute path under the scan
// root, and an absolute path outside it.
//
// `reconcileArtifactIntents` feeds the `Artifacts` line of `check` and
// `secure`; `reconcileFindingIntents` feeds `nanomindIntent` in
// `check --json`. Both take paths as strings and compare them without
// reading the disk, so the paths below are literals and the results are the
// same on every machine. An artifact path is relative to the scan root;
// SCAN_ROOT is the folder those paths are relative to, and OUTSIDE is a
// folder that is neither it nor below it.
//
// Every expectation is the value returned by a call with the two arguments
// both callers in src/cli.ts pass today: the labelled items and the findings
// that count against the score.

import { describe, it, expect } from 'vitest';
import {
  modelRuleDisagreement,
  reconcileArtifactIntents,
  reconcileFindingIntents,
  type ArtifactIntent,
} from '../../src/ui/artifact-intent';

const SCAN_ROOT = '/work/agent';
const OUTSIDE = '/other/project';

const HIGH_AND_CRITICAL = ['high', 'critical'] as const;
const BELOW_HIGH = ['medium', 'low', 'info'] as const;

function artifact(path: string, intent: ArtifactIntent) {
  return { path, intent, type: 'soul', capabilityLabels: [], constraintCount: 0, weakConstraintCount: 0 };
}

/** One finding path, and whether it is read as a finding on the artifact. */
interface PathCase {
  name: string;
  file: string;
  onArtifact: boolean;
}

// Finding paths against the artifact `SOUL.md` at the scan root.
const ROOT_ARTIFACT_CASES: PathCase[] = [
  { name: 'a relative path', file: 'SOUL.md', onArtifact: true },
  { name: 'a relative path with a leading ./', file: './SOUL.md', onArtifact: true },
  { name: 'an absolute path under the scan root', file: `${SCAN_ROOT}/SOUL.md`, onArtifact: true },
  { name: 'an absolute path outside the scan root', file: `${OUTSIDE}/SOUL.md`, onArtifact: true },
  { name: 'an absolute path in a folder below the scan root', file: `${SCAN_ROOT}/nested/SOUL.md`, onArtifact: true },
  { name: 'a relative path in a folder below the scan root', file: 'nested/SOUL.md', onArtifact: false },
  { name: 'an absolute path to another file under the scan root', file: `${SCAN_ROOT}/SKILL.md`, onArtifact: false },
  { name: 'an absolute path to a file whose name ends in the artifact name', file: `${OUTSIDE}/NOT-SOUL.md`, onArtifact: false },
];

// Finding paths against the artifact `docs/SKILL.md`, one folder down.
const NESTED_ARTIFACT_CASES: PathCase[] = [
  { name: 'a relative path', file: 'docs/SKILL.md', onArtifact: true },
  { name: 'a relative path with a leading ./', file: './docs/SKILL.md', onArtifact: true },
  { name: 'an absolute path under the scan root', file: `${SCAN_ROOT}/docs/SKILL.md`, onArtifact: true },
  { name: 'an absolute path outside the scan root', file: `${OUTSIDE}/docs/SKILL.md`, onArtifact: true },
  { name: 'an absolute path deeper under the scan root', file: `${SCAN_ROOT}/pkg/docs/SKILL.md`, onArtifact: true },
  { name: 'a relative path to the same name at the scan root', file: 'SKILL.md', onArtifact: false },
  { name: 'an absolute path to the same name at the scan root', file: `${SCAN_ROOT}/SKILL.md`, onArtifact: false },
  { name: 'an absolute path through a folder whose name ends in the artifact folder', file: `${SCAN_ROOT}/olddocs/SKILL.md`, onArtifact: false },
];

const ARTIFACT_TABLES: Array<{ artifactPath: string; cases: PathCase[] }> = [
  { artifactPath: 'SOUL.md', cases: ROOT_ARTIFACT_CASES },
  { artifactPath: 'docs/SKILL.md', cases: NESTED_ARTIFACT_CASES },
];

describe('reconcileArtifactIntents: the label returned for each shape of finding path (#1024)', () => {
  for (const { artifactPath, cases } of ARTIFACT_TABLES) {
    describe(`artifact ${artifactPath}`, () => {
      for (const { name, file, onArtifact } of cases) {
        for (const severity of HIGH_AND_CRITICAL) {
          for (const concerning of ['malicious', 'suspicious'] as const) {
            it(`${concerning} label, ${severity} finding at ${name} (${file}): reads ${onArtifact ? concerning : 'unknown'}`, () => {
              const { artifacts, suppressed } = reconcileArtifactIntents(
                [artifact(artifactPath, concerning)],
                [{ file, severity }],
              );

              if (onArtifact) {
                expect(artifacts[0].intent).toBe(concerning);
                expect(suppressed).toEqual([]);
              } else {
                expect(artifacts[0].intent).toBe('unknown');
                expect(suppressed).toEqual([{ path: artifactPath, rawIntent: concerning }]);
              }
            });
          }

          it(`benign label, ${severity} finding at ${name} (${file}): reads ${onArtifact ? 'unknown' : 'benign'}`, () => {
            const { artifacts, suppressed } = reconcileArtifactIntents(
              [artifact(artifactPath, 'benign')],
              [{ file, severity }],
            );

            if (onArtifact) {
              expect(artifacts[0].intent).toBe('unknown');
              expect(suppressed).toEqual([{ path: artifactPath, rawIntent: 'benign', contradictedBy: 1 }]);
            } else {
              expect(artifacts[0].intent).toBe('benign');
              expect(suppressed).toEqual([]);
            }
          });
        }

        for (const severity of BELOW_HIGH) {
          it(`${severity} finding at ${name} (${file}): malicious reads unknown and benign reads benign`, () => {
            const concerning = reconcileArtifactIntents([artifact(artifactPath, 'malicious')], [{ file, severity }]);
            expect(concerning.artifacts[0].intent).toBe('unknown');
            expect(concerning.suppressed).toEqual([{ path: artifactPath, rawIntent: 'malicious' }]);

            const benign = reconcileArtifactIntents([artifact(artifactPath, 'benign')], [{ file, severity }]);
            expect(benign.artifacts[0].intent).toBe('benign');
            expect(benign.suppressed).toEqual([]);
          });
        }
      }
    });
  }

  it('counts one high or critical finding for each path shape read as the artifact', () => {
    const { artifacts, suppressed } = reconcileArtifactIntents(
      [artifact('SOUL.md', 'benign')],
      [
        { file: 'SOUL.md', severity: 'high' },
        { file: `${SCAN_ROOT}/SOUL.md`, severity: 'critical' },
        { file: `${OUTSIDE}/SOUL.md`, severity: 'high' },
        { file: `${OUTSIDE}/SOUL.md`, severity: 'medium' },
        { file: 'nested/SOUL.md', severity: 'critical' },
      ],
    );

    expect(artifacts[0].intent).toBe('unknown');
    expect(suppressed).toEqual([{ path: 'SOUL.md', rawIntent: 'benign', contradictedBy: 3 }]);
  });

  it('reads each artifact against its own path when two share a file name', () => {
    const { artifacts, suppressed } = reconcileArtifactIntents(
      [artifact('SOUL.md', 'malicious'), artifact('nested/SOUL.md', 'malicious'), artifact('SKILL.md', 'malicious')],
      [{ file: `${SCAN_ROOT}/nested/SOUL.md`, severity: 'high' }],
    );

    expect(artifacts.map(a => a.intent)).toEqual(['malicious', 'malicious', 'unknown']);
    expect(suppressed).toEqual([{ path: 'SKILL.md', rawIntent: 'malicious' }]);
  });

  it('upper-case severities read as their lower-case form on an absolute path', () => {
    for (const file of [`${SCAN_ROOT}/SOUL.md`, `${OUTSIDE}/SOUL.md`]) {
      const { artifacts } = reconcileArtifactIntents([artifact('SOUL.md', 'malicious')], [{ file, severity: 'HIGH' }]);
      expect(artifacts[0].intent, file).toBe('malicious');
    }
  });
});

describe('modelRuleDisagreement: the counts for each shape of finding path (#1024)', () => {
  for (const { name, file, onArtifact } of ROOT_ARTIFACT_CASES) {
    it(`high finding at ${name} (${file})`, () => {
      const findings = [{ file, severity: 'high' }];

      const benign = modelRuleDisagreement([artifact('SOUL.md', 'benign')], findings);
      expect(benign.benignContradictedByRules).toBe(onArtifact ? 1 : 0);
      expect(benign.concerningWithoutRuleFinding).toBe(0);

      const concerning = modelRuleDisagreement([artifact('SOUL.md', 'malicious')], findings);
      expect(concerning.benignContradictedByRules).toBe(0);
      expect(concerning.concerningWithoutRuleFinding).toBe(onArtifact ? 0 : 1);
    });
  }
});

describe('reconcileFindingIntents: the classification returned for each shape of finding path (#1024)', () => {
  const BENIGN = { classification: 'benign' as const, confidence: 0.81, modelVersion: 'nanomind-tme-v0.5.0' };

  function labelled(file: string, severity: string) {
    return { checkId: 'SOUL-001', file, severity, nanomindIntent: BENIGN };
  }

  /** The path of the finding that carries the label, the path of a HIGH or CRITICAL finding, and the result. */
  interface PairCase {
    name: string;
    labelledFile: string;
    corroboratingFile: string;
    contradicted: boolean;
  }

  const PAIRS: PairCase[] = [
    // The labelled finding carries the relative path.
    { name: 'relative label, relative finding', labelledFile: 'SOUL.md', corroboratingFile: 'SOUL.md', contradicted: true },
    { name: 'relative label, relative finding with a leading ./', labelledFile: 'SOUL.md', corroboratingFile: './SOUL.md', contradicted: true },
    { name: 'relative label, absolute finding under the scan root', labelledFile: 'SOUL.md', corroboratingFile: `${SCAN_ROOT}/SOUL.md`, contradicted: true },
    { name: 'relative label, absolute finding outside the scan root', labelledFile: 'SOUL.md', corroboratingFile: `${OUTSIDE}/SOUL.md`, contradicted: true },
    { name: 'relative label, absolute finding in a folder below the scan root', labelledFile: 'SOUL.md', corroboratingFile: `${SCAN_ROOT}/nested/SOUL.md`, contradicted: true },
    { name: 'relative label, relative finding in a folder below the scan root', labelledFile: 'SOUL.md', corroboratingFile: 'nested/SOUL.md', contradicted: false },
    { name: 'relative label, absolute finding on another file', labelledFile: 'SOUL.md', corroboratingFile: `${SCAN_ROOT}/SKILL.md`, contradicted: false },
    // The labelled finding carries an absolute path under the scan root.
    { name: 'absolute label under the scan root, the same absolute finding', labelledFile: `${SCAN_ROOT}/SOUL.md`, corroboratingFile: `${SCAN_ROOT}/SOUL.md`, contradicted: true },
    { name: 'absolute label under the scan root, relative finding', labelledFile: `${SCAN_ROOT}/SOUL.md`, corroboratingFile: 'SOUL.md', contradicted: false },
    { name: 'absolute label under the scan root, absolute finding outside it', labelledFile: `${SCAN_ROOT}/SOUL.md`, corroboratingFile: `${OUTSIDE}/SOUL.md`, contradicted: false },
    // The labelled finding carries an absolute path outside the scan root.
    { name: 'absolute label outside the scan root, the same absolute finding', labelledFile: `${OUTSIDE}/SOUL.md`, corroboratingFile: `${OUTSIDE}/SOUL.md`, contradicted: true },
    { name: 'absolute label outside the scan root, relative finding', labelledFile: `${OUTSIDE}/SOUL.md`, corroboratingFile: 'SOUL.md', contradicted: false },
    { name: 'absolute label outside the scan root, absolute finding under it', labelledFile: `${OUTSIDE}/SOUL.md`, corroboratingFile: `${SCAN_ROOT}/SOUL.md`, contradicted: false },
  ];

  for (const { name, labelledFile, corroboratingFile, contradicted } of PAIRS) {
    for (const severity of HIGH_AND_CRITICAL) {
      it(`${name}, ${severity} (${labelledFile} against ${corroboratingFile}): reads ${contradicted ? 'unknown' : 'benign'}`, () => {
        const findings = [labelled(labelledFile, 'medium')];
        const json = reconcileFindingIntents(findings, [...findings, { file: corroboratingFile, severity }]);

        expect(json).toHaveLength(1);
        if (contradicted) {
          expect(json[0].nanomindIntent).toEqual({
            ...BENIGN,
            classification: 'unknown',
            rawClassification: 'benign',
            contradictedBy: 1,
          });
          expect(json[0].file).toBe(labelledFile);
        } else {
          expect(json[0]).toBe(findings[0]);
          expect(json[0].nanomindIntent).toEqual(BENIGN);
        }
        // The input is left as it was.
        expect(findings[0].nanomindIntent).toEqual(BENIGN);
      });
    }

    for (const severity of BELOW_HIGH) {
      it(`${name}, ${severity} (${labelledFile} against ${corroboratingFile}): reads benign`, () => {
        const findings = [labelled(labelledFile, 'medium')];
        const json = reconcileFindingIntents(findings, [...findings, { file: corroboratingFile, severity }]);
        expect(json[0]).toBe(findings[0]);
      });
    }
  }

  it('a HIGH finding that carries the label reads unknown at each path shape, as its own corroboration', () => {
    for (const file of ['SOUL.md', `${SCAN_ROOT}/SOUL.md`, `${OUTSIDE}/SOUL.md`]) {
      const findings = [labelled(file, 'high')];
      const json = reconcileFindingIntents(findings, findings);
      expect(json[0].nanomindIntent, file).toEqual({
        ...BENIGN,
        classification: 'unknown',
        rawClassification: 'benign',
        contradictedBy: 1,
      });
    }
  });

  it('counts one high or critical finding for each path shape read as the labelled file', () => {
    const findings = [labelled('SOUL.md', 'medium')];
    const json = reconcileFindingIntents(findings, [
      ...findings,
      { file: 'SOUL.md', severity: 'high' },
      { file: `${SCAN_ROOT}/SOUL.md`, severity: 'critical' },
      { file: `${OUTSIDE}/SOUL.md`, severity: 'high' },
      { file: `${OUTSIDE}/SOUL.md`, severity: 'low' },
      { file: 'nested/SOUL.md', severity: 'critical' },
    ]);

    expect(json[0].nanomindIntent?.classification).toBe('unknown');
    expect(json[0].nanomindIntent?.contradictedBy).toBe(3);
  });

  it('gives the JSON classification the Artifacts line gives the same file, for each path shape', () => {
    for (const { name, file, onArtifact } of ROOT_ARTIFACT_CASES) {
      const corroborating = [{ file, severity: 'high' }];
      const findings = [labelled('SOUL.md', 'low')];

      const text = reconcileArtifactIntents([artifact('SOUL.md', 'benign')], corroborating);
      const json = reconcileFindingIntents(findings, [...findings, ...corroborating]);

      expect(text.artifacts[0].intent, name).toBe(onArtifact ? 'unknown' : 'benign');
      expect(json[0].nanomindIntent?.classification, name).toBe(text.artifacts[0].intent);
    }
  });
});
