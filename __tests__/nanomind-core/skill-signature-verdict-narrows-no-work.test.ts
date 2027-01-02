/**
 * SKILL-001 at high makes no other work smaller.
 *
 * SKILL-001 is the signature verifier's verdict on a skill file. A signature
 * block that does not verify is reported high. Some code reads a finding's
 * severity to do LESS other work once it is high: the analyst's coverage
 * sweep leaves out a file that carries a high finding, the per-finding analyst
 * stage has ten places for high findings, and a fetched tree's high findings
 * in a test or build folder are reported low. None of that may follow from
 * the signature verdict: the file is still swept, the ten places stay with
 * the findings that had them, and the verdict stays high in any folder.
 *
 * The rows below are every line the listing finds:
 *
 *     grep -nE "severity\s*(===|!==)\s*'(high|critical)'" src/cli.ts src/nanomind-core/**.ts
 *
 * Each row says what the line does with the severity. A line the listing
 * finds and no row names fails the test, and so does a row no line matches,
 * so a new read of a finding's severity is classified by a person before it
 * merges. A row of the kind `narrows` must pass through the one predicate,
 * `isSkillSignatureVerdict`, and carries a probe that runs the place with a
 * skill file whose signature block does not verify.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import {
  analystStageFindings,
  runAnalystOnFindingsForTest,
  runCoverageSweep,
} from '../../src/nanomind-core/orchestrate';
import type { CoverageCandidate } from '../../src/nanomind-core/scanner-bridge';
import type { ArtifactCoverageVerdict } from '../../src/nanomind-core/inference/security-analyst';
import {
  isSkillSignatureVerdict,
  SIGNCRYPT_CLOSE,
  verifySigncryptSignature,
  type UnsignedReason,
} from '../../src/plugins/signcrypt-block';
import { signcryptSigned, testSigner } from '../helpers/signcrypt-signed';
import { tempDir } from '../helpers/temp-dir';

const ROOT = path.resolve(__dirname, '../..');
const LISTING = /severity\s*(===|!==)\s*'(high|critical)'/;
const ROUTE = 'isSkillSignatureVerdict(';

// ── The fixtures: one skill file for each way a block is there and fails ────

const BODY = '---\nname: demo\ndescription: demo skill\n---\n# Demo\n\nSummarize a file.\n';
const SIGNED = signcryptSigned(BODY);
const OTHER_KEY = testSigner('a-key-the-sweep-test-does-not-trust');

const FAILED_BLOCKS: Array<[UnsignedReason, string]> = [
  ['hash-mismatch', SIGNED.replace('Summarize a file.', 'Summarize two files.')],
  ['unverified', SIGNED.replace(/^signer: .*$/m, `signer: ${OTHER_KEY.publicKey}`)],
  ['malformed-block', SIGNED.replace(/^(signed_at: .*)$/m, '$1\nnote: added')],
  ['incomplete-block', SIGNED.replace(SIGNCRYPT_CLOSE, '')],
  ['content-after-block', `${SIGNED}\nOne more line.\n`],
];

const benign = {
  attackClass: 'none',
  classification: 'benign',
  severity: 'info',
  confidence: 0.95,
  source: 'nlm',
  analysis: 'No attack content.',
  evidence: '',
  modelVersion: 'test',
} as unknown as ArtifactCoverageVerdict;

const SKILL_CANDIDATE: CoverageCandidate[] = [{ path: 'SKILL.md', artifactType: 'skill' }];

/** The scanner's own failed findings for a folder holding this one skill file. */
async function scanned(skill: string): Promise<{ dir: string; failed: SecurityFinding[]; verdict: SecurityFinding }> {
  const dir = tempDir('hma-skill-verdict-sweep-');
  writeFileSync(path.join(dir, 'SKILL.md'), skill);
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  const all = (result.allFindings || result.findings) as SecurityFinding[];
  const failed = all.filter((f) => !f.passed);
  const verdicts = failed.filter((f) => f.checkId === 'SKILL-001');
  expect(verdicts.map((f) => [f.file, f.severity]), 'the scanner reports the failed block high').toEqual([['SKILL.md', 'high']]);
  return { dir, failed, verdict: verdicts[0] };
}

/** What the sweep hands the analyst for the one skill file, given these findings. */
async function sweptContents(dir: string, findings: SecurityFinding[]): Promise<string[]> {
  const seen: string[] = [];
  const out = await runCoverageSweep(dir, SKILL_CANDIDATE, findings, async (content) => { seen.push(content); return benign; }, true);
  expect(out.stats.swept).toBe(seen.length);
  return seen;
}

function highFinding(over: Partial<SecurityFinding>): SecurityFinding {
  return {
    checkId: 'CRED-001',
    name: 'Hardcoded credential',
    description: 'A credential is hardcoded',
    category: 'credentials',
    severity: 'high',
    passed: false,
    message: 'found a credential',
    fixable: false,
    ...over,
  } as SecurityFinding;
}

// ── The probes of the rows that narrow other work ───────────────────────────

/** The sweep still reads a skill file whose signature block does not verify. */
async function sweepStillReadsTheFile(): Promise<void> {
  for (const [reason, skill] of FAILED_BLOCKS) {
    expect(verifySigncryptSignature(skill, [testSigner().publicKey]), reason).toEqual({ signed: false, reason });
    const { dir, failed, verdict } = await scanned(skill);
    // The scanner's findings for the folder, the verdict among them: swept.
    expect(await sweptContents(dir, failed), `${reason}: the file is swept`).toEqual([skill]);
    // The verdict alone, whatever else the folder raised: swept.
    expect(await sweptContents(dir, [verdict]), `${reason}: the verdict alone`).toEqual([skill]);
    // With a display filter that shows the verdict: swept all the same.
    const seen: string[] = [];
    await runCoverageSweep(dir, SKILL_CANDIDATE, [verdict], async (c) => { seen.push(c); return benign; }, true, () => true);
    expect(seen, `${reason}: shown, and swept`).toEqual([skill]);
    // Control: the probe can tell. Another high finding on the same file does
    // cover it, as before, with the verdict beside it or without.
    const other = highFinding({ file: 'SKILL.md' });
    expect(await sweptContents(dir, [other]), `${reason}: control`).toEqual([]);
    expect(await sweptContents(dir, [verdict, other]), `${reason}: control beside the verdict`).toEqual([]);
  }
}

/** The per-finding stage's ten places stay with the findings that had them. */
async function tenPlacesStayWithTheOthers(): Promise<void> {
  const { verdict } = await scanned(FAILED_BLOCKS[0][1]);
  const others = Array.from({ length: 10 }, (_, i) => highFinding({ file: `src/file-${i}.ts`, message: `finding ${i}` }));
  // Twelve skill files with a failed block, reported before every other finding.
  const verdicts = Array.from({ length: 12 }, (_, i) => ({ ...verdict, file: `skills/s${i}/SKILL.md` }));

  expect(analystStageFindings([...verdicts, ...others])).toEqual(others);
  expect(analystStageFindings(verdicts)).toEqual([]);
  // Control: the gate is not empty for everything; what it took before, it takes.
  expect(analystStageFindings(others)).toEqual(others);
  expect(analystStageFindings([highFinding({ file: undefined }), highFinding({ file: 'a.ts', severity: 'medium' })])).toEqual([]);

  const asked = async (findings: SecurityFinding[]): Promise<string[]> => {
    const contents: string[] = [];
    const stub = (async (request: { content: string }) => {
      contents.push(request.content);
      return { taskType: 'threatAnalysis', result: { analysis: 'ok' }, confidence: 0.5, modelVersion: 'stub', durationMs: 1, backend: 'stub' };
    }) as never;
    await runAnalystOnFindingsForTest(analystStageFindings(findings), stub);
    return contents;
  };
  const without = await asked(others);
  expect(without).toHaveLength(10);
  expect(await asked([...verdicts, ...others]), 'the analyst is asked about the same ten').toEqual(without);
}

/**
 * `filterLocalOnlyFindings` is a function of the CLI program and runs only in
 * it, so its probe is a run of the built CLI: the named test of
 * __tests__/cli/check-skill-signature-refused.test.ts, which checks a fetched
 * package with a failed block in `test/SKILL.md` and in `scripts/SKILL.md`.
 * This probe holds that test in place: its title, its folders, high, exit 1.
 */
async function verdictStaysHighInAnyFolder(): Promise<void> {
  const file = path.join(ROOT, '__tests__/cli/check-skill-signature-refused.test.ts');
  const text = readFileSync(file, 'utf8');
  const title = "it('in any folder of the package: high for each skill file, exit 1'";
  const at = text.indexOf(title);
  expect(at, `${title} is a test of ${path.relative(ROOT, file)}`).toBeGreaterThan(-1);
  const body = text.slice(at, text.indexOf('\n  it(', at + 1));
  expect(body).toContain("'test/SKILL.md'");
  expect(body).toContain("'scripts/SKILL.md'");
  expect(body).toMatch(/'high'/);
  expect(body).toMatch(/status\)\.toBe\(1\)/);
}

// ── The table ───────────────────────────────────────────────────────────────

type Kind =
  /** Counts findings at a severity for a summary, a verdict or a score. A high finding is counted as one. */
  | 'counts'
  /** Chooses how that one finding is shown or worded: a colour, a level, a task, a sentence. */
  | 'shows'
  /** Ends the run with 1 when a high or critical finding is left. Nothing is left unread or unreported. */
  | 'exits'
  /** Does less OTHER work once a finding is high. The signature verdict must not be such a finding. */
  | 'narrows';

interface Row {
  file: string;
  /** The line, trimmed. */
  text: string;
  /** How many lines of the file read so. */
  times: number;
  kind: Kind;
  what: string;
  /** `narrows` only: the route is on the line, or within this many lines below it. */
  routeWithin?: number;
  /** `narrows` only: runs the place with a failed signature block. */
  probe?: () => Promise<void>;
}

const CLI = 'src/cli.ts';
const ORCHESTRATE = 'src/nanomind-core/orchestrate.ts';

const ROWS: Row[] = [
  // The three places that do less other work on a high finding.
  {
    file: ORCHESTRATE, times: 1, kind: 'narrows',
    text: "if (f.severity !== 'critical' && f.severity !== 'high') return false;",
    what: 'runCoverageSweep, `covers`: a file with a high finding is left out of the sweep',
    routeWithin: 10, probe: sweepStillReadsTheFile,
  },
  {
    file: ORCHESTRATE, times: 1, kind: 'narrows',
    text: "(f.severity === 'critical' || f.severity === 'high') && !!f.file && !isSkillSignatureVerdict(f),",
    what: 'analystStageFindings: the high findings that share the per-finding stage\'s ten places',
    routeWithin: 0, probe: tenPlacesStayWithTheOthers,
  },
  {
    file: CLI, times: 1, kind: 'narrows',
    text: "if (f.file && (f.severity === 'critical' || f.severity === 'high') && !isSkillSignatureVerdict(f)) {",
    what: 'filterLocalOnlyFindings: a high finding in a test or build folder of a fetched tree is reported low',
    routeWithin: 0, probe: verdictStaysHighInAnyFolder,
  },

  // src/nanomind-core: the rest.
  {
    file: ORCHESTRATE, times: 1, kind: 'shows',
    text: "} else if (finding.severity === 'critical' || finding.severity === 'high') {",
    what: 'runAnalystOnFindings: which task the analyst gets for a finding already in the stage',
  },
  {
    file: 'src/nanomind-core/fix-generator.ts', times: 1, kind: 'shows',
    text: "if (finding.severity === 'critical') {",
    what: 'generateGuidance: the wording of the guidance of one AST finding',
  },
  {
    file: 'src/nanomind-core/verification/ast-validator.ts', times: 1, kind: 'counts',
    text: "valid: discrepancies.filter(d => d.severity === 'critical').length === 0,",
    what: 'validateAst: counts its own discrepancies, which are not scanner findings',
  },

  // src/cli.ts: counts.
  { file: CLI, times: 1, kind: 'counts', text: "const critical = gated.filter((f: any) => f.severity === 'critical');", what: 'check <directory>: the gate set, counted for the verdict' },
  { file: CLI, times: 1, kind: 'counts', text: "const high = gated.filter((f: any) => f.severity === 'high');", what: 'check <directory>: the gate set, counted for the verdict' },
  { file: CLI, times: 1, kind: 'counts', text: "critical = gatedFailed.filter(f => f.severity === 'critical').length;", what: 'check summary: counts of a local scan' },
  { file: CLI, times: 1, kind: 'counts', text: "high = gatedFailed.filter(f => f.severity === 'high').length;", what: 'check summary: counts of a local scan' },
  { file: CLI, times: 1, kind: 'counts', text: "critical = gatedIssues.filter(f => f.severity === 'critical').length;", what: 'check summary: counts of a skill scan' },
  { file: CLI, times: 1, kind: 'counts', text: "high = gatedIssues.filter(f => f.severity === 'high').length;", what: 'check summary: counts of a skill scan' },
  { file: CLI, times: 2, kind: 'counts', text: "const criticalCount = findings.filter((f) => f.severity === 'critical').length;", what: 'assessRiskLevel and assessNemoClawRiskLevel: the risk level from the counts' },
  { file: CLI, times: 2, kind: 'counts', text: "const highCount = findings.filter((f) => f.severity === 'high').length;", what: 'assessRiskLevel and assessNemoClawRiskLevel: the risk level from the counts' },
  { file: CLI, times: 2, kind: 'counts', text: "critical: gatedIssues.filter((f) => f.severity === 'critical').length,", what: 'secure-openclaw and secure-nemoclaw: counts for the verdict' },
  { file: CLI, times: 2, kind: 'counts', text: "high: gatedIssues.filter((f) => f.severity === 'high').length,", what: 'secure-openclaw and secure-nemoclaw: counts for the verdict' },
  { file: CLI, times: 4, kind: 'counts', text: "const critical = failed.filter(f => f.severity === 'critical');", what: 'check of a fetched repository, package, archive and skill: counts for the verdict' },
  { file: CLI, times: 4, kind: 'counts', text: "const high = failed.filter(f => f.severity === 'high');", what: 'check of a fetched repository, package, archive and skill: counts for the verdict' },

  // src/cli.ts: how one finding or payload is shown.
  { file: CLI, times: 1, kind: 'shows', text: "level: (severity === 'critical' || severity === 'high' ? 'error' :", what: 'SARIF: the level of a rule' },
  { file: CLI, times: 1, kind: 'shows', text: "'security-severity': severity === 'critical' ? '9.0' :", what: 'SARIF: the security-severity of a rule' },
  { file: CLI, times: 1, kind: 'shows', text: "severity === 'high' ? '7.0' :", what: 'SARIF: the security-severity of a rule' },
  { file: CLI, times: 1, kind: 'shows', text: "level: (f.severity === 'critical' || f.severity === 'high' ? 'error' :", what: 'SARIF: the level of a result' },
  { file: CLI, times: 1, kind: 'shows', text: "const sevColor = r.payload.severity === 'critical' ? colors.brightRed :", what: 'attack report: the colour of a payload' },
  { file: CLI, times: 1, kind: 'shows', text: "r.payload.severity === 'high' ? colors.red :", what: 'attack report: the colour of a payload' },
  { file: CLI, times: 2, kind: 'shows', text: "level: r.payload.severity === 'critical' || r.payload.severity === 'high' ? 'error' as const :", what: 'attack SARIF: the level of a payload rule and result' },
  { file: CLI, times: 1, kind: 'shows', text: "'security-severity': r.payload.severity === 'critical' ? '9.0' :", what: 'attack SARIF: the security-severity of a payload' },
  { file: CLI, times: 1, kind: 'shows', text: "r.payload.severity === 'high' ? '7.0' :", what: 'attack SARIF: the security-severity of a payload' },
  { file: CLI, times: 2, kind: 'shows', text: "const sevColor = r.payload.severity === 'critical' ? '#ef4444' :", what: 'attack HTML: the colour of a payload' },
  { file: CLI, times: 2, kind: 'shows', text: "r.payload.severity === 'high' ? '#f97316' :", what: 'attack HTML: the colour of a payload' },

  // src/cli.ts: the exit code.
  { file: CLI, times: 4, kind: 'exits', text: "const critHigh = gateSet(result).filter((f: any) => countsAgainstScore(f) && (f.severity === 'critical' || f.severity === 'high'));", what: 'secure, --json, SARIF, HTML and ASFF: exit 1 on a high finding, after the report is written' },
  { file: CLI, times: 1, kind: 'exits', text: "(f: any) => f.severity === 'critical' || f.severity === 'high'", what: 'secure, text: exit 1 on a high finding, after the report is printed' },
  { file: CLI, times: 3, kind: 'exits', text: "(f) => f.severity === 'critical' || f.severity === 'high'", what: 'scan and fix-all: exit 1 on a high finding that is left' },
  { file: CLI, times: 1, kind: 'exits', text: "const failing = payloads.filter((p) => p.severity === 'critical' || p.severity === 'high');", what: 'payload scan: exit 1 on a high payload' },
];

// ── The collector ───────────────────────────────────────────────────────────

interface Hit { file: string; line: number; text: string; after: string[] }

function sourceFiles(): string[] {
  const walk = (dir: string): string[] =>
    readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((entry) => {
      const relative = `${dir}/${entry.name}`;
      if (entry.isDirectory()) return walk(relative);
      return entry.name.endsWith('.ts') ? [relative] : [];
    });
  return [CLI, ...walk('src/nanomind-core').sort()];
}

/** The listing, run: every line of the listed files that reads a severity as high or critical. */
function runListing(): Hit[] {
  return sourceFiles().flatMap((file) => {
    const lines = readFileSync(path.join(ROOT, file), 'utf8').split('\n');
    return lines.flatMap((raw, i) => {
      const text = raw.trim();
      // A comment reads nothing.
      if (!LISTING.test(text) || /^(\/\/|\*|\/\*)/.test(text)) return [];
      return [{ file, line: i + 1, text, after: lines.slice(i, i + 40) }];
    });
  });
}

const HITS = runListing();
const hitsOf = (row: Row): Hit[] => HITS.filter((h) => h.file === row.file && h.text === row.text);

describe('a read of a finding\'s severity as high or critical: SKILL-001 narrows no other work', () => {
  it('the listing finds the files and lines it is run on', () => {
    expect(sourceFiles()).toContain(ORCHESTRATE);
    expect(HITS.length).toBeGreaterThanOrEqual(ROWS.length);
  });

  it('every line the listing finds is a row of the table', () => {
    const unclassified = HITS
      .filter((h) => !ROWS.some((r) => r.file === h.file && r.text === h.text))
      .map((h) => `${h.file}:${h.line}: ${h.text}`);
    expect(unclassified, 'say in ROWS what each of these lines does with the severity').toEqual([]);
  });

  it('no two rows name the same line', () => {
    const keys = ROWS.map((r) => `${r.file}\t${r.text}`);
    expect(keys.filter((k, i) => keys.indexOf(k) !== i)).toEqual([]);
  });

  it.each(ROWS.map((row) => [`${row.file}: ${row.what}`, row] as const))('%s', async (_name, row) => {
    const hits = hitsOf(row);
    expect(hits.map((h) => `${h.file}:${h.line}`), `lines reading: ${row.text}`).toHaveLength(row.times);

    if (row.kind !== 'narrows') {
      // Only a place that narrows other work has a route or a probe to show.
      expect(row.probe).toBeUndefined();
      expect(row.routeWithin).toBeUndefined();
      return;
    }

    // The one route: the place asks `isSkillSignatureVerdict` before it narrows.
    expect(row.routeWithin, 'a row that narrows says where its route is').toBeTypeOf('number');
    for (const h of hits) {
      const reach = h.after.slice(0, (row.routeWithin as number) + 1);
      expect(reach.some((l) => l.includes(ROUTE)), `${h.file}:${h.line} passes through ${ROUTE}`).toBe(true);
    }
    // And the place, run with a failed signature block, does the work it did.
    expect(row.probe, 'a row that narrows carries a probe').toBeTypeOf('function');
    await (row.probe as () => Promise<void>)();
  }, 120_000);

  it('the route is the signature verdict and nothing else', () => {
    expect(isSkillSignatureVerdict({ checkId: 'SKILL-001' })).toBe(true);
    for (const checkId of ['SKILL-002', 'SKILL-0010', 'skill-001', 'IO-004', '', undefined]) {
      expect(isSkillSignatureVerdict({ checkId }), String(checkId)).toBe(false);
    }
  });
});
