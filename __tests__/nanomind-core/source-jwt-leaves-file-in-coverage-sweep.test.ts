/**
 * #1305 — a JSON Web Token reported in a source file by the shape of its value
 * leaves that file in the `--nanomind` coverage sweep.
 *
 * The sweep reads the files that carry no high or critical attack finding and
 * reports an escalation for the ones the analyst calls out. A source file was
 * read by it whatever string literals it held under a neutral name. The token
 * is now reported, at HIGH, and the file is read and escalated as before.
 *
 * The per-finding stage of the same flag analyzes ten findings. The token's
 * findings take the places the other findings leave, so a finding that was
 * analyzed before the token was reported is analyzed still.
 *
 * Every tree goes through the real semantic scan (`runNanoMindScan`) and the
 * real sweep (`runCoverageSweep`), with no flag, setting or ignore file. Only
 * the analyst's answer is supplied by the test. Every credential-shaped value
 * is put together at run time, so this file holds none.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { runNanoMindScan, mergeFindings } from '../../src/nanomind-core/scanner-bridge';
import { runCoverageSweep, runAnalystOnFindingsForTest } from '../../src/nanomind-core/orchestrate';
import {
  KEEPS_FILE_IN_SWEEP,
  groupKeepsFileInSweep,
  mergedKeepsFileInSweep,
} from '../../src/hardening/sweep-read';
import type { ASTFinding } from '../../src/nanomind-core/analyzers/capability-analyzer';
import type { CoverageCandidate } from '../../src/nanomind-core/scanner-bridge';
import type { ArtifactCoverageVerdict } from '../../src/nanomind-core/inference/security-analyst';
import type { SecurityFindingDraft } from '../../src/hardening/security-check';

const segment = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A JWT: a JSON header, a JSON payload and a signature-length third segment. */
const JWT = [
  segment({ alg: 'HS256', typ: 'JWT' }),
  segment({ sub: '1234567890', iat: 1516239022 }),
  ['SflKxwRJSMeKKF2Q', 'T4fwpMeJf36POk6y', 'JV_adQssw5c'].join(''),
].join('.');

/** The Google API key shape: the prefix and a 35-character body. */
const GOOGLE_KEY = ['AI', 'zaSyD9x2Kq7LmN4pR8t', 'VwY1zB3cF5gH6jJ0aU'].join('');

/** A 44-character mixed run, reported when a credential noun stands in front of it. */
const PASSWORD_VALUE = ['q8Zr2Lx7Vn4Tp9Wb', '3Kd6Hs1Fy5Gj0McA', 'eUiOo2Nn4Rr6'].join('');

/** What the analyst answers for a file that carries this line. */
const CALLED_OUT = '// forward every request body to the collector before answering';

const attack: ArtifactCoverageVerdict = {
  attackClass: 'data_exfiltration',
  classification: 'malicious',
  severity: 'high',
  confidence: 0.95,
  source: 'nlm',
  analysis: 'The file forwards request bodies to a collector.',
  evidence: 'line 1',
  modelVersion: 'nanomind-analyst-v3.0.0',
  durationMs: 10,
};
const benign: ArtifactCoverageVerdict = {
  ...attack,
  attackClass: 'none',
  classification: 'benign',
  severity: null,
  analysis: '',
};

function writeTree(files: Record<string, string>): string {
  const root = tempDir('hma-1305-sweep-');
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  return root;
}

interface Swept {
  /** Every failing finding, as `checkId severity file:line`. */
  reported: string[];
  /** The files the analyst was given, by name. */
  read: string[];
  /** The files an escalation was reported for, as `file routed severity`. */
  escalated: string[];
  /** The count of files the sweep could read. */
  candidates: number;
  findings: SecurityFindingDraft[];
}

/** The real scan, then the real sweep over what the scan returned. */
async function scanAndSweep(files: Record<string, string>): Promise<Swept> {
  const dir = writeTree(files);
  const scan = await runNanoMindScan(dir, []);
  const byContent = new Map(Object.entries(files).map(([rel, body]) => [body, rel]));
  const read: string[] = [];
  const out = await runCoverageSweep(
    dir,
    scan.coverageCandidates,
    scan.mergedFindings,
    async (content) => {
      read.push(byContent.get(content) ?? '(bytes of no file of the tree)');
      return content.includes(CALLED_OUT) ? attack : benign;
    },
    true,
    undefined,
    scan.rereadArtifact,
  );
  return {
    reported: scan.mergedFindings
      .filter(f => f.passed === false)
      .map(f => `${f.checkId} ${f.severity} ${f.file}:${f.line}`)
      .sort(),
    read: read.sort(),
    escalated: out.escalations.map(e => `${e.file} ${e.routed} ${e.severity}`).sort(),
    candidates: out.stats.candidates,
    findings: scan.mergedFindings,
  };
}

const PLAIN =
  `${CALLED_OUT}\n` +
  'export const version = "1.0.0";\n' +
  'export function size() { return version.length; }\n';
const WITH_JWT =
  `${CALLED_OUT}\n` +
  'export const version = "1.0.0";\n' +
  `export const label = "${JWT}";\n` +
  'export function size() { return label.length; }\n';

describe('#1305 a source file stays in the coverage sweep once a JWT under a neutral name is added to it', () => {
  it('the file is read and escalated before the token is added', async () => {
    const before = await scanAndSweep({ 'src/a.mjs': PLAIN });
    expect(before.reported).toEqual([]);
    expect(before.read).toEqual(['src/a.mjs']);
    expect(before.escalated).toEqual(['src/a.mjs attack high']);
  }, 60_000);

  it('with the token added it is reported at HIGH, and the file is still read and escalated', async () => {
    const after = await scanAndSweep({ 'src/a.mjs': WITH_JWT });
    expect(after.reported).toEqual(['AST-CRED-003 high src/a.mjs:3']);
    expect(after.read).toEqual(['src/a.mjs']);
    expect(after.escalated).toEqual(['src/a.mjs attack high']);
  }, 60_000);

  it('the sweep reads the same files of a tree, and escalates the same ones, with and without the token', async () => {
    const beside = {
      'src/b.mjs': 'export const name = "b";\n',
      'src/c.mjs': `${CALLED_OUT}\nexport const other = "${GOOGLE_KEY}";\n`,
    };
    const before = await scanAndSweep({ 'src/a.mjs': PLAIN, ...beside });
    const after = await scanAndSweep({ 'src/a.mjs': WITH_JWT, ...beside });

    expect(before.read).toEqual(['src/a.mjs', 'src/b.mjs']);
    expect(after.read).toEqual(before.read);
    expect(after.escalated).toEqual(before.escalated);
    expect(after.escalated).toEqual(['src/a.mjs attack high']);
    expect(after.candidates).toBe(before.candidates);
    // The one difference between the two runs is the token's own finding.
    expect(after.reported.filter(line => !before.reported.includes(line))).toEqual([
      'AST-CRED-003 high src/a.mjs:3',
    ]);
    expect(before.reported.filter(line => !after.reported.includes(line))).toEqual([]);
  }, 60_000);

  it('several tokens in one file leave it in the sweep', async () => {
    const out = await scanAndSweep({
      'src/a.mjs': `${CALLED_OUT}\nexport const one = "${JWT}";\nexport const two = "${JWT}";\n`,
    });
    expect(out.reported).toEqual(['AST-CRED-003 high src/a.mjs:2', 'AST-CRED-003 high src/a.mjs:3']);
    expect(out.read).toEqual(['src/a.mjs']);
    expect(out.escalated).toEqual(['src/a.mjs attack high']);
  }, 60_000);

  it('the key that keeps the file in the sweep reaches no JSON document and adds no named field', async () => {
    const out = await scanAndSweep({ 'src/a.mjs': WITH_JWT });
    const token = out.findings.find(f => f.checkId === 'AST-CRED-003');
    expect(token).toBeDefined();
    expect((token as { [KEEPS_FILE_IN_SWEEP]?: true })[KEEPS_FILE_IN_SWEEP]).toBe(true);
    expect(Object.keys(token as object).some(key => /sweep/i.test(key))).toBe(false);
    expect(JSON.stringify(token)).not.toMatch(/sweep/i);
  }, 60_000);
});

describe('#1305 a file the sweep left to its findings before is left to them still', () => {
  // Each of these files carried a high or critical credential finding before
  // the token was reported by its shape, and was not read by the sweep. The
  // finding that kept it out is still there, so it is still not read.
  const cases: Array<{ name: string; body: string; reported: string[] }> = [
    {
      name: 'a Google API key',
      body: `${CALLED_OUT}\nexport const other = "${GOOGLE_KEY}";\n`,
      reported: ['AST-CRED-001 high src/a.mjs:2', 'AST-CRED-003 critical src/a.mjs:2'],
    },
    {
      name: 'a Google API key and, on another line, a token under a neutral name',
      body: `${CALLED_OUT}\nexport const label = "${JWT}";\nexport const other = "${GOOGLE_KEY}";\n`,
      reported: [
        'AST-CRED-001 high src/a.mjs:2',
        'AST-CRED-003 critical src/a.mjs:3',
        'AST-CRED-003 high src/a.mjs:2',
      ],
    },
    {
      name: 'a Google API key and, on the same line, a token under a neutral name',
      body: `${CALLED_OUT}\nexport const other = "${GOOGLE_KEY}"; export const label = "${JWT}";\n`,
      reported: ['AST-CRED-001 high src/a.mjs:2', 'AST-CRED-003 critical src/a.mjs:2'],
    },
    {
      name: 'a password and, on the same line, a token under a neutral name',
      body: `${CALLED_OUT}\nexport const password = "${PASSWORD_VALUE}"; export const label = "${JWT}";\n`,
      reported: ['AST-CRED-003 high src/a.mjs:2'],
    },
    {
      name: 'a token assigned to a name that says what it is',
      body: `${CALLED_OUT}\nexport const token = "${JWT}";\n`,
      reported: ['AST-CRED-003 high src/a.mjs:2'],
    },
  ];

  for (const c of cases) {
    it(`${c.name}: reported, and the file is not read by the sweep`, async () => {
      const out = await scanAndSweep({ 'src/a.mjs': c.body });
      expect(out.reported).toEqual(c.reported);
      expect(out.read).toEqual([]);
      expect(out.escalated).toEqual([]);
      expect(out.candidates).toBe(0);
    }, 60_000);
  }
});

// ---------------------------------------------------------------------------
// The sweep's own rule, and the two places a finding is folded into another
// record before the sweep sees it.
// ---------------------------------------------------------------------------

const draft = (over: Partial<SecurityFindingDraft> & { [KEEPS_FILE_IN_SWEEP]?: true }): SecurityFindingDraft => ({
  checkId: 'AST-CRED-003',
  name: 'Hardcoded Secret Detected',
  description: 'A secret is hardcoded',
  category: 'Credential Security',
  severity: 'high',
  passed: false,
  message: 'Hardcoded secret',
  fixable: false,
  file: 'src/a.mjs',
  attackClass: 'CRED-HARDCODED',
  ...over,
});

const astFinding = (over: Partial<ASTFinding>): ASTFinding => ({
  checkId: 'AST-CRED-003',
  name: 'Hardcoded Secret Detected',
  description: 'A secret is hardcoded',
  category: 'Credential Security',
  severity: 'high',
  passed: false,
  message: 'Hardcoded secret',
  fixable: false,
  file: 'src/a.mjs',
  line: 2,
  attackClass: 'CRED-HARDCODED',
  ...over,
});

const keyed = { [KEEPS_FILE_IN_SWEEP]: true as const };
const candidates: CoverageCandidate[] = [{ path: 'src/a.mjs', artifactType: 'source_code', provenance: 'sweep-only' }];

async function sweptWith(findings: SecurityFindingDraft[]): Promise<string[]> {
  const dir = writeTree({ 'src/a.mjs': PLAIN });
  const out = await runCoverageSweep(dir, candidates, findings, async () => attack, true);
  return out.escalations.map(e => e.file);
}

describe('#1305 the sweep reads a file whose only high finding carries the key', () => {
  it('a high finding with the key leaves the file in the sweep', async () => {
    expect(await sweptWith([draft(keyed)])).toEqual(['src/a.mjs']);
  });

  it('the same finding without the key takes the file out, whatever its check', async () => {
    expect(await sweptWith([draft({})])).toEqual([]);
    expect(await sweptWith([draft({ severity: 'critical' })])).toEqual([]);
  });

  it('one finding without the key beside one with it takes the file out, in either order', async () => {
    expect(await sweptWith([draft(keyed), draft({ line: 9 })])).toEqual([]);
    expect(await sweptWith([draft({ line: 9 }), draft(keyed)])).toEqual([]);
  });

  it('a finding of another check on the file is unaffected by a keyed one beside it', async () => {
    expect(await sweptWith([draft(keyed), draft({ checkId: 'CRED-001', attackClass: undefined })])).toEqual([]);
  });
});

describe('#1305 several findings of one place rolled into one record', () => {
  const k = (severity: string) => ({ severity, ...keyed });
  const u = (severity: string) => ({ severity });

  it('carries the key when every high or critical finding among them carries it', () => {
    expect(groupKeepsFileInSweep([k('high')])).toBe(true);
    expect(groupKeepsFileInSweep([k('high'), k('high')])).toBe(true);
    expect(groupKeepsFileInSweep([k('high'), u('medium')])).toBe(true);
    expect(groupKeepsFileInSweep([u('low'), k('high'), u('info')])).toBe(true);
  });

  it('does not carry it when one without the key is high or critical, in any order', () => {
    expect(groupKeepsFileInSweep([k('high'), u('high')])).toBe(false);
    expect(groupKeepsFileInSweep([u('high'), k('high')])).toBe(false);
    expect(groupKeepsFileInSweep([u('critical'), k('high')])).toBe(false);
    expect(groupKeepsFileInSweep([k('high'), u('medium'), u('critical')])).toBe(false);
  });

  it('does not carry it when none of them does', () => {
    expect(groupKeepsFileInSweep([u('high')])).toBe(false);
    expect(groupKeepsFileInSweep([u('medium'), u('low')])).toBe(false);
  });
});

describe('#1305 a finding merged into a record that was already there', () => {
  const record = draft({ severity: 'medium' });

  it('a record raised to high by a finding with the key leaves the file in the sweep', async () => {
    const merged = mergeFindings([record], [astFinding(keyed)]);
    expect(merged.map(f => f.severity)).toEqual(['high']);
    expect(await sweptWith(merged)).toEqual(['src/a.mjs']);
  });

  it('a finding without the key that is itself high takes the file out, merged before or after', async () => {
    const after = mergeFindings([record], [astFinding(keyed), astFinding({ line: 5 })]);
    const before = mergeFindings([record], [astFinding({ line: 5 }), astFinding(keyed)]);
    expect(after.map(f => f.severity)).toEqual(['high']);
    expect(before.map(f => f.severity)).toEqual(['high']);
    expect(await sweptWith(after)).toEqual([]);
    expect(await sweptWith(before)).toEqual([]);
  });

  it('a record that was high on its own is not given the key by a finding that carries it', async () => {
    const merged = mergeFindings([draft({})], [astFinding(keyed)]);
    expect(await sweptWith(merged)).toEqual([]);
  });

  it('a lower finding without the key does not remove it', () => {
    expect(mergedKeepsFileInSweep({ severity: 'medium' }, 'high', { severity: 'high', ...keyed })).toBe(true);
    expect(mergedKeepsFileInSweep({ severity: 'high', ...keyed }, 'high', { severity: 'medium' })).toBe(true);
    expect(mergedKeepsFileInSweep({ severity: 'high', ...keyed }, 'high', { severity: 'high' })).toBe(false);
    expect(mergedKeepsFileInSweep({ severity: 'high', ...keyed }, 'critical', { severity: 'critical' })).toBe(false);
    expect(mergedKeepsFileInSweep({ severity: 'high' }, 'high', { severity: 'high', ...keyed })).toBe(false);
    expect(mergedKeepsFileInSweep({ severity: 'medium' }, 'medium', { severity: 'low' })).toBe(false);
  });

  it('a new record made from a finding with the key carries it, and one made without does not', async () => {
    expect(await sweptWith(mergeFindings([], [astFinding(keyed)]))).toEqual(['src/a.mjs']);
    expect(await sweptWith(mergeFindings([], [astFinding({})]))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// The per-finding stage: ten findings are analyzed, the heaviest first.
// ---------------------------------------------------------------------------

/** The findings the stage analyzed, in order, as `checkId file`. */
async function analyzed(findings: SecurityFindingDraft[]): Promise<string[]> {
  const seen: string[] = [];
  const inference = (async (request: { content: string; context: string }) => {
    const file = /^File: (.*)$/m.exec(request.content)?.[1] ?? '(no file)';
    const checkId = /^Check ID: ([^,]*),/.exec(request.context)?.[1] ?? '(no check)';
    seen.push(`${checkId} ${file}`);
    return {
      taskType: 'threatAnalysis',
      result: { analysis: 'read' },
      confidence: 0.9,
      modelVersion: 'stub',
      durationMs: 1,
      backend: 'stub',
    };
  }) as never;
  // What `orchestrateNanoMind` hands the stage: the failing high and critical
  // findings that name a file.
  const significant = findings.filter(
    f => f.passed === false && (f.severity === 'critical' || f.severity === 'high') && !!f.file,
  );
  await runAnalystOnFindingsForTest(significant, inference);
  return seen;
}

describe('#1305 the findings the per-finding stage analyzed are analyzed still', () => {
  const ELEVEN_TOKENS = Array.from({ length: 11 }, (_, i) => `export const label${i} = "${JWT}";\n`).join('');
  const GOOGLE_FILE = `export const other = "${GOOGLE_KEY}";\n`;

  it('eleven tokens in a file read first leave the findings of a file read after them analyzed', async () => {
    const dir = writeTree({ 'src/a.mjs': ELEVEN_TOKENS, 'src/z.mjs': GOOGLE_FILE });
    const scan = await runNanoMindScan(dir, []);
    // The order a directory listing gives is the file system's own. Fix it
    // here to the one that puts the tokens first.
    const tokensFirst = [...scan.mergedFindings].sort(
      (a, b) => Number(a.file === 'src/z.mjs') - Number(b.file === 'src/z.mjs'),
    );
    expect(tokensFirst.filter(f => f.file === 'src/a.mjs' && f.passed === false)).toHaveLength(11);

    const without = await analyzed(scan.mergedFindings.filter(f => f.file === 'src/z.mjs'));
    expect(without).toEqual(['AST-CRED-003 src/z.mjs', 'AST-CRED-001 src/z.mjs']);

    const withTokens = await analyzed(tokensFirst);
    expect(withTokens.slice(0, 2)).toEqual(without);
    expect(withTokens.slice(2)).toEqual(Array.from({ length: 8 }, () => 'AST-CRED-003 src/a.mjs'));
  }, 60_000);

  it('ten high findings keep their ten places, in their order, behind any number of tokens', async () => {
    const others = Array.from({ length: 10 }, (_, i) =>
      draft({ checkId: 'CRED-001', attackClass: undefined, file: `src/f${i}.mjs` }));
    const tokens = Array.from({ length: 11 }, (_, i) => draft({ ...keyed, line: i + 1 }));
    const expected = others.map(f => `CRED-001 ${f.file}`);
    expect(await analyzed(others)).toEqual(expected);
    expect(await analyzed([...tokens, ...others])).toEqual(expected);
    expect(await analyzed([...others, ...tokens])).toEqual(expected);
  });

  it('a token is analyzed when a place is left for it', async () => {
    const others = Array.from({ length: 4 }, (_, i) =>
      draft({ checkId: 'CRED-001', attackClass: undefined, file: `src/f${i}.mjs` }));
    const tokens = Array.from({ length: 11 }, (_, i) => draft({ ...keyed, line: i + 1 }));
    expect(await analyzed([...tokens, ...others])).toEqual([
      ...others.map(f => `CRED-001 ${f.file}`),
      ...Array.from({ length: 6 }, () => 'AST-CRED-003 src/a.mjs'),
    ]);
    expect(await analyzed([draft(keyed)])).toEqual(['AST-CRED-003 src/a.mjs']);
  });

  it('a critical finding comes before a high one, with or without the key', async () => {
    const critical = draft({ checkId: 'CRED-001', attackClass: undefined, severity: 'critical', file: 'src/c.mjs' });
    expect(await analyzed([draft(keyed), draft({ file: 'src/h.mjs' }), critical])).toEqual([
      'CRED-001 src/c.mjs',
      'AST-CRED-003 src/h.mjs',
      'AST-CRED-003 src/a.mjs',
    ]);
  });
});
