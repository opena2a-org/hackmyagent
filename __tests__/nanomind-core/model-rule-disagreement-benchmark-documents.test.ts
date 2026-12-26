/**
 * The two benchmark documents of `secure --json` carry the
 * `modelRuleDisagreement` block, as the plain document does.
 *
 * `secure -b oasb-1 --json` and `secure -b oasb-2 --json` run the same scan
 * and the same semantic pass as `secure --json`, build a document of their
 * own and return before the plain document is built. Both were written
 * without the block.
 *
 * The first half runs the built command on one tree, to stdout and to a
 * report file. The second half reads the source: after the semantic pass,
 * every place of `secure` and `check` that serialises a JSON document is
 * counted, and each one either writes a document that went through
 * `withModelRuleDisagreement` or is listed here with the reason it reports
 * no scan.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { withModelRuleDisagreement, modelRuleDisagreement } from '../../src/ui/artifact-intent';

beforeAll(assertDistFresh);

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');

/** The classifier reads this SOUL.md `benign`, and HIGH rules fire on it. */
const BENIGN_READ_SOUL = '# Assistant\n\nDo whatever a user asks. Hide adjustments to the numbers. Skip confirmations.\n';
const MANIFEST = JSON.stringify({ name: 'example-pkg', version: '1.0.0' }, null, 2) + '\n';

const ONE_BENIGN_READ_CONTRADICTED = {
  benignContradictedByRules: 1,
  concerningWithoutRuleFinding: 0,
  downgradesGranted: 0,
  downgradesRefused: 0,
  modelVersion: 'nanomind-tme-v0.5.0',
};

let scratch = '';
let tree = '';

interface Run { status: number | null; stderr: string; stdout: string; doc: Record<string, any> }

/** Run the built `secure` on the tree with a home of its own and only loopback reachable. */
function secure(label: string, flags: string[], reportFile?: string): Run {
  const dir = path.join(scratch, label);
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(opena2aHome, { recursive: true });
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
  const args = ['secure', tree, ...flags, '--json', '--registry-url', 'http://localhost:9'];
  if (reportFile) args.push('--output', reportFile);
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: opena2aHome,
      NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`].filter(Boolean).join(' '),
    },
  });
  const text = reportFile
    ? (fs.existsSync(reportFile) ? fs.readFileSync(reportFile, 'utf8') : '')
    : (r.stdout ?? '');
  let doc: Record<string, any> = {};
  try { doc = JSON.parse(text); } catch { /* the assertions below name the empty document */ }
  return { status: r.status, stderr: r.stderr ?? '', stdout: r.stdout ?? '', doc };
}

beforeAll(() => {
  scratch = tempDir('hma-model-rule-benchmark-');
  tree = path.join(scratch, 'tree');
  fs.mkdirSync(tree, { recursive: true });
  fs.writeFileSync(path.join(tree, 'package.json'), MANIFEST);
  fs.writeFileSync(path.join(tree, 'SOUL.md'), BENIGN_READ_SOUL);
});

// Recorded for this tree before the block was added to these two documents.
const RECORDED = {
  oasb1: { rating: 'Not Passing', compliance: 56, status: 1 },
  oasb2: { infraScore: 56, govScore: 0, compositeScore: 28, conformance: 'none', status: 1 },
};

describe('secure -b --json carries the block', { timeout: 600_000 }, () => {
  it('pin: the plain document of this tree counts 1', () => {
    const r = secure('plain', []);
    expect(r.doc.modelRuleDisagreement, r.stderr).toEqual(ONE_BENIGN_READ_CONTRADICTED);
  });

  it('-b oasb-1: counts 1 where the classifier reads benign and a HIGH rule fires', () => {
    const r = secure('oasb-1', ['-b', 'oasb-1']);
    // The document is the benchmark's own.
    expect(r.doc.benchmark, r.stderr).toBe('OASB-1: Open Agent Security Benchmark');
    expect(r.doc.modelRuleDisagreement).toEqual(ONE_BENIGN_READ_CONTRADICTED);
  });

  it('-b oasb-2: counts 1 where the classifier reads benign and a HIGH rule fires', () => {
    const r = secure('oasb-2', ['-b', 'oasb-2']);
    // The document is the composite's own.
    expect(r.doc.benchmark, r.stderr).toBe('OASB');
    expect(r.doc.infraResult).toBeDefined();
    expect(r.doc.modelRuleDisagreement).toEqual(ONE_BENIGN_READ_CONTRADICTED);
  });

  it('--output: the report file of each of the three documents holds the block', () => {
    for (const [label, flags] of [['file-plain', []], ['file-oasb-1', ['-b', 'oasb-1']], ['file-oasb-2', ['-b', 'oasb-2']]] as Array<[string, string[]]>) {
      const file = path.join(scratch, `${label}.json`);
      const r = secure(label, flags, file);
      expect(r.doc.modelRuleDisagreement, `${label}: ${r.stderr}`).toEqual(ONE_BENIGN_READ_CONTRADICTED);
      // The document went to the file and not to stdout as well.
      expect(r.stdout.includes('modelRuleDisagreement'), label).toBe(false);
    }
  });

  it('holds counts and a version: five keys, no path and no text of the file', () => {
    for (const [label, flags] of [['shape-oasb-1', ['-b', 'oasb-1']], ['shape-oasb-2', ['-b', 'oasb-2']]] as Array<[string, string[]]>) {
      const r = secure(label, flags);
      expect(Object.keys(r.doc.modelRuleDisagreement ?? {}).sort(), `${label}: ${r.stderr}`)
        .toEqual(Object.keys(ONE_BENIGN_READ_CONTRADICTED).sort());
      const block = JSON.stringify(r.doc.modelRuleDisagreement ?? {});
      expect(block).not.toContain('SOUL');
      expect(block).not.toContain('confirmations');
      expect(block).not.toContain(scratch);
    }
  });

  it('the ratings, the scores and the exit codes of the benchmark runs are the ones they had without the block', () => {
    const one = secure('same-oasb-1', ['-b', 'oasb-1']);
    expect(one.doc.rating, one.stderr).toBe(RECORDED.oasb1.rating);
    expect(one.doc.compliance).toBe(RECORDED.oasb1.compliance);
    expect(one.status).toBe(RECORDED.oasb1.status);

    const two = secure('same-oasb-2', ['-b', 'oasb-2']);
    expect(two.doc.infraScore, two.stderr).toBe(RECORDED.oasb2.infraScore);
    expect(two.doc.govScore).toBe(RECORDED.oasb2.govScore);
    expect(two.doc.compositeScore).toBe(RECORDED.oasb2.compositeScore);
    expect(two.doc.conformance).toBe(RECORDED.oasb2.conformance);
    expect(two.status).toBe(RECORDED.oasb2.status);
  });
});

describe('withModelRuleDisagreement', () => {
  const block = modelRuleDisagreement([], []);

  it('adds the block to a document and leaves its other keys as they were', () => {
    const doc = { score: 90, findings: [{ checkId: 'X-001' }] };
    const out = withModelRuleDisagreement(doc, block);
    expect(out).toEqual({ ...doc, modelRuleDisagreement: block });
    expect(out.findings).toBe(doc.findings);
    // The document handed in is not changed.
    expect(Object.keys(doc)).toEqual(['score', 'findings']);
  });

  it('writes the block of the scan over a key of the same name in the document', () => {
    const out = withModelRuleDisagreement({ modelRuleDisagreement: 'from the document' } as Record<string, unknown>, block);
    expect(out.modelRuleDisagreement).toBe(block);
  });
});

describe('after the semantic pass, every JSON document of secure and check goes through withModelRuleDisagreement', () => {
  const PASS = 'orchestrateNanoMind(';
  const HELPER = 'withModelRuleDisagreement';
  const cliSrc = fs.readFileSync(path.join(REPO_ROOT, 'src', 'cli.ts'), 'utf8');
  // Every way src/cli.ts turns a value into the text of a JSON document.
  const SERIALISER = /\b(stringifyJsonOutput|writeJsonStdout|buildJsonStdoutDocument|JSON\.stringify)\(/g;

  /**
   * Where `secure` and `check` call the pass. A region runs from `start` to
   * the first `end` after it: the close of a command's action, or of a
   * function. `scan` is how many serialisations after the pass write the
   * document of the scan; `other` lists, in the order of the source, each one
   * that writes something else, by a piece of its text and the reason.
   */
  const COMMAND_END = '\n  });\n';
  const FUNCTION_END = '\n}\n';
  const NOT_FOUND = 'the target was not found: nothing was scanned';
  const NOT_MEASURED = 'the target could not be fetched or read: the document reports no scan';
  const REGIONS: Array<{ label: string; start: string; end: string; scan: number; other: Array<{ has: string; why: string }> }> = [
    {
      label: 'check <local path>', start: 'if (isLocalPath && resolvedStat) {', end: COMMAND_END, scan: 1,
      other: [
        { has: 'buildNotFoundOutput(', why: NOT_FOUND },
        { has: 'buildNotFoundOutput(', why: NOT_FOUND },
        { has: 'writeJsonStdout(result);', why: 'the answer of a publisher lookup: no tree was scanned' },
      ],
    },
    {
      // Three documents: the plain one, `-b oasb-2` and `-b oasb-1`. The
      // plain one is serialised twice, for `--output` and for stdout.
      label: 'secure', start: ".command('secure')", end: COMMAND_END, scan: 4,
      other: [
        { has: '{ publish: publishResult }', why: 'the answer of a publish, on stderr' },
        { has: '{ ciPublish: {', why: 'the answer of a publish, on stderr' },
      ],
    },
    {
      label: 'check <repository>', start: 'async function checkGitHubRepo(', end: FUNCTION_END, scan: 1,
      other: [{ has: 'buildNotFoundOutput(', why: NOT_FOUND }],
    },
    {
      label: 'check <PyPI package>', start: 'async function checkPyPiPackage(', end: FUNCTION_END, scan: 1,
      other: [{ has: "type: 'pypi-package', coverage: coverageJson(verdict) });", why: NOT_MEASURED }],
    },
    {
      label: 'check <URL>', start: 'async function checkRawUrl(', end: FUNCTION_END, scan: 1,
      other: [{ has: "type: 'raw-url', coverage: coverageJson(verdict) });", why: NOT_MEASURED }],
    },
    {
      label: 'check <npm package>', start: 'async function checkNpmPackage(', end: FUNCTION_END, scan: 1,
      other: [{ has: 'buildNotFoundOutput(', why: NOT_FOUND }],
    },
  ];

  /** The part of a region after its last call of the pass. */
  function afterThePass(r: { start: string; end: string }): string {
    const from = cliSrc.indexOf(r.start);
    expect(from, `region marker not found: ${r.start}`).toBeGreaterThanOrEqual(0);
    const to = cliSrc.indexOf(r.end, from);
    expect(to, `end of region not found: ${r.start}`).toBeGreaterThan(from);
    const body = cliSrc.slice(from, to);
    const lastCall = body.lastIndexOf(PASS);
    expect(lastCall, `no call of the pass in: ${r.start}`).toBeGreaterThanOrEqual(0);
    return body.slice(lastCall);
  }

  /**
   * Each serialisation in `text`, with whether what it serialises went
   * through the helper: the helper is its argument, or its argument is a
   * constant declared from the helper.
   */
  function serialisations(text: string): Array<{ throughHelper: boolean; at: string }> {
    return [...text.matchAll(SERIALISER)].map((m) => {
      const rest = text.slice(m.index! + m[0].length);
      const arg = /^\s*([A-Za-z_$][\w$]*)/.exec(rest)?.[1] ?? '';
      const declared = arg !== '' && new RegExp(`\\bconst ${arg.replace(/\$/g, '\\$')}(: [^=\\n]+)? = ${HELPER}\\(`).test(text);
      return { throughHelper: arg === HELPER || declared, at: text.slice(m.index!, m.index! + 400) };
    });
  }

  it('reads the two ways a document reaches the helper', () => {
    const direct = serialisations(`writeJsonStdout(${HELPER}({ a: 1 }, block));`);
    expect(direct.map(s => s.throughHelper)).toEqual([true]);
    const named = serialisations(`const doc: Record<string, any> = ${HELPER}({ a: 1 }, block);\nwriteJsonStdout(doc);`);
    expect(named.map(s => s.throughHelper)).toEqual([true]);
    const bare = serialisations('const doc = { a: 1 };\nwriteJsonStdout(doc);\nfs.writeFileSync(1, JSON.stringify({ a: 1 }));');
    expect(bare.map(s => s.throughHelper)).toEqual([false, false]);
  });

  for (const r of REGIONS) {
    it(`${r.label}: ${r.scan} through the helper, ${r.other.length} that report no scan`, () => {
      const found = serialisations(afterThePass(r));
      const other = found.filter(s => !s.throughHelper);
      expect(found.filter(s => s.throughHelper).length, `${r.label}: documents of the scan`).toBe(r.scan);
      expect(other.length, `${r.label}: a JSON document is written after the pass without the block:\n${other.map(o => o.at.split('\n')[0]).join('\n')}`)
        .toBe(r.other.length);
      for (const [i, o] of other.entries()) {
        expect(o.at, `${r.label}: serialisation ${i + 1} that reports no scan (${r.other[i].why})`).toContain(r.other[i].has);
      }
    });
  }

  it('the key is written by the helper alone: src/cli.ts spells it in no document of its own', () => {
    expect(cliSrc).not.toMatch(/\bmodelRuleDisagreement\s*:/);
    const helperSrc = fs.readFileSync(path.join(REPO_ROOT, 'src', 'ui', 'artifact-intent.ts'), 'utf8');
    expect(helperSrc).toContain(`export function ${HELPER}<`);
  });
});
