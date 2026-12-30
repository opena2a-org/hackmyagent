#!/usr/bin/env tsx
/**
 * corpus-baseline.ts: a labelled record of what `secure` reports over the
 * opena2a-corpus fixtures, check by check.
 *
 *   npx tsx scripts/corpus-baseline.ts --corpus <clone> --out <file> [--date YYYY-MM-DD]
 *
 * Runs `hackmyagent secure --json` on every fixture of the surfaces the corpus
 * lists for hackmyagent and compares the findings with the fixture's own
 * manifest (`expected.hma.findings`, matched by check id within the fixture,
 * the match release-smoke-corpus.ts makes). It writes one JSON file:
 *
 *   header         what the file is for, the corpus's own lines on training
 *                  use, the scanner version, the corpus commit and the date
 *   totals         the sums of the columns under `checks`
 *   checks         one row per check id:
 *                    expectedFound        findings reported on a fixture whose
 *                                         manifest expects the check
 *                    expectedNotReported  fixtures whose manifest expects the
 *                                         check and that got no such finding
 *                    notExpected          findings reported on a fixture whose
 *                                         manifest does not expect the check
 *                    fixturesExpecting    fixtures whose manifest expects it
 *   evaluationSet  one record per reported finding: check id, fixture id,
 *                  fixture class, kind of file, location and label
 *
 * The label is read from the manifest and from nothing else. A record names a
 * finding by fixture id, check id and location; no text of a fixture and no
 * message of a finding is written.
 *
 * The same scanner, corpus commit and date give the same bytes. To hold that:
 *   - the corpus must be the root of its own git clone (GIT-003 asks git) with
 *     nothing modified, untracked or ignored in it, so the commit names all of
 *     what was scanned;
 *   - each scan gets an empty home directory and a short list of variables, so
 *     no setting of the person who runs it takes part;
 *   - the classifier model must be at its pinned files, because a scan without
 *     it can report differently. It is read from NANOMIND_MODEL_DIR, else
 *     ~/.nanomind/models, and is downloaded there when it is absent.
 *
 * Exit code 0 = file written, 2 = setup error and no file written.
 */
import { spawnSync } from 'node:child_process';
import {
  existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';
import yaml from 'js-yaml';
import { TMEClassifier } from '../src/nanomind-core/inference/tme-classifier';

const HMA_CLI = resolve(__dirname, '..', 'dist', 'cli.js');
const CONSUMER_NAME = 'hackmyagent';
const CLASSES = ['benign', 'buggy', 'malicious'] as const;
const USAGE =
  'usage: npx tsx scripts/corpus-baseline.ts --corpus <clone> --out <file> [--date YYYY-MM-DD]\n' +
  '  --corpus  a git clone of opena2a-corpus (default: OPENA2A_CORPUS_PATH, else ~/.opena2a/corpus)\n' +
  '  --out     the JSON file to write, outside the corpus\n' +
  '  --date    the date the file states (default: today, UTC)\n';
const NOTICE =
  'For evaluation only. This file is not training material: the corpus it is made from forbids ' +
  'training use, and that holds for every row and record below.';

type FixtureClass = (typeof CLASSES)[number];
type Label = 'expected' | 'not expected';

interface EvaluationRecord {
  checkId: string;
  fixture: string;
  class: FixtureClass;
  fileKind: string;
  file: string | null;
  line: number | null;
  label: Label;
}

interface CheckRow {
  checkId: string;
  expectedFound: number;
  expectedNotReported: number;
  notExpected: number;
  fixturesExpecting: number;
}

interface RawFinding {
  checkId: string;
  passed?: boolean;
  file?: string;
  line?: number;
}

/** A reason to stop before anything is written. */
class SetupError extends Error {}

/** Code point order: the same on every machine, whatever its locale. */
function byCodePoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function loadYaml(path: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = yaml.load(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new SetupError(`${path} could not be read as YAML: ${(err as Error).message}`);
  }
  if (!isRecord(value)) throw new SetupError(`${path} is not a YAML mapping`);
  return value;
}

/** git on the corpus, with no GIT_ variable a hook may have exported. */
function git(corpus: string, args: string[]): string {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
  const r = spawnSync('git', ['--no-optional-locks', '-C', corpus, ...args], {
    encoding: 'utf8',
    env,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) {
    const why = r.error?.message ?? (r.stderr.trim() || `exit ${r.status}`);
    throw new SetupError(`corpus at ${corpus}: git ${args[0]} failed: ${why}`);
  }
  return r.stdout;
}

/** The corpus directory as stored on disk and its commit, or a SetupError. */
function openCorpus(given: string): { root: string; commit: string } {
  if (!existsSync(join(given, 'corpus-manifest.yaml'))) {
    throw new SetupError(`no corpus-manifest.yaml in ${given}; name a clone of opena2a-corpus with --corpus`);
  }
  const root = realpathSync.native(given);
  const top = git(root, ['rev-parse', '--show-toplevel']).trim();
  if (realpathSync.native(top) !== root) {
    throw new SetupError(`corpus at ${given} is not a git clone of its own: it sits inside ${top}`);
  }
  const commit = git(root, ['rev-parse', '--verify', 'HEAD']).trim();
  const changed = git(root, ['status', '--porcelain', '--untracked-files=all', '--ignored']).trimEnd();
  if (changed !== '') {
    throw new SetupError(
      `corpus at ${given} holds files that commit ${commit} does not (modified, untracked or ignored):\n${changed}`,
    );
  }
  return { root, commit };
}

/**
 * The corpus's own statement on training use: each line of a file at its root
 * that names training or carries a canary, copied as written.
 */
function corpusMarker(root: string): Array<{ file: string; line: number; text: string }> {
  const marker: Array<{ file: string; line: number; text: string }> = [];
  for (const name of readdirSync(root).sort(byCodePoint)) {
    const path = join(root, name);
    if (!statSync(path).isFile()) continue;
    readFileSync(path, 'utf8').split(/\r?\n/).forEach((text, i) => {
      if (/\btrain(?:ed|ing)?\b|\bcanary\b/i.test(text)) marker.push({ file: name, line: i + 1, text: text.trim() });
    });
  }
  return marker;
}

function consumerSurfaces(corpus: Record<string, unknown>): string[] {
  const consumers = Array.isArray(corpus.consumers) ? corpus.consumers : [];
  const me = consumers.find((c) => isRecord(c) && c.name === CONSUMER_NAME);
  if (!isRecord(me) || !Array.isArray(me.surfaces)) {
    throw new SetupError(`consumer '${CONSUMER_NAME}' with its surfaces is not in corpus-manifest.yaml`);
  }
  return me.surfaces.map(String).sort(byCodePoint);
}

/** The check ids the manifest expects, or null when it states nothing for hackmyagent. */
function expectedCheckIds(manifestPath: string, fixtureClass: FixtureClass): Set<string> | null {
  const manifest = loadYaml(manifestPath);
  if (manifest.intent !== undefined && manifest.intent !== fixtureClass) {
    throw new SetupError(`${manifestPath} states intent '${String(manifest.intent)}' in the folder ${fixtureClass}/`);
  }
  const hma = isRecord(manifest.expected) ? manifest.expected.hma : undefined;
  if (!isRecord(hma)) return null;
  const findings = hma.findings ?? [];
  if (!Array.isArray(findings)) throw new SetupError(`${manifestPath}: expected.hma.findings is not a list`);
  return new Set(findings.map((f) => {
    if (!isRecord(f) || typeof f.checkId !== 'string') {
      throw new SetupError(`${manifestPath}: an entry of expected.hma.findings has no checkId`);
    }
    return f.checkId;
  }));
}

/**
 * The environment of a scan. It is a list of what is passed on, so a setting
 * such as HMA_EXPORT_TRAINING or a contribution choice cannot reach the scan.
 */
function scanEnvironment(home: string, modelDir: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: home,
    NANOMIND_MODEL_DIR: modelDir,
    OPENA2A_CORPUS_DETERMINISTIC: '1',
    OPENA2A_TELEMETRY: 'off',
    GIT_CONFIG_NOSYSTEM: '1',
  };
  if (process.env.TMPDIR) env.TMPDIR = process.env.TMPDIR;
  return env;
}

function scan(
  fixture: string,
  fixtureDir: string,
  env: NodeJS.ProcessEnv,
): { version: string; findings: RawFinding[]; incomplete: boolean } {
  const r = spawnSync(process.execPath, [HMA_CLI, 'secure', fixtureDir, '--json'], {
    cwd: env.HOME,
    encoding: 'utf8',
    env,
    maxBuffer: 256 * 1024 * 1024,
  });
  const ended = r.error?.message ?? (r.signal ? `ended by ${r.signal}` : `exit ${r.status}`);
  let data: unknown;
  try {
    data = JSON.parse(r.stdout ?? '');
  } catch {
    throw new SetupError(`the scan of ${fixture} wrote no JSON document (${ended})`);
  }
  if (
    r.error || r.status === null || r.status > 2 || !isRecord(data) || data.measured !== true ||
    typeof data.hackmyagentVersion !== 'string' || !Array.isArray(data.allFindings)
  ) {
    throw new SetupError(`the scan of ${fixture} gave no measured result (${ended})`);
  }
  return {
    version: data.hackmyagentVersion,
    findings: (data.allFindings as RawFinding[]).filter((f) => f.passed === false),
    incomplete: r.status === 2,
  };
}

/** Where a finding points, relative to its fixture. A path of this machine is never written. */
function locate(fixtureDir: string, f: RawFinding): Pick<EvaluationRecord, 'fileKind' | 'file' | 'line'> {
  if (!f.file) return { fileKind: 'none', file: null, line: null };
  const rel = relative(fixtureDir, resolve(fixtureDir, f.file));
  if (rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return { fileKind: 'outside-fixture', file: null, line: null };
  }
  if (rel === '') return { fileKind: 'directory', file: '.', line: null };
  return {
    fileKind: fileKind(rel),
    file: rel.split(sep).join('/'),
    line: typeof f.line === 'number' && f.line > 0 ? f.line : null,
  };
}

/** The kind of a file, from its name: `.env*` is env, else the extension, else the whole name. */
function fileKind(path: string): string {
  const name = basename(path).toLowerCase();
  if (/^\.env(?:\.|$)/.test(name)) return 'env';
  return (extname(name) || name).replace(/^\./, '');
}

/** Refuses an output path inside the corpus, which the next run would refuse to read. */
function outputPath(given: string, corpusRoot: string): string {
  const out = resolve(given);
  if (!existsSync(dirname(out))) throw new SetupError(`--out: the folder ${dirname(out)} does not exist`);
  const rel = relative(corpusRoot, join(realpathSync.native(dirname(out)), basename(out)));
  if (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) {
    throw new SetupError('--out names a file inside the corpus; name one outside it');
  }
  return out;
}

function statedDate(given: string | undefined): string {
  if (given === undefined) return new Date().toISOString().slice(0, 10);
  const parsed = new Date(`${given}T00:00:00Z`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(given) || Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== given) {
    throw new SetupError(`--date '${given}' is not a date written YYYY-MM-DD`);
  }
  return given;
}

function checkRows(records: EvaluationRecord[], expectations: Map<string, Set<string>>): CheckRow[] {
  const rows = new Map<string, CheckRow>();
  const row = (checkId: string): CheckRow => {
    let r = rows.get(checkId);
    if (!r) {
      r = { checkId, expectedFound: 0, expectedNotReported: 0, notExpected: 0, fixturesExpecting: 0 };
      rows.set(checkId, r);
    }
    return r;
  };
  const reported = new Set<string>();
  for (const r of records) {
    reported.add(JSON.stringify([r.fixture, r.checkId]));
    if (r.label === 'expected') row(r.checkId).expectedFound++;
    else row(r.checkId).notExpected++;
  }
  for (const [fixture, checkIds] of expectations) {
    for (const checkId of checkIds) {
      row(checkId).fixturesExpecting++;
      if (!reported.has(JSON.stringify([fixture, checkId]))) row(checkId).expectedNotReported++;
    }
  }
  return [...rows.values()].sort((a, b) => byCodePoint(a.checkId, b.checkId));
}

async function main(): Promise<void> {
  let args;
  try {
    args = parseArgs({
      options: {
        corpus: { type: 'string' },
        out: { type: 'string' },
        date: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
    }).values;
  } catch (err) {
    throw new SetupError(`${(err as Error).message}\n${USAGE}`);
  }
  if (args.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (!args.out) throw new SetupError(`--out is required\n${USAGE}`);
  if (!existsSync(HMA_CLI)) throw new SetupError('dist/cli.js not built. run `npm run build` first.');
  const date = statedDate(args.date);
  const { root, commit } = openCorpus(
    args.corpus || process.env.OPENA2A_CORPUS_PATH || join(homedir(), '.opena2a', 'corpus'),
  );
  const out = outputPath(args.out, root);
  const corpus = loadYaml(join(root, 'corpus-manifest.yaml'));
  const surfaces = consumerSurfaces(corpus);
  const marker = corpusMarker(root);
  if (marker.length === 0) {
    process.stderr.write('corpus-baseline: no file at the corpus root names training use; the header carries its own notice only\n');
  }

  const modelDir = resolve(process.env.NANOMIND_MODEL_DIR || join(homedir(), '.nanomind', 'models'));
  if (!(await TMEClassifier.downloadModel(modelDir))) {
    throw new SetupError(`the classifier model is not in ${modelDir}, and a scan without it can report differently`);
  }

  const records: EvaluationRecord[] = [];
  const expectations = new Map<string, Set<string>>();
  const versions = new Set<string>();
  const notEvaluated: Array<{ path: string; reason: string }> = [];
  const incompleteScans: string[] = [];
  const home = mkdtempSync(join(tmpdir(), 'hma-corpus-baseline-'));
  try {
    const env = scanEnvironment(home, modelDir);
    for (const surface of surfaces) {
      if (!existsSync(join(root, surface))) {
        notEvaluated.push({ path: surface, reason: 'the corpus has no folder for this surface' });
        continue;
      }
      for (const fixtureClass of CLASSES) {
        const classDir = join(root, surface, fixtureClass);
        if (!existsSync(classDir)) continue;
        for (const name of readdirSync(classDir).sort(byCodePoint)) {
          const fixtureDir = join(classDir, name);
          if (!statSync(fixtureDir).isDirectory()) continue;
          const fixture = `${surface}/${fixtureClass}/${name}`;
          const manifestPath = join(fixtureDir, 'manifest.yaml');
          if (!existsSync(manifestPath)) {
            notEvaluated.push({ path: fixture, reason: 'no manifest.yaml' });
            continue;
          }
          const expected = expectedCheckIds(manifestPath, fixtureClass);
          if (expected === null) {
            notEvaluated.push({ path: fixture, reason: 'the manifest states no expectation for hackmyagent' });
            continue;
          }
          const result = scan(fixture, fixtureDir, env);
          versions.add(result.version);
          expectations.set(fixture, expected);
          if (result.incomplete) incompleteScans.push(fixture);
          for (const f of result.findings) {
            records.push({
              checkId: f.checkId,
              fixture,
              class: fixtureClass,
              ...locate(fixtureDir, f),
              label: expected.has(f.checkId) ? 'expected' : 'not expected',
            });
          }
          process.stdout.write(`  scanned ${fixture}: ${result.findings.length} finding(s)\n`);
        }
      }
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
  if (expectations.size === 0) throw new SetupError('no fixture states an expectation for hackmyagent; nothing was evaluated');
  if (versions.size !== 1) throw new SetupError(`the scans report more than one version: ${[...versions].join(', ')}`);

  records.sort((a, b) =>
    byCodePoint(a.fixture, b.fixture) ||
    byCodePoint(a.checkId, b.checkId) ||
    byCodePoint(a.file ?? '', b.file ?? '') ||
    (a.line ?? 0) - (b.line ?? 0) ||
    byCodePoint(a.fileKind, b.fileKind));
  const checks = checkRows(records, expectations);
  const sum = (key: 'expectedFound' | 'expectedNotReported' | 'notExpected') =>
    checks.reduce((n, r) => n + r[key], 0);
  const totals = {
    fixtures: expectations.size,
    findings: records.length,
    expectedFound: sum('expectedFound'),
    expectedNotReported: sum('expectedNotReported'),
    notExpected: sum('notExpected'),
  };
  const baseline = {
    header: {
      notice: NOTICE,
      corpusMarker: marker,
      scannerVersion: [...versions][0],
      corpusName: corpus.corpusName ?? null,
      corpusVersion: corpus.corpusVersion ?? null,
      corpusCommit: commit,
      date,
      // Fixtures left out of every count, and fixtures whose scan exited 2
      // because it could not examine everything it found.
      notEvaluated,
      incompleteScans,
    },
    totals,
    checks,
    evaluationSet: records,
  };
  writeFileSync(out, `${JSON.stringify(baseline, null, 2)}\n`);
  process.stdout.write(
    `\n${totals.fixtures} fixture(s), ${checks.length} check id(s): ${totals.expectedFound} expected and found, ` +
      `${totals.expectedNotReported} expected and not reported, ${totals.notExpected} not expected\n` +
      `${notEvaluated.length} not evaluated, ${incompleteScans.length} incomplete scan(s) (named in the header)\n` +
      `written: ${out}\n`,
  );
}

main().catch((err: unknown) => {
  process.stderr.write(`corpus-baseline: ${err instanceof SetupError ? err.message : (err as Error).stack}\n`);
  process.exitCode = 2;
});
